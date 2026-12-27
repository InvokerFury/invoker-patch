//! Signed agent releases: upload checks, rollout rules, signed update jobs,
//! download authorization over mTLS, withdrawal and result reporting.

mod common;

use axum::http::StatusCode;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use common::*;
use invoker_agent_protocol::jobs::{self, JobOutcome, JobResult, Operation, SignedJob};
use invoker_agent_protocol::release::{self, ReleaseManifest, SigningKey};
use invoker_agent_protocol::{EnrollResponse, headers, paths};
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

fn release_key() -> SigningKey {
    SigningKey::from_bytes(&[42; 32])
}

fn public(key: &SigningKey) -> String {
    STANDARD.encode(key.verifying_key().as_bytes())
}

fn upload_body(key: &SigningKey, binary: &[u8], version: &str, target: &str) -> Value {
    let signed = release::sign(
        ReleaseManifest {
            version: version.into(),
            target: target.into(),
            sha256: release::sha256_hex(binary),
            size: binary.len() as u64,
            signed_at: 0,
        },
        key,
    )
    .expect("sign");
    json!({ "release": signed, "binary_base64": STANDARD.encode(binary) })
}

async fn harness(pool: &PgPool) -> Harness {
    let k = public(&release_key());
    Harness::new_with(pool, move |cfg| cfg.agent.release_keys = vec![k]).await
}

struct Agent {
    c: reqwest::Client,
    port: u16,
    id: Uuid,
    job_key: release::VerifyingKey,
}

async fn agent(h: &Harness, port: u16) -> Agent {
    let tok = h.new_token(1).await;
    let (s, enrolled, key_pem) = h.enroll(tok["secret"].as_str().expect("secret")).await;
    assert_eq!(s, StatusCode::OK, "{enrolled}");
    let enrolled: EnrollResponse = serde_json::from_value(enrolled).expect("enroll");
    let c = client(&enrolled, &key_pem);
    let resp = agent_post(
        &c,
        port,
        paths::INVENTORY,
        &report(vec![pkg("openssl", "3.0.7", "24.el9")], 'a'),
        &nonce(),
    )
    .await
    .expect("inventory");
    assert_eq!(resp.status(), 200);
    let raw = STANDARD
        .decode(enrolled.config.job_signing_key.as_deref().expect("job key"))
        .expect("b64");
    Agent {
        c,
        port,
        id: enrolled.agent_id,
        job_key: release::VerifyingKey::from_bytes(&raw.try_into().expect("32")).expect("key"),
    }
}

impl Agent {
    async fn next_job(&self) -> Option<SignedJob> {
        let resp = agent_post(&self.c, self.port, paths::JOBS_NEXT, &json!({}), &nonce())
            .await
            .expect("next");
        assert_eq!(resp.status(), 200);
        resp.json().await.expect("json")
    }

    async fn download(&self, release_id: Uuid) -> reqwest::Response {
        self.c
            .get(format!(
                "https://localhost:{}{}",
                self.port,
                paths::release_binary(release_id)
            ))
            .header(headers::PROTOCOL, "1")
            .header(
                headers::TIMESTAMP,
                time::OffsetDateTime::now_utc().unix_timestamp().to_string(),
            )
            .header(headers::NONCE, nonce())
            .send()
            .await
            .expect("download")
    }
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn uploads_are_disabled_without_release_keys(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let body = upload_body(&release_key(), b"agent-v2", "0.2.0", "x86_64-linux");
    let (s, v) = h.admin("POST", "/api/v1/agent-releases", Some(body)).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert!(v.to_string().contains("disabled"), "{v}");
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn uploads_need_a_trusted_signature_and_a_matching_binary(pool: PgPool) {
    let h = harness(&pool).await;
    let body = upload_body(&release_key(), b"agent-v2", "0.2.0", "x86_64-linux");
    // Signed by an unknown key.
    let foreign = upload_body(
        &SigningKey::from_bytes(&[1; 32]),
        b"agent-v2",
        "0.2.0",
        "x86_64-linux",
    );
    let (s, v) = h
        .admin("POST", "/api/v1/agent-releases", Some(foreign))
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    // Binary replaced after signing.
    let mut swapped = body.clone();
    swapped["binary_base64"] = STANDARD.encode(b"agent-evil").into();
    let (s, v) = h
        .admin("POST", "/api/v1/agent-releases", Some(swapped))
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert!(v.to_string().contains("manifest"), "{v}");
    // Manifest edited after signing.
    let mut edited = body.clone();
    edited["release"]["manifest"]["version"] = "9.9.9".into();
    let (s, _) = h
        .admin("POST", "/api/v1/agent-releases", Some(edited))
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);

    let (s, v) = h
        .admin("POST", "/api/v1/agent-releases", Some(body.clone()))
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["version"], "0.2.0");
    assert_eq!(v["key_id"], release::key_id(&release_key().verifying_key()));
    assert!(v.get("binary_data").is_none() && v.get("binary_base64").is_none());
    let (s, _) = h.admin("POST", "/api/v1/agent-releases", Some(body)).await;
    assert_eq!(s, StatusCode::CONFLICT);

    let (s, keys) = h.admin("GET", "/api/v1/agent-releases/keys", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(keys["key_ids"].as_array().map(Vec::len), Some(1));

    let audit: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_logs WHERE action = 'agent_release.upload'")
            .fetch_one(&pool)
            .await
            .expect("audit");
    assert_eq!(audit, 1);
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn rollout_delivers_signed_jobs_and_guards_the_binary(pool: PgPool) {
    let h = harness(&pool).await;
    let port = h.start_listener().await;
    let a = agent(&h, port).await;

    let binary = b"agent-v2-binary".to_vec();
    let (s, rel) = h
        .admin(
            "POST",
            "/api/v1/agent-releases",
            Some(upload_body(
                &release_key(),
                &binary,
                "0.2.0",
                "x86_64-linux",
            )),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{rel}");
    let rid = rel["id"].as_str().expect("id").to_owned();
    let rid_uuid: Uuid = rid.parse().expect("uuid");
    assert_eq!(rel["hosts_older"], 1);

    // Nothing queued yet: the binary is not handed out.
    assert_eq!(a.download(rid_uuid).await.status(), 404);

    // Other architecture and already-current versions are skipped.
    let (_, arm) = h
        .admin(
            "POST",
            "/api/v1/agent-releases",
            Some(upload_body(
                &release_key(),
                b"arm",
                "0.2.0",
                "aarch64-linux",
            )),
        )
        .await;
    let (s, out) = h
        .admin(
            "POST",
            &format!(
                "/api/v1/agent-releases/{}/rollout",
                arm["id"].as_str().expect("id")
            ),
            Some(json!({})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{out}");
    assert_eq!(out["other_target"], 1);
    assert_eq!(out["queued"].as_array().map(Vec::len), Some(0));
    let (_, old) = h
        .admin(
            "POST",
            "/api/v1/agent-releases",
            Some(upload_body(&release_key(), b"old", "0.1.0", "x86_64-linux")),
        )
        .await;
    let (_, out) = h
        .admin(
            "POST",
            &format!(
                "/api/v1/agent-releases/{}/rollout",
                old["id"].as_str().expect("id")
            ),
            Some(json!({ "agent_ids": [a.id] })),
        )
        .await;
    assert_eq!(out["up_to_date"], 1, "{out}");

    let (s, v) = h
        .admin(
            "POST",
            &format!("/api/v1/agent-releases/{rid}/rollout"),
            Some(json!({ "valid_hours": 500 })),
        )
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    let (s, out) = h
        .admin(
            "POST",
            &format!("/api/v1/agent-releases/{rid}/rollout"),
            Some(json!({ "agent_ids": [a.id, Uuid::new_v4()] })),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{out}");
    assert_eq!(out["queued"], json!([a.id]));
    assert_eq!(out["not_active"], 1);
    // A second rollout does not queue a duplicate.
    let (_, again) = h
        .admin(
            "POST",
            &format!("/api/v1/agent-releases/{rid}/rollout"),
            Some(json!({})),
        )
        .await;
    assert_eq!(again["busy"], 1, "{again}");

    // The job is signed with the agent's pinned job key and carries the
    // release signed with the release key.
    let job = a.next_job().await.expect("job");
    jobs::verify(
        &job,
        &a.job_key,
        a.id,
        time::OffsetDateTime::now_utc().unix_timestamp(),
    )
    .expect("job signature");
    let Operation::UpdateAgent {
        release_id,
        release: signed,
    } = &job.job.operation
    else {
        panic!("unexpected operation {:?}", job.job.operation);
    };
    assert_eq!(*release_id, rid_uuid);
    let m = signed
        .verify_for_install(&[release_key().verifying_key()], "0.1.0", "x86_64-linux")
        .expect("release verifies");

    let resp = a.download(rid_uuid).await;
    assert_eq!(resp.status(), 200);
    let got = resp.bytes().await.expect("bytes");
    m.check_binary(&got)
        .expect("served binary matches the manifest");

    // Result accepted once.
    let result = JobResult {
        restarts: vec![],
        health: vec![],
        steps: vec![],
        job_id: job.job.id,
        outcome: JobOutcome::Succeeded,
        started_at: 1,
        finished_at: 2,
        exit_code: Some(0),
        plan: None,
        transaction: vec![],
        reboot_required: false,
        output: "agent updated from 0.1.0 to 0.2.0; running 0.2.0".into(),
        error: None,
        scan: None,
    };
    let resp = agent_post(&a.c, port, paths::JOB_RESULT, &result, &nonce())
        .await
        .expect("result");
    assert_eq!(resp.status(), 200);
    // Once the job is finished the binary is no longer handed out.
    assert_eq!(a.download(rid_uuid).await.status(), 404);
    let (_, list) = h.admin("GET", "/api/v1/agent-releases", None).await;
    let row = list
        .as_array()
        .expect("list")
        .iter()
        .find(|r| r["id"] == rid.as_str())
        .expect("row")
        .clone();
    assert_eq!(row["jobs_succeeded"], 1, "{row}");
    assert_eq!(row["jobs_in_progress"], 0, "{row}");
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn withdrawing_cancels_queued_jobs_and_stops_downloads(pool: PgPool) {
    let h = harness(&pool).await;
    let port = h.start_listener().await;
    let a = agent(&h, port).await;
    let (_, rel) = h
        .admin(
            "POST",
            "/api/v1/agent-releases",
            Some(upload_body(&release_key(), b"v2", "0.2.0", "x86_64-linux")),
        )
        .await;
    let rid = rel["id"].as_str().expect("id").to_owned();
    let (_, out) = h
        .admin(
            "POST",
            &format!("/api/v1/agent-releases/{rid}/rollout"),
            Some(json!({})),
        )
        .await;
    assert_eq!(out["queued"].as_array().map(Vec::len), Some(1));
    let (s, w) = h
        .admin(
            "POST",
            &format!("/api/v1/agent-releases/{rid}/withdraw"),
            Some(json!({})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{w}");
    assert_eq!(w["cancelled_jobs"], 1);
    assert!(a.next_job().await.is_none(), "cancelled job not delivered");
    assert_eq!(a.download(rid.parse().expect("uuid")).await.status(), 404);
    let (s, _) = h
        .admin(
            "POST",
            &format!("/api/v1/agent-releases/{rid}/rollout"),
            Some(json!({})),
        )
        .await;
    assert_eq!(
        s,
        StatusCode::NOT_FOUND,
        "withdrawn release cannot be rolled out"
    );
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn release_uploads_may_exceed_the_normal_body_limit(pool: PgPool) {
    let h = harness(&pool).await;
    let limit = h.state.cfg.server.max_body_bytes;
    let binary = vec![0x7f_u8; limit * 2];
    let (s, v) = h
        .admin(
            "POST",
            "/api/v1/agent-releases",
            Some(upload_body(
                &release_key(),
                &binary,
                "0.3.0",
                "x86_64-linux",
            )),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["size_bytes"], binary.len());
    // Other routes keep the normal limit.
    let big = json!({ "name": "x".repeat(limit + 1) });
    let (s, _) = h.admin("POST", "/api/v1/host-groups", Some(big)).await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
}
