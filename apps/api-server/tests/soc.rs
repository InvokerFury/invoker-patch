//! Security events: webhooks and syslog store them once, in one format and
//! without secrets, and only the customer they belong to finds them.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use common::{Harness, json_req, login};
use http_body_util::BodyExt;
use invoker_database::repo::security_events as repo;
use serde_json::{Value, json};
use sqlx::PgPool;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::io::AsyncWriteExt;
use tower::ServiceExt;

fn ago(secs: i64) -> String {
    (OffsetDateTime::now_utc() - time::Duration::seconds(secs))
        .format(&Rfc3339)
        .expect("time")
}

async fn send(h: &Harness, token: &str, body: String) -> (StatusCode, Value) {
    let req = Request::post("/api/v1/soc/ingest")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::from(body))
        .expect("req");
    let resp = h.app.clone().oneshot(req).await.expect("resp");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn webhook(h: &Harness, name: &str, format: &str) -> (String, String) {
    let (s, v) = h
        .admin(
            "POST",
            "/api/v1/soc/sources",
            Some(json!({"name": name, "kind": "webhook", "format": format})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let text = |v: &Value| v.as_str().expect("text").to_owned();
    (text(&v["source"]["id"]), text(&v["token"]))
}

async fn found(h: &Harness, query: &str) -> Vec<Value> {
    let (s, v) = h
        .admin("GET", &format!("/api/v1/soc/events?{query}"), None)
        .await;
    assert_eq!(s, StatusCode::OK, "{query}: {v}");
    v["items"].as_array().expect("items").clone()
}

async fn host(pool: &PgPool, name: &str) -> String {
    sqlx::query_scalar(
        "INSERT INTO agents (machine_id, hostname, agent_version) VALUES (md5($1), $1, '0.7.0') RETURNING id::text",
    )
    .bind(name)
    .fetch_one(pool)
    .await
    .expect("agent")
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_webhook_stores_events_once(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let web = host(&pool, "web-1.example.com").await;
    let (id, token) = webhook(&h, "App", "json").await;
    let event = json!({"id": "e-1", "time": ago(60), "host": "web-1", "source_ip": "203.0.113.9", "username": "root",
        "category": "authentication", "severity": "high", "outcome": "failure", "title": "Login refused",
        "techniques": ["T1110.001"], "detail": "password=hunter2 100%"});
    let (s, v) = send(&h, &token, event.to_string()).await;
    assert_eq!((s, &v["stored"]), (StatusCode::OK, &json!(1)), "{v}");
    let (_, v) = send(&h, &token, json!([event, {"title": "Second"}]).to_string()).await;
    assert_eq!(
        (&v["stored"], &v["duplicates"]),
        (&json!(1), &json!(1)),
        "{v}"
    );

    // Every filter finds it, and none finds what does not match.
    for (yes, no) in [
        ("search=refused", "search=refuzed"),
        ("search=100%25", "search=100_"),
        ("min_severity=high", "min_severity=critical"),
        ("category=authentication", "category=web"),
        ("outcome=failure", "outcome=success"),
        ("ip=203.0.113.9", "ip=203.0.113.8"),
        ("username=root", "username=roo"),
        ("technique=T1110", "technique=T1111"),
        (&format!("agent_id={web}"), &format!("agent_id={id}")),
    ] {
        assert_eq!(found(&h, yes).await.len(), 1, "{yes}");
        assert_eq!(found(&h, no).await.len(), 0, "{no}");
    }
    let row = &found(&h, "username=root").await[0];
    assert_eq!(
        (&row["agent_id"], &row["source_name"]),
        (&json!(web), &json!("App"))
    );
    let uri = format!("/api/v1/soc/events/{}", row["id"].as_str().expect("id"));
    let (s, d) = h.admin("GET", &uri, None).await;
    assert_eq!(s, StatusCode::OK, "{d}");
    assert_eq!(
        (&d["hostname"], &d["time_adjusted"]),
        (&json!("web-1.example.com"), &json!(false))
    );
    assert!(!d["raw"].as_str().expect("raw").contains("hunter2"), "{d}");
    let stored: i64 =
        sqlx::query_scalar("SELECT count(*) FROM security_events e WHERE e::text LIKE '%hunter2%'")
            .fetch_one(&pool)
            .await
            .expect("count");
    assert_eq!(stored, 0);

    let (_, sum) = h.admin("GET", "/api/v1/soc/events/summary", None).await;
    assert_eq!(
        (&sum["total"], &sum["source_ips"][0]["name"]),
        (&json!(2), &json!("203.0.113.9")),
        "{sum}"
    );
    assert_eq!(sum["hosts"][0]["agent_id"], json!(web));
    let (_, l) = h.admin("GET", "/api/v1/soc/sources", None).await;
    let s = &l["sources"][0];
    assert_eq!(
        (&s["stored"], &s["duplicates"], &s["refused"]),
        (&json!(2), &json!(1), &json!(0)),
        "{l}"
    );
    assert!(!l.to_string().contains(&token) && !l.to_string().contains("hash"));
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn what_a_webhook_refuses(pool: PgPool) {
    let h = Harness::new_with(&pool, |c| c.security_events.max_events_per_minute = 5).await;
    let (id, token) = webhook(&h, "App", "json").await;
    let (s, v) = send(&h, &token, "<13>syslog".into()).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    // One bad event does not cost the others.
    let (s, v) = send(
        &h,
        &token,
        json!([{"title": "ok \u{0} fine"}, {"no": "title"}, 7]).to_string(),
    )
    .await;
    assert_eq!(
        (s, &v["stored"], &v["refused"]),
        (StatusCode::OK, &json!(1), &json!(2)),
        "{v}"
    );
    assert!(v["error"].as_str().expect("error").contains("title"));
    let (s, _) = send(
        &h,
        &token,
        json!([{"title": "a"}, {"title": "b"}, {"title": "c"}]).to_string(),
    )
    .await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    let (_, l) = h.admin("GET", "/api/v1/soc/sources", None).await;
    assert_eq!(l["sources"][0]["refused"], 3, "{l}");
    assert!(
        l["sources"][0]["last_error"]
            .as_str()
            .expect("error")
            .contains("5 events a minute")
    );

    // Only the token of a source that is on opens it.
    let (s, _) = send(&h, &format!("ipv_{}", "a".repeat(43)), "{}".into()).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let uri = format!("/api/v1/soc/sources/{id}");
    let (s, new) = h.admin("POST", &format!("{uri}/token"), None).await;
    assert_eq!(s, StatusCode::OK);
    let new = new["token"].as_str().expect("token").to_owned();
    assert_eq!(
        send(&h, &token, "[]".into()).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(send(&h, &new, "[]".into()).await.0, StatusCode::OK);
    let off = json!({"name": "App", "kind": "webhook", "format": "json", "enabled": false});
    assert_eq!(h.admin("PUT", &uri, Some(off)).await.0, StatusCode::OK);
    assert_eq!(
        send(&h, &new, "[]".into()).await.0,
        StatusCode::UNAUTHORIZED
    );
    // Its events keep its name after it is gone, and the name is free again.
    assert_eq!(
        h.admin("DELETE", &uri, None).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(h.admin("DELETE", &uri, None).await.0, StatusCode::NOT_FOUND);
    assert_eq!(found(&h, "").await[0]["source_name"], "App");
    webhook(&h, "App", "json").await;
    let audited: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM audit_logs WHERE target_type = 'event_source' ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .expect("audit");
    assert_eq!(
        audited,
        [
            "event_source.create",
            "event_source.new_token",
            "event_source.update",
            "event_source.delete",
            "event_source.create"
        ]
    );
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn formats_of_products(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let (_, suricata) = webhook(&h, "IDS", "suricata").await;
    let lines = format!(
        "{}\n{}\n",
        json!({"timestamp": ago(5), "event_type": "alert", "src_ip": "203.0.113.9", "alert": {"signature": "ET SCAN", "severity": 2}}),
        json!({"timestamp": ago(5), "event_type": "flow"})
    );
    let (_, v) = send(&h, &suricata, lines).await;
    assert_eq!((&v["stored"], &v["ignored"]), (&json!(1), &json!(1)), "{v}");
    let (_, wazuh) = webhook(&h, "Wazuh", "wazuh").await;
    let alert = json!({"timestamp": ago(5), "id": "1.2", "rule": {"level": 12, "description": "Rootkit", "mitre": {"id": ["T1014"]}}, "agent": {"name": "db"}});
    let (_, v) = send(&h, &wazuh, alert.to_string()).await;
    assert_eq!(v["stored"], 1, "{v}");
    assert_eq!(
        found(&h, "technique=T1014&min_severity=high").await[0]["title"],
        "Rootkit"
    );
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn times_and_pages(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let (_, token) = webhook(&h, "App", "json").await;
    // Seven at the same moment, one long ago and one in the future.
    let at = ago(100);
    let mut events: Vec<Value> = (0..7)
        .map(|i| json!({"title": format!("n{i}"), "time": at}))
        .collect();
    events.push(json!({"title": "old", "time": "2020-01-01T00:00:00Z"}));
    events.push(json!({"title": "future", "time": "2099-01-01T00:00:00Z"}));
    let (_, v) = send(&h, &token, json!(events).to_string()).await;
    assert_eq!(v["stored"], 9, "{v}");
    let (mut titles, mut cursor) = (vec![], String::new());
    loop {
        let (s, v) = h
            .admin(
                "GET",
                &format!("/api/v1/soc/events?limit=2&cursor={cursor}"),
                None,
            )
            .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        titles.extend(
            v["items"]
                .as_array()
                .expect("items")
                .iter()
                .map(|e| e["title"].to_string()),
        );
        match v["next"].as_str() {
            Some(c) => cursor = c.to_owned(),
            None => break,
        }
    }
    assert_eq!(titles.len(), 9, "{titles:?}");
    titles.sort();
    titles.dedup();
    assert_eq!(titles.len(), 9);
    let old = &found(&h, "search=old").await[0];
    let (_, d) = h
        .admin(
            "GET",
            &format!("/api/v1/soc/events/{}", old["id"].as_str().expect("id")),
            None,
        )
        .await;
    assert_eq!(d["time_adjusted"], true, "{d}");
    for bad in [
        "cursor=x",
        "cursor=1_2",
        "cursor=99999999999999999999_a",
        "search=a",
        "min_severity=x",
        "technique=x",
        "from=2026-01-02T00:00:00Z&to=2026-01-01T00:00:00Z",
        "from=x",
        "ip=x",
        "username=%00",
    ] {
        let (s, v) = h
            .admin("GET", &format!("/api/v1/soc/events?{bad}"), None)
            .await;
        assert!(s.is_client_error(), "{bad}: {s} {v}");
    }
}

/// Without a usable time, an event gets the time of arrival, which differs
/// each time it is sent.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn repeats_without_a_usable_time(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let (_, token) = webhook(&h, "App", "json").await;
    let body = json!([
        {"title": "no time", "id": "a-1"},
        {"title": "old", "time": "2020-01-01T00:00:00Z"},
        {"title": "ahead", "time": ago(-3600)},
        {"title": "big", "id": 4111111111111111u64, "time": ago(5)},
        {"title": "big", "id": 4012888888881881u64, "time": ago(5)},
    ])
    .to_string();
    for (stored, duplicates) in [(5, 0), (0, 5)] {
        let (_, v) = send(&h, &token, body.clone()).await;
        assert_eq!(
            (&v["stored"], &v["duplicates"]),
            (&json!(stored), &json!(duplicates)),
            "{v}"
        );
    }
    // The clock of the source was ahead; now its time is usable.
    let e = |at: String| json!({"title": "x", "id": "late", "time": at}).to_string();
    assert_eq!(send(&h, &token, e(ago(-3600))).await.1["stored"], 1);
    assert_eq!(send(&h, &token, e(ago(1))).await.1["duplicates"], 1);
    // Nothing says that these two are the same.
    for _ in 0..2 {
        let (_, v) = send(&h, &token, r#"{"title": "door opened"}"#.into()).await;
        assert_eq!(v["stored"], 1, "{v}");
    }
    // The years at the end of what a date can be.
    for at in ["9999-12-31T23:59:59-01:00", "0000-01-01T00:00:00+01:00"] {
        let (s, v) = send(&h, &token, json!({"title": at, "time": at}).to_string()).await;
        assert_eq!((s, &v["refused"]), (StatusCode::OK, &json!(1)), "{v}");
    }
}

/// Searches wait for each other, not everybody else for them.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn searches_take_turns(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let (_, token) = webhook(&h, "App", "json").await;
    let n = u32::try_from(h.state.search_slots.available_permits()).expect("slots");
    let all = h.state.search_slots.acquire_many(n).await.expect("slots");
    for uri in ["/api/v1/soc/events", "/api/v1/soc/events/summary"] {
        let (s, _) = h.admin("GET", uri, None).await;
        assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "{uri}");
    }
    assert_eq!(
        send(&h, &token, r#"{"title": "x"}"#.into()).await.0,
        StatusCode::OK
    );
    drop(all);
    assert_eq!(found(&h, "").await.len(), 1);
}

/// What was refused for want of a turn does not use up the limit.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_busy_server_does_not_use_up_the_limit(pool: PgPool) {
    let h = Harness::new_with(&pool, |c| c.security_events.max_events_per_minute = 5).await;
    let (_, token) = webhook(&h, "App", "json").await;
    let body = json!([{"id": 1, "title": "a"}, {"id": 2, "title": "b"}, {"id": 3, "title": "c"}])
        .to_string();
    let n = u32::try_from(h.state.event_slots.available_permits()).expect("slots");
    let all = h.state.event_slots.acquire_many(n).await.expect("slots");
    assert_eq!(
        send(&h, &token, body.clone()).await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
    drop(all);
    assert_eq!(send(&h, &token, body).await.0, StatusCode::OK);
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn partitions_come_and_go(pool: PgPool) {
    let days = async || -> i64 {
        sqlx::query_scalar(
            "SELECT count(*) FROM pg_inherits WHERE inhparent = 'security_events'::regclass",
        )
        .fetch_one(&pool)
        .await
        .expect("partitions")
    };
    assert_eq!(days().await, 11);
    sqlx::query("CREATE TABLE security_events_20200101 PARTITION OF security_events FOR VALUES FROM ('2020-01-01 00:00+00') TO ('2020-01-02 00:00+00')")
        .execute(&pool)
        .await
        .expect("old");
    let forever = repo::drop_older_than(&pool, u32::MAX).await;
    assert_eq!(forever.expect("far back"), 0);
    assert_eq!(repo::drop_older_than(&pool, 7).await.expect("drop"), 1);
    repo::create_partitions(&pool).await.expect("again");
    assert_eq!(days().await, 11);
    // A customer cannot go around the protected table.
    let open: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_class WHERE relispartition AND relkind = 'r' AND relname LIKE 'security_events_%' AND NOT relrowsecurity",
    )
    .fetch_one(&pool)
    .await
    .expect("rls");
    assert_eq!(open, 0);
}

async fn wait_for(h: &Harness, query: &str, n: usize) -> Vec<Value> {
    for _ in 0..100 {
        let v = found(h, query).await;
        if v.len() >= n {
            return v;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("{query}: never found {n}");
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn syslog_over_udp_and_tcp(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let web = host(&pool, "web-1").await;
    let body = |senders: Value| json!({"name": "Servers", "kind": "syslog", "senders": senders, "utc_offset_minutes": 0});
    for bad in [json!([]), json!(["0.0.0.0/0"]), json!(["web-1"])] {
        let (s, _) = h
            .admin("POST", "/api/v1/soc/sources", Some(body(bad)))
            .await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    }
    let (s, v) = h
        .admin(
            "POST",
            "/api/v1/soc/sources",
            Some(body(json!(["127.0.0.1"]))),
        )
        .await;
    assert_eq!((s, &v["token"]), (StatusCode::CREATED, &Value::Null), "{v}");
    let again = json!({"name": "Other", "kind": "syslog", "senders": ["127.0.0.0/8"]});
    let (s, v) = h.admin("POST", "/api/v1/soc/sources", Some(again)).await;
    assert_eq!(
        s,
        StatusCode::CREATED,
        "a larger network is another source: {v}"
    );
    let same = json!({"name": "Third", "kind": "syslog", "senders": ["127.0.0.1/32"]});
    let (s, v) = h.admin("POST", "/api/v1/soc/sources", Some(same)).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");

    let any = "127.0.0.1:0".parse().expect("addr");
    let l = invoker_api::syslog::bind(Some(any), Some(any))
        .await
        .expect("bind")
        .expect("on");
    let udp = l.udp.as_ref().expect("udp").local_addr().expect("addr");
    let tcp = l.tcp.as_ref().expect("tcp").local_addr().expect("addr");
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(invoker_api::syslog::serve(l, h.state.clone(), stopped));
    let at = ago(3);
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("socket");
    let line = format!(
        "<38>1 {at} web-1 sshd 1 - - Failed password for root from 203.0.113.9 port 22 ssh2"
    );
    for _ in 0..2 {
        socket.send_to(line.as_bytes(), udp).await.expect("send");
    }
    let e = &wait_for(&h, "ip=203.0.113.9", 1).await[0];
    assert_eq!(
        (&e["agent_id"], &e["outcome"], &e["source_name"]),
        (&json!(web), &json!("failure"), &json!("Servers"))
    );

    let mut stream = tokio::net::TcpStream::connect(tcp).await.expect("connect");
    let mut lines = String::new();
    for i in 0..1200 {
        lines.push_str(&format!("<13>1 {at} db-1 app - - - tcp number {i}\n"));
    }
    stream.write_all(lines.as_bytes()).await.expect("write");
    stream.shutdown().await.expect("close");
    for _ in 0..200 {
        let (_, v) = h
            .admin(
                "GET",
                "/api/v1/soc/events/summary?search=tcp%20number",
                None,
            )
            .await;
        if v["total"] == 1200 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    // What is still in the queue is written before the end.
    socket
        .send_to(
            format!("<13>1 {at} db-1 app - - - the last one").as_bytes(),
            udp,
        )
        .await
        .expect("send");
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    stop.send(true).expect("stop");
    task.await.expect("end");
    let (_, l) = h.admin("GET", "/api/v1/soc/sources", None).await;
    let servers = l["sources"]
        .as_array()
        .expect("list")
        .iter()
        .find(|s| s["name"] == "Servers")
        .expect("source");
    assert_eq!(
        (&servers["stored"], &servers["duplicates"]),
        (&json!(1202), &json!(1)),
        "{servers}"
    );
}

/// Another customer cannot take over addresses, send as somebody else or
/// attach an event to a host that is not theirs.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn customers_have_their_own_events(pool: PgPool) {
    let h = Harness::new(&pool).await;
    host(&pool, "web-1").await;
    let (_, first) = webhook(&h, "App", "json").await;
    let (s, t) = h
        .admin(
            "POST",
            "/api/v1/tenants",
            Some(json!({"name": "Other", "admin": {"username": "other", "password": common::ADMIN_PW}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{t}");
    sqlx::query("UPDATE users SET must_change_password = false")
        .execute(&pool)
        .await
        .expect("password");
    let (cookie, csrf) = login(&h.app, "other", common::ADMIN_PW).await;
    let auth = Some((cookie.as_str(), csrf.as_str()));
    let sources = "/api/v1/soc/sources";
    let syslog = json!({"name": "S", "kind": "syslog", "senders": ["10.0.0.0/8"]});
    let (s, v) = json_req(&h.app, "POST", sources, Some(syslog), auth).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    // The same name is free for them.
    let hook = json!({"name": "App", "kind": "webhook", "format": "json"});
    let (s, v) = json_req(&h.app, "POST", sources, Some(hook), auth).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let second = v["token"].as_str().expect("token").to_owned();
    let event =
        |t: &str| json!({"id": "same", "time": ago(10), "host": "web-1", "title": t}).to_string();
    for (token, title) in [(&first, "ours"), (&second, "theirs")] {
        let (_, v) = send(&h, token, event(title)).await;
        assert_eq!(v["stored"], 1, "{v}");
    }
    let mine = found(&h, "").await;
    assert_eq!((mine.len(), &mine[0]["title"]), (1, &json!("ours")));
    let (_, v) = json_req(&h.app, "GET", "/api/v1/soc/events", None, auth).await;
    let theirs = v["items"].as_array().expect("items");
    assert_eq!(
        (theirs.len(), &theirs[0]["title"], &theirs[0]["agent_id"]),
        (1, &json!("theirs"), &Value::Null)
    );
    let uri = format!("/api/v1/soc/events/{}", mine[0]["id"].as_str().expect("id"));
    assert_eq!(
        json_req(&h.app, "GET", &uri, None, auth).await.0,
        StatusCode::NOT_FOUND
    );
    // A paused customer sends nothing.
    sqlx::query("UPDATE tenants SET is_active = false WHERE name = 'Other'")
        .execute(&pool)
        .await
        .expect("pause");
    assert_eq!(
        send(&h, &second, event("x")).await.0,
        StatusCode::UNAUTHORIZED
    );
}
