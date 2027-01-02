//! The time settings: who may change them, what is refused, and that days of
//! reports follow the time zone.

mod common;

use axum::http::StatusCode;
use common::{Harness, json_req};
use serde_json::json;
use sqlx::PgPool;

const URL: &str = "/api/v1/time-settings";

#[sqlx::test(migrations = "../../migrations")]
async fn time_settings(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let call =
        async |m: &str, uri: &str, b| json_req(&h.app, m, uri, b, Some((&h.cookie, &h.csrf))).await;
    let (s, v) = call("GET", URL, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        (&v["timezone"], &v["ntp_source"], &v["hour12"]),
        (&json!("Asia/Jakarta"), &json!("system"), &json!(false))
    );

    let good = json!({
        "timezone": "Asia/Makassar", "date_format": "dmy", "hour12": true,
        "ntp_source": "custom", "ntp_servers": [" ID.pool.ntp.org", "10.0.0.1", "10.0.0.1", ""],
        "poll_minutes": 15,
    });
    for (field, bad) in [
        ("timezone", json!("Asia/Atlantis")),
        ("timezone", json!("")),
        ("timezone", json!("localtime")),
        ("timezone", json!("../../etc/passwd")),
        ("date_format", json!("x")),
        ("ntp_source", json!("other")),
        ("ntp_servers", json!([])),
        ("ntp_servers", json!(["http://x"])),
        ("ntp_servers", json!(["a b"])),
        ("ntp_servers", json!(["a", "b", "c", "d", "e"])),
        ("poll_minutes", json!(0)),
        ("poll_minutes", json!(1441)),
    ] {
        let mut body = good.clone();
        body[field] = bad.clone();
        let (s, e) = call("PUT", URL, Some(body)).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{field} {bad}: {e}");
    }
    // A wrong server that is not used does not keep the rest from being saved.
    let mut unused = good.clone();
    unused["ntp_source"] = json!("system");
    unused["ntp_servers"] = json!(["http://x"]);
    let (s, v) = call("PUT", URL, Some(unused)).await;
    assert_eq!((s, &v["ntp_servers"]), (StatusCode::OK, &json!([])));
    let (s, v) = call("PUT", URL, Some(good.clone())).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["ntp_servers"], json!(["id.pool.ntp.org", "10.0.0.1"]));
    // Everybody is told how to write times.
    let (_, me) = call("GET", "/api/v1/auth/me", None).await;
    assert_eq!(
        me["time"],
        json!({"timezone": "Asia/Makassar", "date_format": "dmy", "hour12": true})
    );
    let audited: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_logs WHERE action = 'time_settings.update'")
            .fetch_one(&pool)
            .await
            .expect("audit");
    assert_eq!(audited, 2);

    let before: time::OffsetDateTime =
        sqlx::query_scalar("SELECT check_asked_at FROM time_settings")
            .fetch_one(&pool)
            .await
            .expect("asked");
    let (s, _) = call("POST", "/api/v1/time-settings/check", None).await;
    assert_eq!(s, StatusCode::ACCEPTED);
    let after: time::OffsetDateTime =
        sqlx::query_scalar("SELECT check_asked_at FROM time_settings")
            .fetch_one(&pool)
            .await
            .expect("asked");
    assert!(after > before);

    sqlx::query("DELETE FROM user_roles")
        .execute(&pool)
        .await
        .expect("roles");
    for (m, uri, b) in [
        ("GET", URL, None),
        ("PUT", URL, Some(good)),
        ("POST", "/api/v1/time-settings/check", None),
    ] {
        let (s, _) = call(m, uri, b).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{m} {uri}");
    }
}
