//! A mock Zabbix JSON-RPC endpoint: the token goes in the Bearer header,
//! apiinfo.version is sent without it, and errors map to the right kind.

use invoker_egress::Reach;
use std::time::Duration;

use axum::Json;
use axum::http::HeaderMap;
use axum::routing::post;
use invoker_integrations::http::Client;
use invoker_integrations::zabbix::{self, ZabbixSettings};
use invoker_integrations::{IntegrationError, IntegrationSettings, poll};
use serde_json::{Value, json};

const TOKEN: &str = "0424bd59b807674191e7d77572075f33";

async fn rpc(headers: HeaderMap, Json(req): Json<Value>) -> Json<Value> {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let method = req["method"].as_str().unwrap_or_default();
    if method == "apiinfo.version" {
        // Zabbix rejects apiinfo.version calls that carry credentials.
        return Json(if auth.is_some() {
            json!({"jsonrpc": "2.0", "error": {"code": -32602, "message": "Invalid params.",
                   "data": "The \"apiinfo.version\" method must be called without authorization"}, "id": 1})
        } else {
            json!({"jsonrpc": "2.0", "result": "7.0.12", "id": 1})
        });
    }
    if auth.as_deref() != Some(&format!("Bearer {TOKEN}")) {
        return Json(
            json!({"jsonrpc": "2.0", "error": {"code": -32602, "message": "Invalid params.",
               "data": "Not authorized."}, "id": 1}),
        );
    }
    let result = match method {
        "host.get" => {
            assert_eq!(req["params"]["groupids"], json!(["7"]));
            json!([{"hostid": "10084", "host": "web-1", "name": "web-1", "status": "0",
                    "interfaces": [{"ip": "10.0.0.5", "available": "1"}]}])
        }
        "trigger.get" => {
            assert_eq!(req["params"]["min_severity"], json!(3));
            assert_eq!(req["params"]["filter"]["value"], json!(1));
            json!([{"triggerid": "23296", "description": "Disk full", "priority": "4",
                    "lastchange": "1700000000", "hosts": [{"hostid": "10084"}],
                    "lastEvent": {"eventid": "991", "clock": "1700000000", "acknowledged": "0"}}])
        }
        _ => {
            return Json(
                json!({"jsonrpc": "2.0", "error": {"code": -32601, "message": "Method not found."}, "id": 1}),
            );
        }
    };
    Json(json!({"jsonrpc": "2.0", "result": result, "id": 1}))
}

async fn server() -> String {
    let app = axum::Router::new().route("/api_jsonrpc.php", post(rpc));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = l.local_addr().expect("addr");
    tokio::spawn(async move { axum::serve(l, app).await.expect("serve") });
    format!("http://{addr}")
}

#[tokio::test]
async fn polls_hosts_and_problems() {
    let url = server().await;
    let s = ZabbixSettings {
        url,
        ca_pem: None,
        min_severity: 3,
        host_group_ids: vec!["7".into()],
        poll_interval_secs: 300,
    };
    let client = Client::new(None, Duration::from_secs(10), Reach::Anywhere).expect("client");
    assert_eq!(
        zabbix::version(&client, &s).await.expect("version"),
        "7.0.12"
    );

    let settings = IntegrationSettings::Zabbix(s);
    let snap = poll(&client, &settings, Some(TOKEN), &json!({}))
        .await
        .expect("poll");
    assert!(snap.events_complete);
    assert_eq!(snap.hosts.len(), 1);
    assert_eq!(snap.hosts[0].availability, "available");
    assert_eq!(snap.events.len(), 1);
    assert_eq!(snap.events[0].external_id, "991:10084");
    assert_eq!(snap.events[0].severity, "high");

    let err = poll(
        &client,
        &settings,
        Some("ffffffffffffffffffffffffffffffff"),
        &json!({}),
    )
    .await
    .expect_err("bad token");
    assert!(matches!(err, IntegrationError::Auth(_)), "{err}");
    assert!(matches!(
        poll(&client, &settings, None, &json!({})).await,
        Err(IntegrationError::MissingSecret)
    ));
}

#[tokio::test]
async fn connection_errors_do_not_leak_the_url() {
    let s = IntegrationSettings::Zabbix(ZabbixSettings {
        url: "http://127.0.0.1:9/zabbix".into(),
        ca_pem: None,
        min_severity: 2,
        host_group_ids: vec![],
        poll_interval_secs: 300,
    });
    let client = Client::new(None, Duration::from_secs(5), Reach::Anywhere).expect("client");
    let err = poll(&client, &s, Some(TOKEN), &json!({}))
        .await
        .expect_err("refused");
    assert!(matches!(err, IntegrationError::Connect(_)), "{err}");
    assert!(!err.to_string().contains("127.0.0.1:9"), "{err}");
}

#[test]
fn rejects_invalid_ca() {
    assert!(
        Client::new(
            Some("not a certificate"),
            Duration::from_secs(5),
            Reach::Anywhere
        )
        .is_err()
    );
}
