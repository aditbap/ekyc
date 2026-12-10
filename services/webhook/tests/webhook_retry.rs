#![allow(clippy::unwrap_used)]

use webhook::{SsrfError, validate_target_url};

#[test]
fn ssrf_blocker_rejects_metadata_loopback_and_private_in_prod() {
    assert!(matches!(
        validate_target_url("http://169.254.169.254/latest/meta-data/", "prod", false),
        Err(SsrfError::BlockedTarget(_))
    ));
    assert!(matches!(
        validate_target_url("https://127.0.0.1:8080/webhook", "prod", false),
        Err(SsrfError::BlockedTarget(_))
    ));
    assert!(matches!(
        validate_target_url("https://10.0.0.1/webhook", "prod", false),
        Err(SsrfError::BlockedTarget(_))
    ));
    assert!(matches!(
        validate_target_url("https://127.0.0.1:8080/webhook", "prod", true),
        Err(SsrfError::PrivateTargetsForbiddenInProd)
    ));
    assert!(validate_target_url("https://client.example.com/webhooks", "prod", false).is_ok());
}

#[cfg(feature = "integration")]
mod integration_tests {
    use axum::Router;
    use axum::body::Bytes;
    use axum::extract::State;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::post;
    use ekyc_core::{DeliveryId, SessionId, TenantId, Workflow};
    use ekyc_security::hmac_sig::verify_webhook;
    use ekyc_storage::sessions::NewSession;
    use ekyc_storage::tenants::NewTenant;
    use ekyc_storage::webhooks::{NewWebhookDelivery, WebhookStatus};
    use ekyc_storage::{DbPool, sessions, tenants, webhooks};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use time::{Duration, OffsetDateTime};
    use tokio::net::TcpListener;
    use tokio::sync::Mutex;
    use webhook::{WebhookDispatcher, WebhookSettings};

    #[derive(Clone)]
    struct RecordedDelivery {
        event: String,
        delivery: String,
        timestamp: i64,
        signature: String,
        body: Vec<u8>,
    }

    #[derive(Clone)]
    struct ReceiverState {
        calls: Arc<AtomicUsize>,
        recorded: Arc<Mutex<Vec<RecordedDelivery>>>,
    }

    async fn receive_webhook(
        State(state): State<ReceiverState>,
        headers: HeaderMap,
        body: Bytes,
    ) -> StatusCode {
        let attempt = state.calls.fetch_add(1, Ordering::SeqCst) + 1;
        let event = headers
            .get("X-Ekyc-Event")
            .and_then(|v| v.to_str().ok())
            .unwrap()
            .to_owned();
        let delivery = headers
            .get("X-Ekyc-Delivery")
            .and_then(|v| v.to_str().ok())
            .unwrap()
            .to_owned();
        let timestamp: i64 = headers
            .get("X-Ekyc-Timestamp")
            .and_then(|v| v.to_str().ok())
            .unwrap()
            .parse()
            .unwrap();
        let signature = headers
            .get("X-Ekyc-Signature")
            .and_then(|v| v.to_str().ok())
            .unwrap()
            .to_owned();

        state.recorded.lock().await.push(RecordedDelivery {
            event,
            delivery,
            timestamp,
            signature,
            body: body.to_vec(),
        });

        if attempt <= 3 {
            StatusCode::INTERNAL_SERVER_ERROR
        } else {
            StatusCode::OK
        }
    }

    fn db_url() -> String {
        std::env::var("EKYC_DATABASE_URL")
            .unwrap_or_else(|_| "postgres://ekyc:ekyc@127.0.0.1:5432/ekyc".to_owned())
    }

    fn redis_url() -> String {
        std::env::var("EKYC_REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379".to_owned())
    }

    #[tokio::test]
    async fn webhook_retry() {
        let db = DbPool::connect(&db_url()).await.unwrap();
        db.migrate().await.unwrap();
        let redis_client = redis::Client::open(redis_url()).unwrap();

        let state = ReceiverState {
            calls: Arc::new(AtomicUsize::new(0)),
            recorded: Arc::new(Mutex::new(Vec::new())),
        };
        let app = Router::new()
            .route("/hook", post(receive_webhook))
            .with_state(state.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let secret = "whsec_integration_test_secret";
        let target_url = format!("http://{addr}/hook");

        let tid = TenantId::new();
        tenants::create(
            &db,
            &NewTenant {
                id: &tid,
                name: "webhook-retry-test",
                kek_ref: "local:test-kek",
                retention_days: 30,
                default_policy: "default-financial",
                webhook_url: Some(&target_url),
                webhook_secret: Some(secret),
                allow_unmask_nik: false,
            },
        )
        .await
        .unwrap();

        let sid = SessionId::new();
        let doc_types = vec!["ktp_el".to_owned()];
        sessions::create(
            &db,
            &tid,
            &NewSession {
                id: &sid,
                reference_id: Some("user-wh-1"),
                workflow: Workflow::KtpSelfie,
                document_types: &doc_types,
                policy_version: Some("default-financial@1"),
                redirect_url: None,
                webhook_url: Some(&target_url),
                locale: "id-ID",
                subject_ref: None,
                metadata: None,
                expires_at: OffsetDateTime::now_utc() + Duration::minutes(15),
            },
        )
        .await
        .unwrap();

        let did = DeliveryId::new();
        let payload = serde_json::json!({
            "event": "session.completed",
            "delivery_id": did.to_string(),
            "session_id": sid.to_string(),
            "reference_id": "user-wh-1",
            "status": "approved",
            "occurred_at": "2026-12-10T10:03:41Z"
        });
        webhooks::create(
            &db,
            &tid,
            &NewWebhookDelivery {
                id: &did,
                session_id: &sid,
                event: "session.completed",
                target_url: &target_url,
                payload: &payload,
                next_attempt_at: None,
            },
        )
        .await
        .unwrap();

        let stream_name = format!("jobs:webhook:test:{did}");
        let mut conn = redis_client
            .get_multiplexed_async_connection()
            .await
            .unwrap();
        let _: String = redis::cmd("XADD")
            .arg(&stream_name)
            .arg("*")
            .arg("delivery_id")
            .arg(did.to_string())
            .arg("tenant_id")
            .arg(tid.to_string())
            .query_async(&mut conn)
            .await
            .unwrap();

        let settings = WebhookSettings {
            env: "dev".to_owned(),
            allow_private_targets: true,
            retry_delays_ms: vec![10, 10, 10, 10, 10],
            poll_interval_ms: 15,
            read_block_ms: 30,
            webhook_stream: stream_name.clone(),
            webhook_group: "webhooks".to_owned(),
            consumer_name: "webhook-test-1".to_owned(),
            ..WebhookSettings::default()
        };

        let dispatcher =
            WebhookDispatcher::new(db.clone(), redis_client.clone(), settings).unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let disp_handle = tokio::spawn(async move {
            let _ = dispatcher
                .run(async {
                    let _ = rx.await;
                })
                .await;
        });

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        let final_rec = loop {
            let rec = webhooks::get(&db, &tid, &did).await.unwrap().unwrap();
            if rec.status == WebhookStatus::Succeeded {
                break rec;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for webhook delivery to succeed; last state: {rec:?}"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        };

        let _ = tx.send(());
        let _ = disp_handle.await;
        server_handle.abort();

        assert_eq!(final_rec.attempt, 4);
        assert_eq!(final_rec.last_status, Some(200));
        assert_eq!(state.calls.load(Ordering::SeqCst), 4);

        let recorded = state.recorded.lock().await;
        assert_eq!(recorded.len(), 4);
        let now_unix = OffsetDateTime::now_utc().unix_timestamp();
        for item in recorded.iter() {
            assert_eq!(item.event, "session.completed");
            assert_eq!(item.delivery, did.to_string());
            verify_webhook(
                secret,
                item.timestamp,
                now_unix,
                &item.body,
                &item.signature,
            )
            .unwrap();
        }

        let _: i64 = redis::cmd("DEL")
            .arg(&stream_name)
            .query_async(&mut conn)
            .await
            .unwrap();
    }
}
