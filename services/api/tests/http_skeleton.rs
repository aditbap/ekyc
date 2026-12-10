#![allow(clippy::unwrap_used)]

use api::build_router;
use api::middleware::rate_limit::InMemoryRateLimiter;
use api::queue::InMemoryJobQueue;
use api::settings::Settings;
use api::state::{
    AlwaysReadyProbe, AppState, InMemoryAuthStore, InMemoryBlobStore, InMemoryIdempotencyStore,
    InMemorySessionStore,
};
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use ekyc_core::{CredentialId, SessionId, TenantId};
use ekyc_security::apikey::generate_api_key;
use ekyc_security::hmac_sig::sign_request;
use ekyc_security::kms::{Kms, LocalKms};
use ekyc_security::token::{SessionTokenIssuer, SessionTokenVerifier};
use ekyc_storage::credentials::CredentialRecord;
use http_body_util::BodyExt;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use time::OffsetDateTime;
use tower::ServiceExt;

struct Fixture {
    app: axum::Router,
    full_key: String,
    secret: String,
    tenant_id: TenantId,
    issuer: SessionTokenIssuer,
}

fn setup(env: &str, scopes: Vec<String>) -> Fixture {
    let auth_store = Arc::new(InMemoryAuthStore::default());
    let tenant_id = TenantId::new();
    let cred_id = CredentialId::new();
    let generated = generate_api_key("dev").unwrap();

    auth_store.insert(CredentialRecord {
        id: cred_id,
        tenant_id,
        key_prefix: generated.key_prefix,
        secret_hash: generated.secret_hash,
        scopes,
        created_at: OffsetDateTime::now_utc(),
        revoked_at: None,
    });

    let issuer = SessionTokenIssuer::generate("k1").unwrap();
    let verifier = SessionTokenVerifier::with_key("k1", issuer.public_key().unwrap());

    let settings = Settings {
        env: env.to_owned(),
        ..Default::default()
    };

    let kms: Arc<dyn Kms> = Arc::new(LocalKms::from_bytes([7u8; 32]));
    let state = AppState {
        auth_store,
        idempotency_store: Arc::new(InMemoryIdempotencyStore::default()),
        session_store: Arc::new(InMemorySessionStore::default()),
        blob_store: Arc::new(InMemoryBlobStore::new(kms.clone())),
        kms,
        job_queue: Arc::new(InMemoryJobQueue::default()),
        rate_limiter: Arc::new(InMemoryRateLimiter::default()),
        readiness: Arc::new(AlwaysReadyProbe),
        token_issuer: issuer.clone(),
        token_verifier: verifier,
        prometheus: None,
        settings,
    };

    Fixture {
        app: build_router(state),
        full_key: generated.full_key.into_inner(),
        secret: generated.secret.into_inner(),
        tenant_id,
        issuer,
    }
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

async fn read_json(resp: axum::response::Response) -> serde_json::Value {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn healthz_and_readyz_return_200() {
    let f = setup("dev", vec![]);
    let resp = f
        .app
        .clone()
        .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(read_json(resp).await["status"], "ok");

    let resp = f
        .app
        .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(read_json(resp).await["status"], "ready");
}

#[tokio::test]
async fn api_key_hmac_auth_negative_and_positive_cases() {
    let f = setup("dev", vec!["sessions:read".to_owned()]);

    // Missing Authorization -> 401 application/problem+json
    let resp = f
        .app
        .clone()
        .oneshot(Request::get("/v1/auth/ping").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "application/problem+json"
    );

    let ts = now_unix();

    // Wrong signature -> 401
    let resp = f
        .app
        .clone()
        .oneshot(
            Request::get("/v1/auth/ping")
                .header(header::AUTHORIZATION, format!("Bearer {}", f.full_key))
                .header("x-timestamp", ts.to_string())
                .header("x-signature", "0000000000000000")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Stale timestamp (> 300s) -> 401
    let stale_ts = ts - 400;
    let stale_sig = sign_request(&f.secret, "GET", "/v1/auth/ping", stale_ts, b"");
    let resp = f
        .app
        .clone()
        .oneshot(
            Request::get("/v1/auth/ping")
                .header(header::AUTHORIZATION, format!("Bearer {}", f.full_key))
                .header("x-timestamp", stale_ts.to_string())
                .header("x-signature", stale_sig)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Missing write scope on POST /v1/auth/echo -> 403
    let body = br#"{"message":"hi"}"#;
    let sig_echo = sign_request(&f.secret, "POST", "/v1/auth/echo", ts, body);
    let resp = f
        .app
        .clone()
        .oneshot(
            Request::post("/v1/auth/echo")
                .header(header::AUTHORIZATION, format!("Bearer {}", f.full_key))
                .header("x-timestamp", ts.to_string())
                .header("x-signature", sig_echo)
                .header("idempotency-key", "key-scope")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(&body[..]))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Valid signed GET /v1/auth/ping -> 200 + RateLimit headers
    let sig = sign_request(&f.secret, "GET", "/v1/auth/ping", ts, b"");
    let resp = f
        .app
        .oneshot(
            Request::get("/v1/auth/ping")
                .header(header::AUTHORIZATION, format!("Bearer {}", f.full_key))
                .header("x-timestamp", ts.to_string())
                .header("x-signature", sig)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.headers().contains_key("ratelimit-limit"));
    assert!(resp.headers().contains_key("x-request-id"));
    let json = read_json(resp).await;
    assert_eq!(json["ok"], true);
    assert_eq!(json["tenant_id"], f.tenant_id.to_string());
}

#[tokio::test]
async fn idempotency_replay_and_conflict() {
    let f = setup("dev", vec!["sessions:write".to_owned()]);
    let ts = now_unix();
    let body1 = br#"{"message":"hello"}"#;
    let sig1 = sign_request(&f.secret, "POST", "/v1/auth/echo", ts, body1);

    // Missing Idempotency-Key -> 422
    let resp = f
        .app
        .clone()
        .oneshot(
            Request::post("/v1/auth/echo")
                .header(header::AUTHORIZATION, format!("Bearer {}", f.full_key))
                .header("x-timestamp", ts.to_string())
                .header("x-signature", sig1.clone())
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(&body1[..]))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // First valid POST -> 200
    let resp1 = f
        .app
        .clone()
        .oneshot(
            Request::post("/v1/auth/echo")
                .header(header::AUTHORIZATION, format!("Bearer {}", f.full_key))
                .header("x-timestamp", ts.to_string())
                .header("x-signature", sig1.clone())
                .header("idempotency-key", "idem-1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(&body1[..]))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);
    let json1 = read_json(resp1).await;

    // Replay same key + same body -> identical 200
    let resp2 = f
        .app
        .clone()
        .oneshot(
            Request::post("/v1/auth/echo")
                .header(header::AUTHORIZATION, format!("Bearer {}", f.full_key))
                .header("x-timestamp", ts.to_string())
                .header("x-signature", sig1)
                .header("idempotency-key", "idem-1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(&body1[..]))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    assert_eq!(read_json(resp2).await, json1);

    // Same key + different body -> 409 idempotency-mismatch
    let body2 = br#"{"message":"different"}"#;
    let sig2 = sign_request(&f.secret, "POST", "/v1/auth/echo", ts, body2);
    let resp3 = f
        .app
        .oneshot(
            Request::post("/v1/auth/echo")
                .header(header::AUTHORIZATION, format!("Bearer {}", f.full_key))
                .header("x-timestamp", ts.to_string())
                .header("x-signature", sig2)
                .header("idempotency-key", "idem-1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(&body2[..]))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp3.status(), StatusCode::CONFLICT);
    let err_json = read_json(resp3).await;
    assert_eq!(
        err_json["type"],
        "https://docs.ekyc.local/errors/idempotency-mismatch"
    );
}

#[tokio::test]
async fn session_token_auth_cases() {
    let f = setup("dev", vec![]);
    let sid = SessionId::new();
    let other_sid = SessionId::new();
    let tok = f
        .issuer
        .issue(&sid, &f.tenant_id, &["capture"], Duration::from_secs(300))
        .unwrap();

    // Valid token + matching session path -> 200
    let resp = f
        .app
        .clone()
        .oneshot(
            Request::get(format!("/v1/sessions/{sid}/ping"))
                .header(header::AUTHORIZATION, format!("Bearer {tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Valid token for wrong session ID -> 403
    let resp = f
        .app
        .clone()
        .oneshot(
            Request::get(format!("/v1/sessions/{other_sid}/ping"))
                .header(header::AUTHORIZATION, format!("Bearer {tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Tampered token -> 401
    let resp = f
        .app
        .oneshot(
            Request::get(format!("/v1/sessions/{sid}/ping"))
                .header(header::AUTHORIZATION, "Bearer v4.public.tampered")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn docs_routes_hidden_in_prod() {
    let dev = setup("dev", vec![]);
    let resp = dev
        .app
        .oneshot(Request::get("/docs").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let prod = setup("prod", vec![]);
    let resp = prod
        .app
        .oneshot(Request::get("/docs").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}
