#![allow(clippy::unwrap_used)]

use api::build_router;
use api::middleware::rate_limit::InMemoryRateLimiter;
use api::queue::InMemoryJobQueue;
use api::settings::Settings;
use api::state::{
    AlwaysReadyProbe, AppState, InMemoryAuthStore, InMemoryBlobStore, InMemoryIdempotencyStore,
    InMemorySessionStore, SessionStore,
};
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ekyc_core::{CheckResultId, CredentialId, SessionId, TenantId};
use ekyc_security::apikey::generate_api_key;
use ekyc_security::hmac_sig::{sign_capture_mac, sign_request};
use ekyc_security::kms::{Kms, LocalKms};
use ekyc_security::token::{SessionTokenIssuer, SessionTokenVerifier};
use ekyc_storage::credentials::CredentialRecord;
use ekyc_storage::results::{CheckResultRecord, DecisionRecord};
use ekyc_storage::tenants::TenantRecord;
use http_body_util::BodyExt;
use image::codecs::jpeg::JpegEncoder;
use image::codecs::png::PngEncoder;
use image::{ColorType, ImageEncoder};
use serde_json::json;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use time::{Duration, OffsetDateTime};
use tower::ServiceExt;

struct TestEnv {
    app: axum::Router,
    session_store: Arc<InMemorySessionStore>,
    blob_store: Arc<InMemoryBlobStore>,
    job_queue: Arc<InMemoryJobQueue>,
    auth_store: Arc<InMemoryAuthStore>,
    tenant_id: TenantId,
    full_key: String,
    secret: String,
    issuer: SessionTokenIssuer,
}

fn setup_env(scopes: Vec<String>, allow_unmask_nik: bool) -> TestEnv {
    let auth_store = Arc::new(InMemoryAuthStore::default());
    let session_store = Arc::new(InMemorySessionStore::default());
    let kms_concrete = Arc::new(LocalKms::from_bytes([42u8; 32]));
    let kms: Arc<dyn Kms> = kms_concrete.clone();
    let blob_store = Arc::new(InMemoryBlobStore::new(kms.clone()));
    let job_queue = Arc::new(InMemoryJobQueue::default());

    let tenant_id = TenantId::new();
    session_store.insert_tenant(TenantRecord {
        id: tenant_id,
        name: "acme-fin".to_owned(),
        kek_ref: "local:test-kek".to_owned(),
        retention_days: 30,
        default_policy: "default-financial@1".to_owned(),
        webhook_url: Some("https://webhook.example.com/ekyc".to_owned()),
        webhook_secret: Some("whsec_test".to_owned()),
        allow_unmask_nik,
        created_at: OffsetDateTime::now_utc(),
    });

    let generated = generate_api_key("dev").unwrap();
    auth_store.insert(CredentialRecord {
        id: CredentialId::new(),
        tenant_id,
        key_prefix: generated.key_prefix,
        secret_hash: generated.secret_hash,
        scopes,
        created_at: OffsetDateTime::now_utc(),
        revoked_at: None,
    });

    let issuer = SessionTokenIssuer::generate("k1").unwrap();
    let verifier = SessionTokenVerifier::with_key("k1", issuer.public_key().unwrap());

    let state = AppState {
        auth_store: auth_store.clone(),
        idempotency_store: Arc::new(InMemoryIdempotencyStore::default()),
        session_store: session_store.clone(),
        blob_store: blob_store.clone(),
        kms,
        job_queue: job_queue.clone(),
        rate_limiter: Arc::new(InMemoryRateLimiter::default()),
        readiness: Arc::new(AlwaysReadyProbe),
        token_issuer: issuer.clone(),
        token_verifier: verifier,
        prometheus: None,
        settings: Settings::default(),
    };

    TestEnv {
        app: build_router(state),
        session_store,
        blob_store,
        job_queue,
        auth_store,
        tenant_id,
        full_key: generated.full_key.into_inner(),
        secret: generated.secret.into_inner(),
        issuer,
    }
}

fn add_tenant_with_key(
    env: &TestEnv,
    scopes: Vec<String>,
    allow_unmask_nik: bool,
) -> (TenantId, String, String) {
    let tid = TenantId::new();
    env.session_store.insert_tenant(TenantRecord {
        id: tid,
        name: "other-tenant".to_owned(),
        kek_ref: "local:other-kek".to_owned(),
        retention_days: 30,
        default_policy: "default-financial@1".to_owned(),
        webhook_url: None,
        webhook_secret: None,
        allow_unmask_nik,
        created_at: OffsetDateTime::now_utc(),
    });
    let generated = generate_api_key("dev").unwrap();
    env.auth_store.insert(CredentialRecord {
        id: CredentialId::new(),
        tenant_id: tid,
        key_prefix: generated.key_prefix,
        secret_hash: generated.secret_hash,
        scopes,
        created_at: OffsetDateTime::now_utc(),
        revoked_at: None,
    });
    (
        tid,
        generated.full_key.into_inner(),
        generated.secret.into_inner(),
    )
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

fn signed_api_request(
    method: Method,
    path: &str,
    full_key: &str,
    secret: &str,
    body: &[u8],
    idem_key: Option<&str>,
) -> Request<Body> {
    let ts = now_unix();
    let sig = sign_request(secret, method.as_str(), path, ts, body);
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(header::AUTHORIZATION, format!("Bearer {full_key}"))
        .header("x-timestamp", ts.to_string())
        .header("x-signature", sig);
    if let Some(k) = idem_key {
        builder = builder.header("idempotency-key", k);
    }
    if !body.is_empty() {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
    }
    builder.body(Body::from(body.to_vec())).unwrap()
}

fn make_sharp_jpeg(w: u32, h: u32) -> Vec<u8> {
    let mut data = Vec::with_capacity((w * h * 3) as usize);
    for y in 0..h {
        for x in 0..w {
            let checker = ((x / 8) + (y / 8)) % 2 == 0;
            if checker {
                data.extend_from_slice(&[210, 210, 210]);
            } else {
                data.extend_from_slice(&[40, 60, 80]);
            }
        }
    }
    let mut out = Vec::new();
    JpegEncoder::new_with_quality(&mut out, 90)
        .write_image(&data, w, h, ColorType::Rgb8.into())
        .unwrap();
    out
}

fn make_solid_png(w: u32, h: u32, rgb: [u8; 3]) -> Vec<u8> {
    let mut data = Vec::with_capacity((w * h * 3) as usize);
    for _ in 0..(w * h) {
        data.extend_from_slice(&rgb);
    }
    let mut out = Vec::new();
    PngEncoder::new(&mut out)
        .write_image(&data, w, h, ColorType::Rgb8.into())
        .unwrap();
    out
}

struct MultipartBuilder {
    boundary: String,
    buf: Vec<u8>,
}

impl MultipartBuilder {
    fn new() -> Self {
        Self {
            boundary: "----ekycTestBoundary987654321".to_owned(),
            buf: Vec::new(),
        }
    }

    fn text(&mut self, name: &str, value: &str) {
        self.buf
            .extend_from_slice(format!("--{}\r\n", self.boundary).as_bytes());
        self.buf.extend_from_slice(
            format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n").as_bytes(),
        );
        self.buf.extend_from_slice(value.as_bytes());
        self.buf.extend_from_slice(b"\r\n");
    }

    fn file(&mut self, name: &str, filename: &str, content_type: &str, bytes: &[u8]) {
        self.buf
            .extend_from_slice(format!("--{}\r\n", self.boundary).as_bytes());
        self.buf.extend_from_slice(
            format!(
                "Content-Disposition: form-data; name=\"{name}\"; filename=\"{filename}\"\r\nContent-Type: {content_type}\r\n\r\n"
            )
            .as_bytes(),
        );
        self.buf.extend_from_slice(bytes);
        self.buf.extend_from_slice(b"\r\n");
    }

    fn finish(mut self) -> (String, Vec<u8>) {
        self.buf
            .extend_from_slice(format!("--{}--\r\n", self.boundary).as_bytes());
        (
            format!("multipart/form-data; boundary={}", self.boundary),
            self.buf,
        )
    }
}

async fn create_test_session(
    env: &TestEnv,
    workflow: &str,
    extra: Option<serde_json::Value>,
) -> (String, String) {
    let mut payload = json!({
        "reference_id": "user-123",
        "workflow": workflow,
    });
    if let Some(serde_json::Value::Object(map)) = extra {
        for (k, v) in map {
            payload[k] = v;
        }
    }
    let body = serde_json::to_vec(&payload).unwrap();
    let req = signed_api_request(
        Method::POST,
        "/v1/sessions",
        &env.full_key,
        &env.secret,
        &body,
        Some(&format!("idem-{}", SessionId::new())),
    );
    let resp = env.app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let j = read_json(resp).await;
    (
        j["id"].as_str().unwrap().to_owned(),
        j["session_token"].as_str().unwrap().to_owned(),
    )
}

async fn fetch_challenge(env: &TestEnv, sid: &str, token: &str) -> (Vec<u8>, [u8; 32]) {
    let resp = env
        .app
        .clone()
        .oneshot(
            Request::get(format!("/v1/sessions/{sid}/challenge"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let j = read_json(resp).await;
    let nonce = URL_SAFE_NO_PAD
        .decode(j["nonce"].as_str().unwrap())
        .unwrap();
    let key_vec = URL_SAFE_NO_PAD
        .decode(j["capture_key"].as_str().unwrap())
        .unwrap();
    let key: [u8; 32] = key_vec.try_into().unwrap();
    (nonce, key)
}

#[tokio::test]
async fn create_session_validation_and_idempotency() {
    let env = setup_env(
        vec!["sessions:write".to_owned(), "sessions:read".to_owned()],
        false,
    );

    // Malformed JSON -> 400 problem+json
    let req = signed_api_request(
        Method::POST,
        "/v1/sessions",
        &env.full_key,
        &env.secret,
        b"{bad json",
        Some("idem-bad-json"),
    );
    let resp = env.app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "application/problem+json"
    );

    // Invalid workflow, ttl_seconds, locale, metadata > 4096, reference_id empty -> 422
    let big_meta = "x".repeat(4200);
    let invalid_body = serde_json::to_vec(&json!({
        "reference_id": "",
        "workflow": "ktp_signature",
        "ttl_seconds": 100,
        "locale": "fr-FR",
        "metadata": { "blob": big_meta }
    }))
    .unwrap();
    let req = signed_api_request(
        Method::POST,
        "/v1/sessions",
        &env.full_key,
        &env.secret,
        &invalid_body,
        Some("idem-invalid"),
    );
    let resp = env.app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let err = read_json(resp).await;
    assert_eq!(err["type"], "https://docs.ekyc.local/errors/validation");
    let fields: Vec<&str> = err["errors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["field"].as_str().unwrap())
        .collect();
    assert!(fields.contains(&"reference_id"));
    assert!(fields.contains(&"workflow"));
    assert!(fields.contains(&"ttl_seconds"));
    assert!(fields.contains(&"locale"));
    assert!(fields.contains(&"metadata"));

    // selfie_only without subject_ref -> 422
    let missing_sub = serde_json::to_vec(&json!({
        "reference_id": "u-1",
        "workflow": "selfie_only"
    }))
    .unwrap();
    let resp = env
        .app
        .clone()
        .oneshot(signed_api_request(
            Method::POST,
            "/v1/sessions",
            &env.full_key,
            &env.secret,
            &missing_sub,
            Some("idem-selfie-only"),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // Valid session creation + idempotency replay + mismatch
    let valid_body = serde_json::to_vec(&json!({
        "reference_id": "user-42",
        "workflow": "ktp_selfie",
        "ttl_seconds": 1800,
        "locale": "en-US",
        "metadata": { "flow": "onboarding" }
    }))
    .unwrap();
    let resp1 = env
        .app
        .clone()
        .oneshot(signed_api_request(
            Method::POST,
            "/v1/sessions",
            &env.full_key,
            &env.secret,
            &valid_body,
            Some("idem-create-1"),
        ))
        .await
        .unwrap();
    assert_eq!(resp1.status(), StatusCode::CREATED);
    let j1 = read_json(resp1).await;
    assert!(j1["id"].as_str().unwrap().starts_with("ses_"));
    assert_eq!(j1["status"], "created");
    assert!(
        j1["session_token"]
            .as_str()
            .unwrap()
            .starts_with("v4.public.")
    );
    assert!(
        j1["hosted_url"]
            .as_str()
            .unwrap()
            .contains(j1["id"].as_str().unwrap())
    );

    // Audit log recorded
    let audits = env.session_store.audit_entries();
    assert!(audits.iter().any(|a| a.action == "session.created"));

    // Replay returns identical response
    let resp2 = env
        .app
        .clone()
        .oneshot(signed_api_request(
            Method::POST,
            "/v1/sessions",
            &env.full_key,
            &env.secret,
            &valid_body,
            Some("idem-create-1"),
        ))
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::CREATED);
    assert_eq!(read_json(resp2).await, j1);

    // Same key, different body -> 409 idempotency-mismatch
    let diff_body = serde_json::to_vec(&json!({
        "reference_id": "user-99",
        "workflow": "ktp_only"
    }))
    .unwrap();
    let resp3 = env
        .app
        .clone()
        .oneshot(signed_api_request(
            Method::POST,
            "/v1/sessions",
            &env.full_key,
            &env.secret,
            &diff_body,
            Some("idem-create-1"),
        ))
        .await
        .unwrap();
    assert_eq!(resp3.status(), StatusCode::CONFLICT);
    assert_eq!(
        read_json(resp3).await["type"],
        "https://docs.ekyc.local/errors/idempotency-mismatch"
    );
}

#[tokio::test]
async fn get_session_and_tenant_isolation() {
    let env = setup_env(
        vec!["sessions:write".to_owned(), "sessions:read".to_owned()],
        false,
    );
    let (sid, _) = create_test_session(&env, "ktp_selfie", None).await;

    let resp = env
        .app
        .clone()
        .oneshot(signed_api_request(
            Method::GET,
            &format!("/v1/sessions/{sid}"),
            &env.full_key,
            &env.secret,
            b"",
            None,
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let j = read_json(resp).await;
    assert_eq!(j["id"], sid);
    assert_eq!(j["status"], "created");
    assert_eq!(j["reference_id"], "user-123");
    assert_eq!(j["workflow"], "ktp_selfie");
    assert!(j["completed_at"].is_null());

    // Tenant B cannot see Tenant A's session -> 404
    let (_tid_b, key_b, sec_b) = add_tenant_with_key(&env, vec!["sessions:read".to_owned()], false);
    let resp_b = env
        .app
        .clone()
        .oneshot(signed_api_request(
            Method::GET,
            &format!("/v1/sessions/{sid}"),
            &key_b,
            &sec_b,
            b"",
            None,
        ))
        .await
        .unwrap();
    assert_eq!(resp_b.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn get_result_pending_and_nik_masking() {
    let env = setup_env(
        vec![
            "sessions:write".to_owned(),
            "sessions:read".to_owned(),
            "pii:read".to_owned(),
        ],
        false,
    );
    let (sid_str, _) = create_test_session(&env, "ktp_selfie", None).await;
    let sid = SessionId::from_str(&sid_str).unwrap();

    // Pending session -> 200 with decision: null
    let resp = env
        .app
        .clone()
        .oneshot(signed_api_request(
            Method::GET,
            &format!("/v1/sessions/{sid}/result"),
            &env.full_key,
            &env.secret,
            b"",
            None,
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let pending = read_json(resp).await;
    assert!(pending["decision"].is_null());

    // Populate check_results and decision
    env.session_store.insert_check_result(CheckResultRecord {
        id: CheckResultId::new(),
        tenant_id: env.tenant_id,
        session_id: sid,
        module: "ocr_extract".to_owned(),
        status: "pass".to_owned(),
        model_name: "ppocr".to_owned(),
        model_version: "v4".to_owned(),
        model_sha256: vec![0; 32],
        score: Some(0.97),
        passed: Some(true),
        reason_codes: vec![],
        details: json!({
            "fields": {
                "nik": { "value": "3171011204950001", "confidence": 0.99 },
                "name": { "value": "BUDI SANTOSO", "confidence": 0.97 }
            }
        }),
        latency_ms: 120,
        created_at: OffsetDateTime::now_utc(),
    });
    env.session_store.insert_check_result(CheckResultRecord {
        id: CheckResultId::new(),
        tenant_id: env.tenant_id,
        session_id: sid,
        module: "nik_validate".to_owned(),
        status: "pass".to_owned(),
        model_name: "none".to_owned(),
        model_version: "1".to_owned(),
        model_sha256: vec![0; 32],
        score: Some(1.0),
        passed: Some(true),
        reason_codes: vec![],
        details: json!({
            "valid": true,
            "dob_match": true,
            "gender_match": true,
            "address_match": true
        }),
        latency_ms: 2,
        created_at: OffsetDateTime::now_utc(),
    });
    env.session_store.insert_decision(DecisionRecord {
        session_id: sid,
        tenant_id: env.tenant_id,
        outcome: "approved".to_owned(),
        risk_score: 10,
        reason_codes: vec![],
        policy: "default-financial@1".to_owned(),
        decided_by: "engine".to_owned(),
        decided_at: OffsetDateTime::now_utc(),
    });

    // Default -> masked NIK, registry_verified: false
    let r_masked = read_json(
        env.app
            .clone()
            .oneshot(signed_api_request(
                Method::GET,
                &format!("/v1/sessions/{sid}/result"),
                &env.full_key,
                &env.secret,
                b"",
                None,
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(r_masked["decision"]["outcome"], "approved");
    assert_eq!(
        r_masked["document"]["fields"]["nik"]["value"],
        "3171********0001"
    );
    assert_eq!(
        r_masked["document"]["validation"]["registry_verified"],
        false
    );

    // Tenant has allow_unmask_nik = false -> ?unmask=nik ignored
    let r_denied = read_json(
        env.app
            .clone()
            .oneshot(signed_api_request(
                Method::GET,
                &format!("/v1/sessions/{sid}/result?unmask=nik"),
                &env.full_key,
                &env.secret,
                b"",
                None,
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(
        r_denied["document"]["fields"]["nik"]["value"],
        "3171********0001"
    );

    // Tenant with allow_unmask_nik = true AND pii:read scope -> unmasked NIK
    let env2 = setup_env(
        vec![
            "sessions:write".to_owned(),
            "sessions:read".to_owned(),
            "pii:read".to_owned(),
        ],
        true,
    );
    let (sid2_str, _) = create_test_session(&env2, "ktp_only", None).await;
    let sid2 = SessionId::from_str(&sid2_str).unwrap();
    env2.session_store.insert_check_result(CheckResultRecord {
        id: CheckResultId::new(),
        tenant_id: env2.tenant_id,
        session_id: sid2,
        module: "ocr_extract".to_owned(),
        status: "pass".to_owned(),
        model_name: "ppocr".to_owned(),
        model_version: "v4".to_owned(),
        model_sha256: vec![0; 32],
        score: Some(0.97),
        passed: Some(true),
        reason_codes: vec![],
        details: json!({
            "fields": {
                "nik": { "value": "3171011204950001", "confidence": 0.99 }
            }
        }),
        latency_ms: 100,
        created_at: OffsetDateTime::now_utc(),
    });
    let r_unmasked = read_json(
        env2.app
            .clone()
            .oneshot(signed_api_request(
                Method::GET,
                &format!("/v1/sessions/{sid2}/result?unmask=nik"),
                &env2.full_key,
                &env2.secret,
                b"",
                None,
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(
        r_unmasked["document"]["fields"]["nik"]["value"],
        "3171011204950001"
    );
    assert_eq!(
        r_unmasked["document"]["validation"]["registry_verified"],
        false
    );
}

#[tokio::test]
async fn cancel_and_delete_data_lifecycle() {
    let env = setup_env(
        vec!["sessions:write".to_owned(), "sessions:read".to_owned()],
        false,
    );
    let (sid_str, token) = create_test_session(&env, "ktp_only", None).await;
    let sid = SessionId::from_str(&sid_str).unwrap();
    let (nonce, key) = fetch_challenge(&env, &sid_str, &token).await;

    // Upload doc
    let img = make_sharp_jpeg(400, 260);
    let ts = now_unix();
    let mac = sign_capture_mac(&key, &nonce, &img, ts);
    let mut mp = MultipartBuilder::new();
    mp.text("side", "front");
    mp.file("image", "ktp.jpg", "image/jpeg", &img);
    let (ct, body) = mp.finish();
    let resp = env
        .app
        .clone()
        .oneshot(
            Request::post(format!("/v1/sessions/{sid_str}/document"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header("x-timestamp", ts.to_string())
                .header("x-capture-mac", mac)
                .header(header::CONTENT_TYPE, ct)
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);

    let arts = env
        .session_store
        .list_artifacts(&env.tenant_id, &sid)
        .await
        .unwrap();
    assert_eq!(arts.len(), 1);
    let obj_key = arts[0].object_key.clone();
    let raw_cipher = env.blob_store.get_raw_bytes(&obj_key).unwrap();
    assert_ne!(raw_cipher, img);

    // Cancel from capturing -> 200
    let cancel_resp = env
        .app
        .clone()
        .oneshot(signed_api_request(
            Method::POST,
            &format!("/v1/sessions/{sid_str}/cancel"),
            &env.full_key,
            &env.secret,
            b"",
            Some("idem-cancel-1"),
        ))
        .await
        .unwrap();
    assert_eq!(cancel_resp.status(), StatusCode::OK);
    let cancelled = read_json(cancel_resp).await;
    assert_eq!(cancelled["status"], "cancelled");
    assert!(!cancelled["completed_at"].is_null());

    // Cancel again -> 409 invalid-state
    let cancel_again = env
        .app
        .clone()
        .oneshot(signed_api_request(
            Method::POST,
            &format!("/v1/sessions/{sid_str}/cancel"),
            &env.full_key,
            &env.secret,
            b"",
            Some("idem-cancel-2"),
        ))
        .await
        .unwrap();
    assert_eq!(cancel_again.status(), StatusCode::CONFLICT);
    assert_eq!(
        read_json(cancel_again).await["type"],
        "https://docs.ekyc.local/errors/invalid-state"
    );

    // Delete data -> 204, blob removed, artifacts soft-deleted, audit appended
    let del_resp = env
        .app
        .clone()
        .oneshot(signed_api_request(
            Method::DELETE,
            &format!("/v1/sessions/{sid_str}/data"),
            &env.full_key,
            &env.secret,
            b"",
            None,
        ))
        .await
        .unwrap();
    assert_eq!(del_resp.status(), StatusCode::NO_CONTENT);
    assert!(env.blob_store.get_raw_bytes(&obj_key).is_none());
    assert!(
        env.session_store
            .list_artifacts(&env.tenant_id, &sid)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        env.session_store
            .audit_entries()
            .iter()
            .any(|a| a.action == "session.data_deleted")
    );
}

#[tokio::test]
async fn challenge_rotation_and_expired_session() {
    let env = setup_env(vec!["sessions:write".to_owned()], false);
    let (sid_str, token) = create_test_session(&env, "ktp_selfie", None).await;
    let sid = SessionId::from_str(&sid_str).unwrap();

    // First challenge -> moves created -> capturing
    let (nonce1, key1) = fetch_challenge(&env, &sid_str, &token).await;
    let rec = env
        .session_store
        .get_session(&env.tenant_id, &sid)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rec.challenge_steps.as_ref().unwrap().len(), 3);

    // Second challenge -> rotates key, old MAC rejected
    let (_nonce2, _key2) = fetch_challenge(&env, &sid_str, &token).await;
    let img = make_sharp_jpeg(400, 260);
    let ts = now_unix();
    let stale_mac = sign_capture_mac(&key1, &nonce1, &img, ts);
    let mut mp = MultipartBuilder::new();
    mp.text("side", "front");
    mp.file("image", "ktp.jpg", "image/jpeg", &img);
    let (ct, body) = mp.finish();
    let resp = env
        .app
        .clone()
        .oneshot(
            Request::post(format!("/v1/sessions/{sid_str}/document"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header("x-timestamp", ts.to_string())
                .header("x-capture-mac", stale_mac)
                .header(header::CONTENT_TYPE, ct)
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Expire session -> challenge & submit return 410 session-expired
    env.session_store.set_session_expires_at(
        &env.tenant_id,
        &sid,
        OffsetDateTime::now_utc() - Duration::seconds(5),
    );
    let ch_exp = env
        .app
        .clone()
        .oneshot(
            Request::get(format!("/v1/sessions/{sid_str}/challenge"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ch_exp.status(), StatusCode::GONE);
    assert_eq!(
        read_json(ch_exp).await["type"],
        "https://docs.ekyc.local/errors/session-expired"
    );

    let sub_exp = env
        .app
        .clone()
        .oneshot(
            Request::post(format!("/v1/sessions/{sid_str}/submit"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sub_exp.status(), StatusCode::GONE);
}

#[tokio::test]
async fn document_upload_validation_quality_and_reupload() {
    let env = setup_env(vec!["sessions:write".to_owned()], false);
    let (sid_str, token) = create_test_session(&env, "ktp_only", None).await;
    let sid = SessionId::from_str(&sid_str).unwrap();
    let (nonce, key) = fetch_challenge(&env, &sid_str, &token).await;
    let ts = now_unix();

    // 1. Oversized (> 10 MB) -> 413
    let huge = vec![0xFFu8; 10 * 1024 * 1024 + 128];
    let mut mp = MultipartBuilder::new();
    mp.text("side", "front");
    mp.file("image", "huge.jpg", "image/jpeg", &huge);
    let (ct, body) = mp.finish();
    let resp = env
        .app
        .clone()
        .oneshot(
            Request::post(format!("/v1/sessions/{sid_str}/document"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header("x-timestamp", ts.to_string())
                .header("x-capture-mac", "0000")
                .header(header::CONTENT_TYPE, ct)
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // 2. Non-image MIME -> 415
    let raw_txt = b"not a real image payload";
    let mac = sign_capture_mac(&key, &nonce, raw_txt, ts);
    let mut mp = MultipartBuilder::new();
    mp.text("side", "front");
    mp.file("image", "bad.txt", "text/plain", raw_txt);
    let (ct, body) = mp.finish();
    let resp = env
        .app
        .clone()
        .oneshot(
            Request::post(format!("/v1/sessions/{sid_str}/document"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header("x-timestamp", ts.to_string())
                .header("x-capture-mac", mac)
                .header(header::CONTENT_TYPE, ct)
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // 3. Corrupt JPEG magic bytes -> 422
    let corrupt = b"\xFF\xD8\xFF\xE0not-a-valid-jpeg-stream";
    let mac = sign_capture_mac(&key, &nonce, corrupt, ts);
    let mut mp = MultipartBuilder::new();
    mp.text("side", "front");
    mp.file("image", "corrupt.jpg", "image/jpeg", corrupt);
    let (ct, body) = mp.finish();
    let resp = env
        .app
        .clone()
        .oneshot(
            Request::post(format!("/v1/sessions/{sid_str}/document"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header("x-timestamp", ts.to_string())
                .header("x-capture-mac", mac)
                .header(header::CONTENT_TYPE, ct)
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // 4. Tiny + flat PNG -> 201 with quality.ok == false & issues [too_small, blur]
    let tiny = make_solid_png(120, 80, [120, 120, 120]);
    let mac = sign_capture_mac(&key, &nonce, &tiny, ts);
    let mut mp = MultipartBuilder::new();
    mp.text("side", "front");
    mp.file("image", "tiny.png", "image/png", &tiny);
    let (ct, body) = mp.finish();
    let resp = env
        .app
        .clone()
        .oneshot(
            Request::post(format!("/v1/sessions/{sid_str}/document"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header("x-timestamp", ts.to_string())
                .header("x-capture-mac", mac)
                .header(header::CONTENT_TYPE, ct)
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let j_tiny = read_json(resp).await;
    assert_eq!(j_tiny["quality"]["ok"], false);
    let issues: Vec<&str> = j_tiny["quality"]["issues"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(issues.contains(&"too_small"));
    assert!(issues.contains(&"blur"));

    // 5. Re-upload sharp JPEG -> replaces prior doc_front
    let sharp = make_sharp_jpeg(480, 300);
    let mac = sign_capture_mac(&key, &nonce, &sharp, ts);
    let mut mp = MultipartBuilder::new();
    mp.text("side", "front");
    mp.text(
        "capture_signals",
        r#"{"channel":"web","sdk_version":"1.0.0"}"#,
    );
    mp.file("image", "sharp.jpg", "image/jpeg", &sharp);
    let (ct, body) = mp.finish();
    let resp = env
        .app
        .clone()
        .oneshot(
            Request::post(format!("/v1/sessions/{sid_str}/document"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header("x-timestamp", ts.to_string())
                .header("x-capture-mac", mac)
                .header(header::CONTENT_TYPE, ct)
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let j_sharp = read_json(resp).await;
    assert_eq!(j_sharp["quality"]["ok"], true);
    assert_ne!(j_sharp["artifact_id"], j_tiny["artifact_id"]);

    let active = env
        .session_store
        .list_artifacts(&env.tenant_id, &sid)
        .await
        .unwrap();
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].id.to_string(), j_sharp["artifact_id"]);

    let updated_ses = env
        .session_store
        .get_session(&env.tenant_id, &sid)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(updated_ses.capture_channel.as_deref(), Some("web"));
}

#[tokio::test]
async fn selfie_upload_and_submit_full_flow() {
    let env = setup_env(
        vec!["sessions:write".to_owned(), "sessions:read".to_owned()],
        false,
    );
    let (sid_str, token) = create_test_session(&env, "ktp_selfie", None).await;
    let (nonce, key) = fetch_challenge(&env, &sid_str, &token).await;
    let ts = now_unix();

    // Submit before uploads -> 409 incomplete-capture
    let resp_inc = env
        .app
        .clone()
        .oneshot(
            Request::post(format!("/v1/sessions/{sid_str}/submit"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_inc.status(), StatusCode::CONFLICT);
    assert_eq!(
        read_json(resp_inc).await["type"],
        "https://docs.ekyc.local/errors/incomplete-capture"
    );

    // Upload document
    let doc_img = make_sharp_jpeg(480, 300);
    let doc_mac = sign_capture_mac(&key, &nonce, &doc_img, ts);
    let mut mp_doc = MultipartBuilder::new();
    mp_doc.text("side", "front");
    mp_doc.file("image", "ktp.jpg", "image/jpeg", &doc_img);
    let (ct, body) = mp_doc.finish();
    let doc_resp = env
        .app
        .clone()
        .oneshot(
            Request::post(format!("/v1/sessions/{sid_str}/document"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header("x-timestamp", ts.to_string())
                .header("x-capture-mac", doc_mac)
                .header(header::CONTENT_TYPE, ct)
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(doc_resp.status(), StatusCode::CREATED);

    // Selfie with PNG instead of JPEG -> 415
    let png = make_solid_png(160, 160, [100, 100, 100]);
    let mut mp_png = MultipartBuilder::new();
    for _ in 0..3 {
        mp_png.file("frames[]", "f.png", "image/png", &png);
    }
    mp_png.text(
        "frame_meta",
        r#"[{"index":0,"ts_ms":0,"step":"neutral"},{"index":1,"ts_ms":100,"step":"blink"},{"index":2,"ts_ms":200,"step":"turn_left"}]"#,
    );
    let (ct, body) = mp_png.finish();
    let mut concat = Vec::new();
    for _ in 0..3 {
        concat.extend_from_slice(&png);
    }
    let png_mac = sign_capture_mac(&key, &nonce, &concat, ts);
    let resp_png = env
        .app
        .clone()
        .oneshot(
            Request::post(format!("/v1/sessions/{sid_str}/selfie"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header("x-timestamp", ts.to_string())
                .header("x-capture-mac", png_mac)
                .header(header::CONTENT_TYPE, ct)
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_png.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // Valid 3 JPEG selfie frames with per-frame comma-separated X-Capture-Mac -> 201
    let f0 = make_sharp_jpeg(200, 200);
    let f1 = make_sharp_jpeg(200, 200);
    let f2 = make_sharp_jpeg(200, 200);
    let macs = format!(
        "{},{},{}",
        sign_capture_mac(&key, &nonce, &f0, ts),
        sign_capture_mac(&key, &nonce, &f1, ts),
        sign_capture_mac(&key, &nonce, &f2, ts),
    );
    let mut mp_selfie = MultipartBuilder::new();
    mp_selfie.file("frames[]", "f0.jpg", "image/jpeg", &f0);
    mp_selfie.file("frames[]", "f1.jpg", "image/jpeg", &f1);
    mp_selfie.file("frames[]", "f2.jpg", "image/jpeg", &f2);
    mp_selfie.text(
        "frame_meta",
        r#"[{"index":0,"ts_ms":0,"step":"neutral"},{"index":1,"ts_ms":200,"step":"blink"},{"index":2,"ts_ms":400,"step":"turn_left"}]"#,
    );
    mp_selfie.text("capture_signals", r#"{"channel":"android_native"}"#);
    let (ct, body) = mp_selfie.finish();
    let selfie_resp = env
        .app
        .clone()
        .oneshot(
            Request::post(format!("/v1/sessions/{sid_str}/selfie"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header("x-timestamp", ts.to_string())
                .header("x-capture-mac", macs)
                .header(header::CONTENT_TYPE, ct)
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(selfie_resp.status(), StatusCode::CREATED);
    let j_selfie = read_json(selfie_resp).await;
    assert_eq!(j_selfie["artifact_ids"].as_array().unwrap().len(), 3);
    assert_eq!(j_selfie["face_found"], true);

    // Submit -> 202 + job enqueued
    let submit_resp = env
        .app
        .clone()
        .oneshot(
            Request::post(format!("/v1/sessions/{sid_str}/submit"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(submit_resp.status(), StatusCode::ACCEPTED);
    assert_eq!(read_json(submit_resp).await["status"], "submitted");
    let jobs = env.job_queue.jobs();
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].session_id.to_string(), sid_str);

    // Upload after submit -> 409 invalid-state
    let mut mp_after = MultipartBuilder::new();
    mp_after.text("side", "front");
    mp_after.file("image", "ktp.jpg", "image/jpeg", &doc_img);
    let (ct, body) = mp_after.finish();
    let after_resp = env
        .app
        .clone()
        .oneshot(
            Request::post(format!("/v1/sessions/{sid_str}/document"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header("x-timestamp", ts.to_string())
                .header(
                    "x-capture-mac",
                    sign_capture_mac(&key, &nonce, &doc_img, ts),
                )
                .header(header::CONTENT_TYPE, ct)
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(after_resp.status(), StatusCode::CONFLICT);
    assert_eq!(
        read_json(after_resp).await["type"],
        "https://docs.ekyc.local/errors/invalid-state"
    );

    // Using wrong token (different session ID) -> 403
    let other_sid = SessionId::new();
    let tok_other = env
        .issuer
        .issue(
            &other_sid,
            &env.tenant_id,
            &["capture"],
            std::time::Duration::from_secs(300),
        )
        .unwrap();
    let wrong_tok_resp = env
        .app
        .clone()
        .oneshot(
            Request::get(format!("/v1/sessions/{sid_str}/challenge"))
                .header(header::AUTHORIZATION, format!("Bearer {tok_other}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wrong_tok_resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn challenge_generates_128bit_nonce_3_unique_steps_and_invalidates_previous() {
    let env = setup_env(
        vec!["sessions:write".to_owned(), "sessions:read".to_owned()],
        false,
    );
    let (sid_str, token) = create_test_session(&env, "ktp_selfie", None).await;

    let resp1 = env
        .app
        .clone()
        .oneshot(
            Request::get(format!("/v1/sessions/{sid_str}/challenge"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);
    let ch1 = read_json(resp1).await;
    let nonce1 = URL_SAFE_NO_PAD
        .decode(ch1["nonce"].as_str().unwrap())
        .unwrap();
    let key1: [u8; 32] = URL_SAFE_NO_PAD
        .decode(ch1["capture_key"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(nonce1.len(), 16, "nonce must be 128-bit");
    let steps1: Vec<String> = ch1["steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(steps1.len(), 3);
    let uniq1: std::collections::HashSet<&str> = steps1.iter().map(String::as_str).collect();
    assert_eq!(uniq1.len(), 3, "challenge steps must be unique: {steps1:?}");
    for step in &steps1 {
        assert!(
            ["turn_left", "turn_right", "look_up", "blink"].contains(&step.as_str()),
            "unexpected step {step}"
        );
    }

    // Fetching a new challenge rotates nonce/capture_key, invalidating the old one.
    let resp2 = env
        .app
        .clone()
        .oneshot(
            Request::get(format!("/v1/sessions/{sid_str}/challenge"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    let ch2 = read_json(resp2).await;
    let nonce2 = URL_SAFE_NO_PAD
        .decode(ch2["nonce"].as_str().unwrap())
        .unwrap();
    assert_ne!(nonce1, nonce2);

    // Upload using old challenge MAC must fail with 401.
    let img = make_sharp_jpeg(400, 260);
    let ts = now_unix();
    let stale_mac = sign_capture_mac(&key1, &nonce1, &img, ts);
    let mut mp = MultipartBuilder::new();
    mp.text("side", "front");
    mp.file("image", "ktp.jpg", "image/jpeg", &img);
    let (ct, body) = mp.finish();
    let stale_resp = env
        .app
        .clone()
        .oneshot(
            Request::post(format!("/v1/sessions/{sid_str}/document"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header("x-timestamp", ts.to_string())
                .header("x-capture-mac", stale_mac)
                .header(header::CONTENT_TYPE, ct)
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(stale_resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn upload_selfie_rejects_invalid_frame_meta() {
    let env = setup_env(
        vec!["sessions:write".to_owned(), "sessions:read".to_owned()],
        false,
    );
    let (sid_str, token) = create_test_session(&env, "ktp_selfie", None).await;
    let (nonce, key) = fetch_challenge(&env, &sid_str, &token).await;

    let f0 = make_sharp_jpeg(160, 160);
    let f1 = make_sharp_jpeg(160, 160);
    let f2 = make_sharp_jpeg(160, 160);
    let ts = now_unix();
    let macs = [
        sign_capture_mac(&key, &nonce, &f0, ts),
        sign_capture_mac(&key, &nonce, &f1, ts),
        sign_capture_mac(&key, &nonce, &f2, ts),
    ]
    .join(",");

    let bad_cases = [
        // Invalid step name
        r#"[{"index":0,"ts_ms":0,"step":"jump"},{"index":1,"ts_ms":100,"step":"blink"},{"index":2,"ts_ms":200,"step":"turn_left"}]"#,
        // Out-of-range / duplicate index
        r#"[{"index":0,"ts_ms":0,"step":"neutral"},{"index":0,"ts_ms":100,"step":"blink"},{"index":2,"ts_ms":200,"step":"turn_left"}]"#,
        // Non-monotonic ts_ms
        r#"[{"index":0,"ts_ms":200,"step":"neutral"},{"index":1,"ts_ms":100,"step":"blink"},{"index":2,"ts_ms":300,"step":"turn_left"}]"#,
    ];

    for bad_meta in bad_cases {
        let mut mp = MultipartBuilder::new();
        mp.file("frames[]", "f0.jpg", "image/jpeg", &f0);
        mp.file("frames[]", "f1.jpg", "image/jpeg", &f1);
        mp.file("frames[]", "f2.jpg", "image/jpeg", &f2);
        mp.text("frame_meta", bad_meta);
        let (ct, body) = mp.finish();
        let resp = env
            .app
            .clone()
            .oneshot(
                Request::post(format!("/v1/sessions/{sid_str}/selfie"))
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .header("x-timestamp", ts.to_string())
                    .header("x-capture-mac", &macs)
                    .header(header::CONTENT_TYPE, ct)
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "expected 422 for frame_meta: {bad_meta}"
        );
    }
}
