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
use axum::http::{Request, StatusCode, header};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ekyc_core::{CredentialId, SessionId, TenantId};
use ekyc_security::apikey::generate_api_key;
use ekyc_security::hmac_sig::{sign_capture_mac, sign_request};
use ekyc_security::kms::{Kms, LocalKms};
use ekyc_security::token::{SessionTokenIssuer, SessionTokenVerifier};
use ekyc_storage::credentials::CredentialRecord;
use ekyc_storage::tenants::TenantRecord;
use http_body_util::BodyExt;
use image::codecs::jpeg::JpegEncoder;
use image::{ColorType, ImageEncoder};
use serde_json::json;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use time::OffsetDateTime;
use tower::ServiceExt;

struct InjectionTestEnv {
    app: axum::Router,
    session_store: Arc<InMemorySessionStore>,
    tenant_id: TenantId,
    session_id: SessionId,
    session_token: String,
    nonce: Vec<u8>,
    capture_key: [u8; 32],
}

struct MultipartBuilder {
    boundary: String,
    buf: Vec<u8>,
}

impl MultipartBuilder {
    fn new() -> Self {
        Self {
            boundary: "----ekycInjectionBoundary987".to_owned(),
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

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn make_sharp_jpeg(w: u32, h: u32) -> Vec<u8> {
    let mut data = Vec::with_capacity((w * h * 3) as usize);
    for y in 0..h {
        for x in 0..w {
            if ((x / 8) + (y / 8)) % 2 == 0 {
                data.extend_from_slice(&[225, 225, 225]);
            } else {
                data.extend_from_slice(&[35, 50, 75]);
            }
        }
    }
    let mut out = Vec::new();
    JpegEncoder::new_with_quality(&mut out, 90)
        .write_image(&data, w, h, ColorType::Rgb8.into())
        .unwrap();
    out
}

async fn read_json(resp: axum::response::Response) -> serde_json::Value {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

async fn setup_injection_env() -> InjectionTestEnv {
    let auth_store = Arc::new(InMemoryAuthStore::default());
    let session_store = Arc::new(InMemorySessionStore::default());
    let kms: Arc<dyn Kms> = Arc::new(LocalKms::from_bytes([29_u8; 32]));
    let blob_store = Arc::new(InMemoryBlobStore::new(kms.clone()));
    let job_queue = Arc::new(InMemoryJobQueue::default());

    let tenant_id = TenantId::new();
    session_store.insert_tenant(TenantRecord {
        id: tenant_id,
        name: "inj-tenant".to_owned(),
        kek_ref: "local:inj-kek".to_owned(),
        retention_days: 30,
        default_policy: "default-financial@2".to_owned(),
        webhook_url: None,
        webhook_secret: None,
        allow_unmask_nik: false,
        created_at: OffsetDateTime::now_utc(),
    });

    let generated = generate_api_key("dev").unwrap();
    auth_store.insert(CredentialRecord {
        id: CredentialId::new(),
        tenant_id,
        key_prefix: generated.key_prefix,
        secret_hash: generated.secret_hash,
        scopes: vec!["sessions:write".to_owned(), "sessions:read".to_owned()],
        created_at: OffsetDateTime::now_utc(),
        revoked_at: None,
    });

    let full_key = generated.full_key.into_inner();
    let secret = generated.secret.into_inner();

    let issuer = SessionTokenIssuer::generate("k1").unwrap();
    let verifier = SessionTokenVerifier::with_key("k1", issuer.public_key().unwrap());

    let state = AppState {
        auth_store,
        idempotency_store: Arc::new(InMemoryIdempotencyStore::default()),
        session_store: session_store.clone(),
        blob_store,
        kms,
        job_queue,
        rate_limiter: Arc::new(InMemoryRateLimiter::default()),
        readiness: Arc::new(AlwaysReadyProbe),
        token_issuer: issuer,
        token_verifier: verifier,
        prometheus: None,
        settings: Settings::default(),
    };
    let app = build_router(state);

    let ts = now_unix();
    let create_body = serde_json::to_vec(&json!({
        "reference_id": "inj-user-1",
        "workflow": "ktp_selfie"
    }))
    .unwrap();
    let sig = sign_request(&secret, "POST", "/v1/sessions", ts, &create_body);
    let create_resp = app
        .clone()
        .oneshot(
            Request::post("/v1/sessions")
                .header(header::AUTHORIZATION, format!("Bearer {full_key}"))
                .header("x-timestamp", ts.to_string())
                .header("x-signature", sig)
                .header("idempotency-key", "inj-create-1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(create_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create_resp.status(), StatusCode::CREATED);
    let created = read_json(create_resp).await;
    let session_id = SessionId::from_str(created["id"].as_str().unwrap()).unwrap();
    let session_token = created["session_token"].as_str().unwrap().to_owned();

    let ch_resp = app
        .clone()
        .oneshot(
            Request::get(format!("/v1/sessions/{session_id}/challenge"))
                .header(header::AUTHORIZATION, format!("Bearer {session_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ch_resp.status(), StatusCode::OK);
    let ch = read_json(ch_resp).await;
    let nonce = URL_SAFE_NO_PAD
        .decode(ch["nonce"].as_str().unwrap())
        .unwrap();
    let capture_key: [u8; 32] = URL_SAFE_NO_PAD
        .decode(ch["capture_key"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();

    InjectionTestEnv {
        app,
        session_store,
        tenant_id,
        session_id,
        session_token,
        nonce,
        capture_key,
    }
}

#[tokio::test]
async fn injection_upload_rejects_missing_or_wrong_capture_mac() {
    let env = setup_injection_env().await;
    let ts = now_unix();
    let doc_img = make_sharp_jpeg(480, 300);

    // 1. Document upload missing X-Capture-Mac -> 401
    let mut mp = MultipartBuilder::new();
    mp.text("side", "front");
    mp.file("image", "ktp.jpg", "image/jpeg", &doc_img);
    let (ct, body) = mp.finish();
    let resp = env
        .app
        .clone()
        .oneshot(
            Request::post(format!("/v1/sessions/{}/document", env.session_id))
                .header(
                    header::AUTHORIZATION,
                    format!("Bearer {}", env.session_token),
                )
                .header("x-timestamp", ts.to_string())
                .header(header::CONTENT_TYPE, ct)
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 2. Document upload with wrong X-Capture-Mac -> 401
    let mut mp = MultipartBuilder::new();
    mp.text("side", "front");
    mp.file("image", "ktp.jpg", "image/jpeg", &doc_img);
    let (ct, body) = mp.finish();
    let wrong_mac = sign_capture_mac(&env.capture_key, &env.nonce, b"different-image-bytes", ts);
    let resp = env
        .app
        .clone()
        .oneshot(
            Request::post(format!("/v1/sessions/{}/document", env.session_id))
                .header(
                    header::AUTHORIZATION,
                    format!("Bearer {}", env.session_token),
                )
                .header("x-timestamp", ts.to_string())
                .header("x-capture-mac", wrong_mac)
                .header(header::CONTENT_TYPE, ct)
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 3. Selfie upload missing X-Capture-Mac -> 401
    let frames: Vec<Vec<u8>> = (0..3).map(|_| make_sharp_jpeg(200, 200)).collect();
    let frame_meta = r#"[{"index":0,"ts_ms":0,"step":"neutral"},{"index":1,"ts_ms":100,"step":"blink"},{"index":2,"ts_ms":200,"step":"turn_left"}]"#;
    let mut mp = MultipartBuilder::new();
    for (i, frame) in frames.iter().enumerate() {
        mp.file("frames[]", &format!("f{i}.jpg"), "image/jpeg", frame);
    }
    mp.text("frame_meta", frame_meta);
    let (ct, body) = mp.finish();
    let resp = env
        .app
        .clone()
        .oneshot(
            Request::post(format!("/v1/sessions/{}/selfie", env.session_id))
                .header(
                    header::AUTHORIZATION,
                    format!("Bearer {}", env.session_token),
                )
                .header("x-timestamp", ts.to_string())
                .header(header::CONTENT_TYPE, ct)
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 4. Selfie upload with wrong X-Capture-Mac -> 401
    let mut mp = MultipartBuilder::new();
    for (i, frame) in frames.iter().enumerate() {
        mp.file("frames[]", &format!("f{i}.jpg"), "image/jpeg", frame);
    }
    mp.text("frame_meta", frame_meta);
    let (ct, body) = mp.finish();
    let resp = env
        .app
        .oneshot(
            Request::post(format!("/v1/sessions/{}/selfie", env.session_id))
                .header(
                    header::AUTHORIZATION,
                    format!("Bearer {}", env.session_token),
                )
                .header("x-timestamp", ts.to_string())
                .header(
                    "x-capture-mac",
                    "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
                )
                .header(header::CONTENT_TYPE, ct)
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn injection_valid_uploads_persist_capture_channel_and_capture_signals_metadata() {
    let env = setup_injection_env().await;
    let ts = now_unix();

    let signals_json = json!({
        "channel": "web",
        "sdk_version": "1.0.0",
        "camera": { "label": "OBS Virtual Camera", "facing": "user" },
        "env_flags": ["virtual_camera_suspected"]
    })
    .to_string();

    // Upload document with valid MAC + capture_signals
    let doc_img = make_sharp_jpeg(480, 300);
    let mut mp_doc = MultipartBuilder::new();
    mp_doc.text("side", "front");
    mp_doc.text("capture_signals", &signals_json);
    mp_doc.file("image", "ktp.jpg", "image/jpeg", &doc_img);
    let (ct, body) = mp_doc.finish();

    let doc_resp = env
        .app
        .clone()
        .oneshot(
            Request::post(format!("/v1/sessions/{}/document", env.session_id))
                .header(
                    header::AUTHORIZATION,
                    format!("Bearer {}", env.session_token),
                )
                .header("x-timestamp", ts.to_string())
                .header(
                    "x-capture-mac",
                    sign_capture_mac(&env.capture_key, &env.nonce, &doc_img, ts),
                )
                .header(header::CONTENT_TYPE, ct)
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(doc_resp.status(), StatusCode::CREATED);

    // Upload selfie with valid per-frame MACs + capture_signals
    let frames: Vec<Vec<u8>> = (0..3).map(|_| make_sharp_jpeg(200, 200)).collect();
    let macs = frames
        .iter()
        .map(|f| sign_capture_mac(&env.capture_key, &env.nonce, f, ts))
        .collect::<Vec<_>>()
        .join(",");
    let mut mp_selfie = MultipartBuilder::new();
    for (i, frame) in frames.iter().enumerate() {
        mp_selfie.file("frames[]", &format!("f{i}.jpg"), "image/jpeg", frame);
    }
    mp_selfie.text(
        "frame_meta",
        r#"[{"index":0,"ts_ms":0,"step":"neutral"},{"index":1,"ts_ms":120,"step":"blink"},{"index":2,"ts_ms":240,"step":"turn_left"}]"#,
    );
    mp_selfie.text("capture_signals", &signals_json);
    let (ct, body) = mp_selfie.finish();

    let selfie_resp = env
        .app
        .oneshot(
            Request::post(format!("/v1/sessions/{}/selfie", env.session_id))
                .header(
                    header::AUTHORIZATION,
                    format!("Bearer {}", env.session_token),
                )
                .header("x-timestamp", ts.to_string())
                .header("x-capture-mac", macs)
                .header(header::CONTENT_TYPE, ct)
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(selfie_resp.status(), StatusCode::CREATED);

    // Assert capture_channel persisted on session
    let session = env
        .session_store
        .get_session(&env.tenant_id, &env.session_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(session.capture_channel.as_deref(), Some("web"));

    // Assert capture_signals persisted in artifact metadata
    let artifacts = env
        .session_store
        .list_artifacts(&env.tenant_id, &env.session_id)
        .await
        .unwrap();
    assert_eq!(artifacts.len(), 4);
    for art in &artifacts {
        let meta = art.meta.as_ref().unwrap();
        assert_eq!(meta["capture_signals"]["channel"], "web");
        assert_eq!(
            meta["capture_signals"]["camera"]["label"],
            "OBS Virtual Camera"
        );
        assert_eq!(
            meta["capture_signals"]["env_flags"][0],
            "virtual_camera_suspected"
        );
    }
}
