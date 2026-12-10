#![cfg(feature = "integration")]
#![allow(clippy::unwrap_used)]

use api::build_router;
use api::middleware::rate_limit::RedisRateLimiter;
use api::queue::{PIPELINE_STREAM, RedisJobQueue};
use api::settings::Settings;
use api::state::{AppState, LiveReadinessProbe};
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ekyc_core::{CredentialId, SessionId, TenantId};
use ekyc_security::apikey::generate_api_key;
use ekyc_security::hmac_sig::{sign_capture_mac, sign_request};
use ekyc_security::kms::{Kms, LocalKms};
use ekyc_security::token::{SessionTokenIssuer, SessionTokenVerifier};
use ekyc_storage::blob::{S3BlobStore, S3Config};
use ekyc_storage::credentials::NewCredential;
use ekyc_storage::tenants::NewTenant;
use ekyc_storage::{BlobStore, DbPool, artifacts, credentials, tenants};
use http_body_util::BodyExt;
use image::codecs::jpeg::JpegEncoder;
use image::{ColorType, ImageEncoder};
use redis::AsyncCommands;
use serde_json::json;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tower::ServiceExt;

fn db_url() -> String {
    std::env::var("EKYC_DATABASE_URL")
        .unwrap_or_else(|_| "postgres://ekyc:ekyc@127.0.0.1:5432/ekyc".to_owned())
}

fn redis_url() -> String {
    std::env::var("EKYC_REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379".to_owned())
}

fn s3_config() -> S3Config {
    S3Config {
        endpoint: std::env::var("EKYC_S3_ENDPOINT")
            .unwrap_or_else(|_| "http://127.0.0.1:9000".to_owned()),
        bucket: std::env::var("EKYC_S3_BUCKET").unwrap_or_else(|_| "ekyc-artifacts".to_owned()),
        access_key: std::env::var("EKYC_S3_ACCESS_KEY").unwrap_or_else(|_| "minioadmin".to_owned()),
        secret_key: std::env::var("EKYC_S3_SECRET_KEY").unwrap_or_else(|_| "minioadmin".to_owned()),
        region: "us-east-1".to_owned(),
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
            if ((x / 8) + (y / 8)) % 2 == 0 {
                data.extend_from_slice(&[220, 220, 220]);
            } else {
                data.extend_from_slice(&[35, 55, 75]);
            }
        }
    }
    let mut out = Vec::new();
    JpegEncoder::new_with_quality(&mut out, 90)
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
            boundary: "----ekycIntegrationBoundary12345".to_owned(),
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

async fn seed_tenant_and_key(db: &DbPool, name: &str) -> (TenantId, String, String) {
    let tid = TenantId::new();
    tenants::create(
        db,
        &NewTenant {
            id: &tid,
            name,
            kek_ref: "local:integration-kek",
            retention_days: 30,
            default_policy: "default-financial@1",
            webhook_url: None,
            webhook_secret: None,
            allow_unmask_nik: false,
        },
    )
    .await
    .unwrap();

    let generated = generate_api_key("dev").unwrap();
    let cid = CredentialId::new();
    credentials::create(
        db,
        &tid,
        &NewCredential {
            id: &cid,
            key_prefix: &generated.key_prefix,
            secret_hash: &generated.secret_hash,
            scopes: &["sessions:write".to_owned(), "sessions:read".to_owned()],
        },
    )
    .await
    .unwrap();

    (
        tid,
        generated.full_key.into_inner(),
        generated.secret.into_inner(),
    )
}

#[tokio::test]
async fn full_http_session_flow_against_compose_stack() {
    let db = DbPool::connect(&db_url()).await.unwrap();
    db.migrate().await.unwrap();
    let redis_client = redis::Client::open(redis_url().as_str()).unwrap();
    let kms: Arc<dyn Kms> = Arc::new(LocalKms::from_bytes([17u8; 32]));
    let s3_store = Arc::new(S3BlobStore::new(&s3_config(), kms.clone()).await);
    s3_store.health_check().await.unwrap();

    let (tid_a, key_a, sec_a) = seed_tenant_and_key(&db, "int-tenant-a").await;
    let (_tid_b, key_b, sec_b) = seed_tenant_and_key(&db, "int-tenant-b").await;

    let issuer = SessionTokenIssuer::generate("int-k1").unwrap();
    let verifier = SessionTokenVerifier::with_key("int-k1", issuer.public_key().unwrap());

    let state = AppState {
        auth_store: Arc::new(db.clone()),
        idempotency_store: Arc::new(db.clone()),
        session_store: Arc::new(db.clone()),
        blob_store: s3_store.clone(),
        kms,
        job_queue: Arc::new(RedisJobQueue::new(redis_client.clone())),
        rate_limiter: Arc::new(RedisRateLimiter::new(redis_client.clone())),
        readiness: Arc::new(LiveReadinessProbe {
            db: db.clone(),
            redis: redis_client.clone(),
            blob: s3_store.clone(),
        }),
        token_issuer: issuer,
        token_verifier: verifier,
        prometheus: None,
        settings: Settings::default(),
    };
    let app = build_router(state);

    // 1. Create session
    let create_body = serde_json::to_vec(&json!({
        "reference_id": "int-user-1",
        "workflow": "ktp_selfie",
        "ttl_seconds": 900
    }))
    .unwrap();
    let create_resp = app
        .clone()
        .oneshot(signed_api_request(
            Method::POST,
            "/v1/sessions",
            &key_a,
            &sec_a,
            &create_body,
            Some(&format!("int-idem-{}", SessionId::new())),
        ))
        .await
        .unwrap();
    assert_eq!(create_resp.status(), StatusCode::CREATED);
    let created = read_json(create_resp).await;
    let sid_str = created["id"].as_str().unwrap().to_owned();
    let sid = SessionId::from_str(&sid_str).unwrap();
    let token = created["session_token"].as_str().unwrap().to_owned();

    // 2. Tenant isolation: Tenant B gets 404
    let cross_resp = app
        .clone()
        .oneshot(signed_api_request(
            Method::GET,
            &format!("/v1/sessions/{sid_str}"),
            &key_b,
            &sec_b,
            b"",
            None,
        ))
        .await
        .unwrap();
    assert_eq!(cross_resp.status(), StatusCode::NOT_FOUND);

    // 3. Challenge
    let ch_resp = app
        .clone()
        .oneshot(
            Request::get(format!("/v1/sessions/{sid_str}/challenge"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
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

    // 4. Negative upload checks: oversized -> 413, invalid MIME -> 415, corrupt -> 422
    let ts = now_unix();
    let huge = vec![0xAAu8; 10 * 1024 * 1024 + 64];
    let mut mp_huge = MultipartBuilder::new();
    mp_huge.text("side", "front");
    mp_huge.file("image", "huge.jpg", "image/jpeg", &huge);
    let (ct, body) = mp_huge.finish();
    let resp_413 = app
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
    assert_eq!(resp_413.status(), StatusCode::PAYLOAD_TOO_LARGE);

    let bad_mime = b"plain text not an image";
    let mut mp_mime = MultipartBuilder::new();
    mp_mime.text("side", "front");
    mp_mime.file("image", "bad.txt", "text/plain", bad_mime);
    let (ct, body) = mp_mime.finish();
    let resp_415 = app
        .clone()
        .oneshot(
            Request::post(format!("/v1/sessions/{sid_str}/document"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header("x-timestamp", ts.to_string())
                .header(
                    "x-capture-mac",
                    sign_capture_mac(&capture_key, &nonce, bad_mime, ts),
                )
                .header(header::CONTENT_TYPE, ct)
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_415.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    let corrupt_jpg = b"\xFF\xD8\xFF\xE0corrupted-data";
    let mut mp_corrupt = MultipartBuilder::new();
    mp_corrupt.text("side", "front");
    mp_corrupt.file("image", "bad.jpg", "image/jpeg", corrupt_jpg);
    let (ct, body) = mp_corrupt.finish();
    let resp_422 = app
        .clone()
        .oneshot(
            Request::post(format!("/v1/sessions/{sid_str}/document"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header("x-timestamp", ts.to_string())
                .header(
                    "x-capture-mac",
                    sign_capture_mac(&capture_key, &nonce, corrupt_jpg, ts),
                )
                .header(header::CONTENT_TYPE, ct)
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_422.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // 5. Valid document upload -> 201 & encrypted at rest in MinIO
    let doc_img = make_sharp_jpeg(480, 300);
    let mut mp_doc = MultipartBuilder::new();
    mp_doc.text("side", "front");
    mp_doc.text("capture_signals", r#"{"channel":"web"}"#);
    mp_doc.file("image", "ktp.jpg", "image/jpeg", &doc_img);
    let (ct, body) = mp_doc.finish();
    let doc_resp = app
        .clone()
        .oneshot(
            Request::post(format!("/v1/sessions/{sid_str}/document"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header("x-timestamp", ts.to_string())
                .header(
                    "x-capture-mac",
                    sign_capture_mac(&capture_key, &nonce, &doc_img, ts),
                )
                .header(header::CONTENT_TYPE, ct)
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(doc_resp.status(), StatusCode::CREATED);
    let doc_json = read_json(doc_resp).await;
    assert_eq!(doc_json["quality"]["ok"], true);

    let stored_arts = artifacts::list_for_session(&db, &tid_a, &sid)
        .await
        .unwrap();
    assert_eq!(stored_arts.len(), 1);
    let raw_s3 = s3_store
        .get_raw_bytes(&stored_arts[0].object_key)
        .await
        .unwrap();
    assert_ne!(raw_s3, doc_img);

    // 6. Valid selfie upload (3 JPEG frames) -> 201
    let frames: Vec<Vec<u8>> = (0..3).map(|_| make_sharp_jpeg(200, 200)).collect();
    let macs = frames
        .iter()
        .map(|f| sign_capture_mac(&capture_key, &nonce, f, ts))
        .collect::<Vec<_>>()
        .join(",");
    let mut mp_selfie = MultipartBuilder::new();
    for (idx, frame) in frames.iter().enumerate() {
        mp_selfie.file("frames[]", &format!("f{idx}.jpg"), "image/jpeg", frame);
    }
    mp_selfie.text(
        "frame_meta",
        r#"[{"index":0,"ts_ms":0,"step":"neutral"},{"index":1,"ts_ms":150,"step":"blink"},{"index":2,"ts_ms":300,"step":"turn_left"}]"#,
    );
    let (ct, body) = mp_selfie.finish();
    let selfie_resp = app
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
    assert_eq!(
        read_json(selfie_resp).await["artifact_ids"]
            .as_array()
            .unwrap()
            .len(),
        3
    );

    // 7. Submit -> 202 and job exists in Redis jobs:pipeline
    let submit_resp = app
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

    let mut conn = redis_client
        .get_multiplexed_async_connection()
        .await
        .unwrap();
    let xlen: usize = conn.xlen(PIPELINE_STREAM).await.unwrap();
    assert!(xlen > 0, "expected jobs:pipeline XLEN > 0, got {xlen}");

    // 8. Upload after submit -> 409 invalid-state
    let mut mp_after = MultipartBuilder::new();
    mp_after.text("side", "front");
    mp_after.file("image", "ktp.jpg", "image/jpeg", &doc_img);
    let (ct, body) = mp_after.finish();
    let after_resp = app
        .clone()
        .oneshot(
            Request::post(format!("/v1/sessions/{sid_str}/document"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header("x-timestamp", ts.to_string())
                .header(
                    "x-capture-mac",
                    sign_capture_mac(&capture_key, &nonce, &doc_img, ts),
                )
                .header(header::CONTENT_TYPE, ct)
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(after_resp.status(), StatusCode::CONFLICT);

    // 9. GET /result while submitted -> 200 with decision: null
    let res_resp = app
        .clone()
        .oneshot(signed_api_request(
            Method::GET,
            &format!("/v1/sessions/{sid_str}/result"),
            &key_a,
            &sec_a,
            b"",
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res_resp.status(), StatusCode::OK);
    let res_json = read_json(res_resp).await;
    assert!(res_json["decision"].is_null());

    // 10. DELETE /data -> 204 and objects removed from MinIO
    let del_resp = app
        .oneshot(signed_api_request(
            Method::DELETE,
            &format!("/v1/sessions/{sid_str}/data"),
            &key_a,
            &sec_a,
            b"",
            None,
        ))
        .await
        .unwrap();
    assert_eq!(del_resp.status(), StatusCode::NO_CONTENT);
    assert!(
        s3_store
            .get_raw_bytes(&stored_arts[0].object_key)
            .await
            .is_err()
    );
}
