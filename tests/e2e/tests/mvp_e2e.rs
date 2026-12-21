#![cfg(feature = "e2e")]
#![allow(clippy::unwrap_used)]

use api::build_router;
use api::middleware::rate_limit::RedisRateLimiter;
use api::queue::RedisJobQueue;
use api::settings::Settings as ApiSettings;
use api::state::{AppState, LiveReadinessProbe};
use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ekyc_core::{
    ArtifactId, CredentialId, DetectedFace, ModuleError, PassiveLiveness, RgbImage, SessionId,
    SessionStatus, TenantId, Workflow,
};
use ekyc_e2e::{
    SyntheticKtpInput, load_image_as_jpeg_frames, load_printed_photo_selfie_frames,
    render_e2e_ktp_card_png, render_e2e_screen_recaptured_ktp_png,
};
use ekyc_face::liveness::{MiniFasNetLiveness, PassiveLivenessConfig};
use ekyc_inference::{ExecutionProvider, LicensePolicy, ModelManifest};
use ekyc_pipeline::{PipelineConfig, PipelineEngines};
use ekyc_security::apikey::generate_api_key;
use ekyc_security::hmac_sig::{sign_capture_mac, sign_request, verify_webhook};
use ekyc_security::kms::{Kms, LocalKms};
use ekyc_security::token::{SessionTokenIssuer, SessionTokenVerifier};
use ekyc_storage::artifacts::NewArtifact;
use ekyc_storage::blob::{BlobContext, BlobStore, S3BlobStore, S3Config};
use ekyc_storage::credentials::NewCredential;
use ekyc_storage::reviews::{self, ReviewStatus};
use ekyc_storage::sessions::NewSession;
use ekyc_storage::tenants::NewTenant;
use ekyc_storage::{DbPool, artifacts, credentials, sessions, tenants};
use redis::streams::StreamReadReply;
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};
use time::{Duration, OffsetDateTime};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, watch};
use tokio::task::JoinHandle;
use webhook::{WebhookDispatcher, WebhookSettings};
use worker::{WorkerApp, WorkerSettings, load_pipeline_engines};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

fn fixture_path(rel: &str) -> PathBuf {
    repo_root().join(rel)
}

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

/// Commercial-safe passing passive liveness stub used in default CI E2E runs so
/// `commercial_ok = false` MiniFASNet weights are never loaded outside `#[ignore = "noncommercial"]`.
struct StubPassingLiveness;

impl PassiveLiveness for StubPassingLiveness {
    fn score(&self, _img: &RgbImage, _face: &DetectedFace) -> Result<f32, ModuleError> {
        Ok(0.96)
    }
}

#[derive(Clone, Debug)]
struct ReceivedWebhook {
    event: String,
    delivery_id: String,
    timestamp: i64,
    signature: String,
    body: Vec<u8>,
    payload: Value,
}

#[derive(Clone, Default)]
struct ReceiverState {
    events: Arc<Mutex<Vec<ReceivedWebhook>>>,
}

async fn receive_webhook(
    State(state): State<ReceiverState>,
    headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    let event = headers
        .get("X-Ekyc-Event")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let delivery_id = headers
        .get("X-Ekyc-Delivery")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let timestamp = headers
        .get("X-Ekyc-Timestamp")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(0);
    let signature = headers
        .get("X-Ekyc-Signature")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let payload: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);

    state.events.lock().await.push(ReceivedWebhook {
        event,
        delivery_id,
        timestamp,
        signature,
        body: body.to_vec(),
        payload,
    });
    StatusCode::OK
}

static COMMERCIAL_ENGINES: OnceLock<PipelineEngines> = OnceLock::new();

fn commercial_engines() -> PipelineEngines {
    COMMERCIAL_ENGINES
        .get_or_init(|| {
            let root = repo_root();
            let settings = WorkerSettings {
                env: "dev".to_owned(),
                allow_noncommercial_models: false,
                models_dir: root
                    .join("models")
                    .join("bin")
                    .to_string_lossy()
                    .into_owned(),
                models_manifest: root
                    .join("models")
                    .join("manifest.toml")
                    .to_string_lossy()
                    .into_owned(),
                policies_dir: root.join("policies").to_string_lossy().into_owned(),
                inference_threads: 1,
                ..WorkerSettings::default()
            };
            let mut engines =
                load_pipeline_engines(&settings).expect("load commercial ONNX engines");
            assert!(
                engines.passive_liveness.is_none(),
                "noncommercial MiniFASNet must NOT load when allow_noncommercial_models = false"
            );
            engines.passive_liveness = Some(Arc::new(StubPassingLiveness));
            engines
        })
        .clone()
}

struct IsolatedE2eStack {
    db: DbPool,
    redis_client: redis::Client,
    blob: Arc<dyn BlobStore>,
    api_base: String,
    webhook_url: String,
    webhook_stream: String,
    pipeline_stream: String,
    receiver_state: ReceiverState,
    http: reqwest::Client,
    shutdown_tx: watch::Sender<bool>,
    handles: Vec<JoinHandle<()>>,
}

async fn wait_shutdown(mut rx: watch::Receiver<bool>) {
    while !*rx.borrow_and_update() {
        if rx.changed().await.is_err() {
            break;
        }
    }
}

async fn start_isolated_stack(tag: &str, engines: PipelineEngines) -> IsolatedE2eStack {
    let root = repo_root();
    let uid = uuid::Uuid::new_v4();
    let pipeline_stream = format!("jobs:pipeline:e2e:{tag}:{uid}");
    let webhook_stream = format!("jobs:webhook:e2e:{tag}:{uid}");

    let db = DbPool::connect(&db_url()).await.expect("connect postgres");
    db.migrate().await.expect("run migrations");

    let redis_client = redis::Client::open(redis_url().as_str()).expect("configure redis client");
    let kms: Arc<dyn Kms> = Arc::new(LocalKms::from_bytes([42u8; 32]));
    let blob_store = Arc::new(S3BlobStore::new(&s3_config(), Arc::clone(&kms)).await);
    blob_store.health_check().await.expect("minio health check");
    let blob: Arc<dyn BlobStore> = blob_store.clone();

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut handles = Vec::new();

    // 1. Webhook receiver
    let receiver_state = ReceiverState::default();
    let wh_app = Router::new()
        .route("/hook", post(receive_webhook))
        .with_state(receiver_state.clone());
    let wh_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind webhook receiver");
    let wh_addr = wh_listener.local_addr().unwrap();
    let webhook_url = format!("http://{wh_addr}/hook");
    let wh_rx = shutdown_rx.clone();
    handles.push(tokio::spawn(async move {
        let _ = axum::serve(wh_listener, wh_app)
            .with_graceful_shutdown(wait_shutdown(wh_rx))
            .await;
    }));

    // 2. Public HTTP API server targeting isolated pipeline_stream
    let issuer = SessionTokenIssuer::generate("e2e-k1").unwrap();
    let verifier = SessionTokenVerifier::with_key("e2e-k1", issuer.public_key().unwrap());
    let api_state = AppState {
        auth_store: Arc::new(db.clone()),
        idempotency_store: Arc::new(db.clone()),
        session_store: Arc::new(db.clone()),
        blob_store,
        kms,
        job_queue: Arc::new(RedisJobQueue::with_stream(
            redis_client.clone(),
            pipeline_stream.clone(),
        )),
        rate_limiter: Arc::new(RedisRateLimiter::new(redis_client.clone())),
        readiness: Arc::new(LiveReadinessProbe {
            db: db.clone(),
            redis: redis_client.clone(),
            blob: Arc::clone(&blob),
        }),
        token_issuer: issuer,
        token_verifier: verifier,
        prometheus: None,
        settings: ApiSettings::default(),
    };
    let api_router = build_router(api_state);
    let api_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind api server");
    let api_addr = api_listener.local_addr().unwrap();
    let api_base = format!("http://{api_addr}");
    let api_rx = shutdown_rx.clone();
    handles.push(tokio::spawn(async move {
        let _ = axum::serve(api_listener, api_router)
            .with_graceful_shutdown(wait_shutdown(api_rx))
            .await;
    }));

    // 3. WorkerApp consuming isolated pipeline_stream -> webhook_stream
    let worker_settings = WorkerSettings {
        env: "dev".to_owned(),
        allow_noncommercial_models: engines.passive_liveness.is_some(),
        policies_dir: root.join("policies").to_string_lossy().into_owned(),
        pipeline_stream: pipeline_stream.clone(),
        pipeline_group: "workers".to_owned(),
        webhook_stream: webhook_stream.clone(),
        read_block_ms: 80,
        reaper_interval_ms: 5_000,
        consumer_name: format!("e2e-worker-{tag}-{uid}"),
        ..WorkerSettings::default()
    };
    let worker_app = WorkerApp::new(
        db.clone(),
        redis_client.clone(),
        Arc::clone(&blob),
        engines,
        PipelineConfig::default(),
        worker_settings,
    )
    .unwrap();
    worker_app.ensure_consumer_group().await.unwrap();
    let worker_rx = shutdown_rx.clone();
    handles.push(tokio::spawn(async move {
        let _ = worker_app.run(wait_shutdown(worker_rx)).await;
    }));

    // 4. WebhookDispatcher consuming isolated webhook_stream
    let webhook_settings = WebhookSettings {
        env: "dev".to_owned(),
        allow_private_targets: true,
        retry_delays_ms: vec![50, 50, 50, 50, 50],
        poll_interval_ms: 100,
        read_block_ms: 80,
        webhook_stream: webhook_stream.clone(),
        webhook_group: "webhooks".to_owned(),
        consumer_name: format!("e2e-webhook-{tag}-{uid}"),
        ..WebhookSettings::default()
    };
    let dispatcher =
        WebhookDispatcher::new(db.clone(), redis_client.clone(), webhook_settings).unwrap();
    let disp_rx = shutdown_rx;
    handles.push(tokio::spawn(async move {
        let _ = dispatcher.run(wait_shutdown(disp_rx)).await;
    }));

    IsolatedE2eStack {
        db,
        redis_client,
        blob,
        api_base,
        webhook_url,
        webhook_stream,
        pipeline_stream,
        receiver_state,
        http: reqwest::Client::new(),
        shutdown_tx,
        handles,
    }
}

impl IsolatedE2eStack {
    async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        for h in self.handles {
            let _ = h.await;
        }
        if let Ok(mut conn) = self.redis_client.get_multiplexed_async_connection().await {
            let _: Result<i64, _> = redis::cmd("DEL")
                .arg(&self.pipeline_stream)
                .arg(&self.webhook_stream)
                .query_async(&mut conn)
                .await;
        }
    }
}

struct MultipartBuilder {
    boundary: String,
    buf: Vec<u8>,
}

impl MultipartBuilder {
    fn new() -> Self {
        Self {
            boundary: "----ekycE2eBoundary987654".to_owned(),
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

struct SeededTenant {
    tid: TenantId,
    full_key: String,
    secret: String,
    webhook_secret: String,
}

async fn seed_tenant_with_policy(
    stack: &IsolatedE2eStack,
    name: &str,
    default_policy: &str,
) -> SeededTenant {
    let tid = TenantId::new();
    let webhook_secret = format!("whsec_e2e_{}", uuid::Uuid::new_v4());
    tenants::create(
        &stack.db,
        &NewTenant {
            id: &tid,
            name,
            kek_ref: "local:e2e-kek",
            retention_days: 30,
            default_policy,
            webhook_url: Some(&stack.webhook_url),
            webhook_secret: Some(&webhook_secret),
            allow_unmask_nik: false,
        },
    )
    .await
    .unwrap();

    let generated = generate_api_key("dev").unwrap();
    let cid = CredentialId::new();
    credentials::create(
        &stack.db,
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

    SeededTenant {
        tid,
        full_key: generated.full_key.into_inner(),
        secret: generated.secret.into_inner(),
        webhook_secret,
    }
}

async fn seed_tenant(stack: &IsolatedE2eStack, name: &str) -> SeededTenant {
    seed_tenant_with_policy(stack, name, "default-financial@1").await
}

async fn signed_api_call(
    stack: &IsolatedE2eStack,
    method: reqwest::Method,
    path: &str,
    tenant: &SeededTenant,
    body: &[u8],
    idem_key: Option<&str>,
) -> reqwest::Response {
    let ts = now_unix();
    let sig = sign_request(&tenant.secret, method.as_str(), path, ts, body);
    let url = format!("{}{}", stack.api_base, path);
    let mut req = stack
        .http
        .request(method, url)
        .header("authorization", format!("Bearer {}", tenant.full_key))
        .header("x-timestamp", ts.to_string())
        .header("x-signature", sig);
    if let Some(k) = idem_key {
        req = req.header("idempotency-key", k);
    }
    if !body.is_empty() {
        req = req
            .header("content-type", "application/json")
            .body(body.to_vec());
    }
    req.send().await.unwrap()
}

struct E2eFlowOutput {
    session_id: String,
    doc_upload_json: Value,
    result_json: Value,
    webhook: ReceivedWebhook,
}

async fn wait_for_webhook(
    stack: &IsolatedE2eStack,
    session_id: &str,
    webhook_secret: &str,
) -> ReceivedWebhook {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
    loop {
        let found = {
            let guard = stack.receiver_state.events.lock().await;
            guard
                .iter()
                .find(|ev| ev.payload["session_id"].as_str() == Some(session_id))
                .cloned()
        };
        if let Some(wh) = found {
            assert!(!wh.delivery_id.is_empty());
            assert_eq!(
                wh.payload["delivery_id"].as_str(),
                Some(wh.delivery_id.as_str())
            );
            verify_webhook(
                webhook_secret,
                wh.timestamp,
                now_unix(),
                &wh.body,
                &wh.signature,
            )
            .expect("verify webhook HMAC signature");
            return wh;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for webhook delivery for session {session_id}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}

async fn run_http_session_flow_custom(
    stack: &IsolatedE2eStack,
    tenant: &SeededTenant,
    scenario_name: &str,
    doc_filename: &str,
    doc_content_type: &str,
    doc_bytes: &[u8],
    selfie_frames: &[Vec<u8>],
    frame_timestamps_ms: Option<&[u64]>,
    capture_signals: &str,
) -> E2eFlowOutput {
    // 1. Create session
    let create_body = serde_json::to_vec(&json!({
        "reference_id": format!("ref-{scenario_name}"),
        "workflow": "ktp_selfie",
        "ttl_seconds": 900
    }))
    .unwrap();
    let create_resp = signed_api_call(
        stack,
        reqwest::Method::POST,
        "/v1/sessions",
        tenant,
        &create_body,
        Some(&format!("e2e-idem-{}", uuid::Uuid::new_v4())),
    )
    .await;
    assert_eq!(create_resp.status(), StatusCode::CREATED);
    let created: Value = create_resp.json().await.unwrap();
    let sid = created["id"].as_str().unwrap().to_owned();
    let session_token = created["session_token"].as_str().unwrap().to_owned();

    // 2. Challenge
    let ch_resp = stack
        .http
        .get(format!("{}/v1/sessions/{sid}/challenge", stack.api_base))
        .header("authorization", format!("Bearer {session_token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(ch_resp.status(), StatusCode::OK);
    let ch: Value = ch_resp.json().await.unwrap();
    let nonce = URL_SAFE_NO_PAD
        .decode(ch["nonce"].as_str().unwrap())
        .unwrap();
    let capture_key: [u8; 32] = URL_SAFE_NO_PAD
        .decode(ch["capture_key"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();

    // 3. Upload document
    let ts = now_unix();
    let mut mp_doc = MultipartBuilder::new();
    mp_doc.text("side", "front");
    mp_doc.text("capture_signals", capture_signals);
    mp_doc.file("image", doc_filename, doc_content_type, doc_bytes);
    let (doc_ct, doc_body) = mp_doc.finish();
    let doc_resp = stack
        .http
        .post(format!("{}/v1/sessions/{sid}/document", stack.api_base))
        .header("authorization", format!("Bearer {session_token}"))
        .header("x-timestamp", ts.to_string())
        .header(
            "x-capture-mac",
            sign_capture_mac(&capture_key, &nonce, doc_bytes, ts),
        )
        .header("content-type", doc_ct)
        .body(doc_body)
        .send()
        .await
        .unwrap();
    assert_eq!(doc_resp.status(), StatusCode::CREATED);
    let doc_upload_json: Value = doc_resp.json().await.unwrap();

    // 4. Upload selfie frames
    let macs = selfie_frames
        .iter()
        .map(|f| sign_capture_mac(&capture_key, &nonce, f, ts))
        .collect::<Vec<_>>()
        .join(",");
    let meta: Vec<Value> = (0..selfie_frames.len())
        .map(|i| {
            let ts_ms = frame_timestamps_ms
                .and_then(|ts_list| ts_list.get(i).copied())
                .unwrap_or((i as u64) * 150);
            json!({
                "index": i,
                "ts_ms": ts_ms,
                "step": "neutral"
            })
        })
        .collect();
    let mut mp_selfie = MultipartBuilder::new();
    for (idx, frame) in selfie_frames.iter().enumerate() {
        mp_selfie.file("frames[]", &format!("f{idx}.jpg"), "image/jpeg", frame);
    }
    mp_selfie.text("frame_meta", &serde_json::to_string(&meta).unwrap());
    mp_selfie.text("capture_signals", capture_signals);
    let (selfie_ct, selfie_body) = mp_selfie.finish();
    let selfie_resp = stack
        .http
        .post(format!("{}/v1/sessions/{sid}/selfie", stack.api_base))
        .header("authorization", format!("Bearer {session_token}"))
        .header("x-timestamp", ts.to_string())
        .header("x-capture-mac", macs)
        .header("content-type", selfie_ct)
        .body(selfie_body)
        .send()
        .await
        .unwrap();
    assert_eq!(selfie_resp.status(), StatusCode::CREATED);

    // 5. Submit
    let submit_resp = stack
        .http
        .post(format!("{}/v1/sessions/{sid}/submit", stack.api_base))
        .header("authorization", format!("Bearer {session_token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(submit_resp.status(), StatusCode::ACCEPTED);

    // 6. Poll GET /v1/sessions/{id}/result until decision != null
    let result_path = format!("/v1/sessions/{sid}/result");
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
    let result_json = loop {
        let resp =
            signed_api_call(stack, reqwest::Method::GET, &result_path, tenant, b"", None).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value = resp.json().await.unwrap();
        if !body["decision"].is_null() {
            break body;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for pipeline decision for session {sid}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    };

    // 7. Wait for webhook and verify HMAC signature
    let webhook = wait_for_webhook(stack, &sid, &tenant.webhook_secret).await;

    E2eFlowOutput {
        session_id: sid,
        doc_upload_json,
        result_json,
        webhook,
    }
}

async fn run_http_session_flow_for_tenant(
    stack: &IsolatedE2eStack,
    tenant: &SeededTenant,
    scenario_name: &str,
    doc_filename: &str,
    doc_content_type: &str,
    doc_bytes: &[u8],
    selfie_frames: &[Vec<u8>],
) -> E2eFlowOutput {
    run_http_session_flow_custom(
        stack,
        tenant,
        scenario_name,
        doc_filename,
        doc_content_type,
        doc_bytes,
        selfie_frames,
        None,
        r#"{"channel":"api"}"#,
    )
    .await
}

async fn run_http_session_flow(
    stack: &IsolatedE2eStack,
    scenario_name: &str,
    doc_filename: &str,
    doc_content_type: &str,
    doc_bytes: &[u8],
    selfie_frames: &[Vec<u8>],
) -> E2eFlowOutput {
    let tenant = seed_tenant(stack, scenario_name).await;
    run_http_session_flow_for_tenant(
        stack,
        &tenant,
        scenario_name,
        doc_filename,
        doc_content_type,
        doc_bytes,
        selfie_frames,
    )
    .await
}

#[tokio::test]
async fn e2e_happy_path_same_person() {
    let stack = start_isolated_stack("happy", commercial_engines()).await;
    let ktp_png = render_e2e_ktp_card_png(
        &SyntheticKtpInput {
            nik: "3171010101900001",
            nama: "BUDI SANTOSO",
            ttl: "JAKARTA, 01-01-1990",
            gender: "LAKI-LAKI",
        },
        &fixture_path("tests/golden/face_recognition_sface/001/input.png"),
    )
    .unwrap();
    let selfie_frames = load_image_as_jpeg_frames(
        &fixture_path("tests/golden/face_recognition_sface/002/input.png"),
        3,
    )
    .unwrap();

    let out = run_http_session_flow(
        &stack,
        "e2e-happy-path",
        "ktp.png",
        "image/png",
        &ktp_png,
        &selfie_frames,
    )
    .await;

    let status = out.result_json["status"].as_str().unwrap();
    assert!(
        matches!(status, "approved" | "manual_review"),
        "expected approved or manual_review, got {status}: {}",
        out.result_json
    );
    let outcome = out.result_json["decision"]["outcome"].as_str().unwrap();
    assert!(matches!(outcome, "approved" | "manual_review"));
    assert_eq!(out.result_json["face"]["match"]["band"], "match");
    assert_eq!(
        out.result_json["document"]["validation"]["nik_structure"],
        "pass"
    );
    assert_eq!(
        out.result_json["document"]["validation"]["nik_region"],
        "pass"
    );
    assert_eq!(
        out.result_json["document"]["validation"]["nik_dob_consistency"],
        "pass"
    );
    assert_eq!(
        out.result_json["document"]["validation"]["nik_gender_consistency"],
        "pass"
    );
    assert_eq!(
        out.result_json["document"]["fields"]["nik"]["value"],
        "3171********0001"
    );
    assert_eq!(out.webhook.payload["session_id"], out.session_id);
    assert_eq!(out.webhook.payload["status"], status);

    stack.shutdown().await;
}

#[tokio::test]
async fn e2e_different_person_face_mismatch() {
    let stack = start_isolated_stack("mismatch", commercial_engines()).await;
    let ktp_png = render_e2e_ktp_card_png(
        &SyntheticKtpInput {
            nik: "3171010101900001",
            nama: "BUDI SANTOSO",
            ttl: "JAKARTA, 01-01-1990",
            gender: "LAKI-LAKI",
        },
        &fixture_path("tests/golden/face_recognition_sface/001/input.png"),
    )
    .unwrap();
    let selfie_frames = load_image_as_jpeg_frames(
        &fixture_path("tests/golden/face_recognition_sface/003/input.png"),
        3,
    )
    .unwrap();

    let out = run_http_session_flow(
        &stack,
        "e2e-face-mismatch",
        "ktp.png",
        "image/png",
        &ktp_png,
        &selfie_frames,
    )
    .await;

    assert_eq!(out.result_json["status"], "rejected");
    assert_eq!(out.result_json["decision"]["outcome"], "rejected");
    let reasons: Vec<&str> = out.result_json["decision"]["reason_codes"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(
        reasons.contains(&"FACE_MISMATCH"),
        "expected FACE_MISMATCH in {reasons:?}"
    );
    assert_eq!(out.result_json["face"]["match"]["band"], "mismatch");
    assert_eq!(out.webhook.event, "session.completed");
    assert_eq!(out.webhook.payload["status"], "rejected");

    stack.shutdown().await;
}

#[tokio::test]
async fn e2e_invalid_nik_birth_date() {
    let stack = start_isolated_stack("nik_invalid", commercial_engines()).await;
    let ktp_png = render_e2e_ktp_card_png(
        &SyntheticKtpInput {
            nik: "3171013102900001",
            nama: "BUDI SANTOSO",
            ttl: "JAKARTA, 01-01-1990",
            gender: "LAKI-LAKI",
        },
        &fixture_path("tests/golden/face_recognition_sface/001/input.png"),
    )
    .unwrap();
    let selfie_frames = load_image_as_jpeg_frames(
        &fixture_path("tests/golden/face_recognition_sface/002/input.png"),
        3,
    )
    .unwrap();

    let out = run_http_session_flow(
        &stack,
        "e2e-nik-invalid",
        "ktp.png",
        "image/png",
        &ktp_png,
        &selfie_frames,
    )
    .await;

    assert_eq!(out.result_json["status"], "rejected");
    assert_eq!(out.result_json["decision"]["outcome"], "rejected");
    let reasons: Vec<&str> = out.result_json["decision"]["reason_codes"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(
        reasons.contains(&"NIK_INVALID"),
        "expected NIK_INVALID in {reasons:?}"
    );
    assert_eq!(
        out.result_json["document"]["validation"]["nik_structure"],
        "fail"
    );
    assert_eq!(out.webhook.event, "session.completed");
    assert_eq!(out.webhook.payload["status"], "rejected");

    stack.shutdown().await;
}

#[tokio::test]
async fn e2e_blurry_document_low_quality() {
    let stack = start_isolated_stack("blurry", commercial_engines()).await;
    let blurry_ktp = std::fs::read(fixture_path(
        "tests/fixtures/ktp_synthetic/neg_02_blurry.png",
    ))
    .unwrap();
    let selfie_frames = load_image_as_jpeg_frames(
        &fixture_path("tests/golden/face_recognition_sface/002/input.png"),
        3,
    )
    .unwrap();

    let out = run_http_session_flow(
        &stack,
        "e2e-blurry-doc",
        "blurry.png",
        "image/png",
        &blurry_ktp,
        &selfie_frames,
    )
    .await;

    assert_eq!(out.doc_upload_json["quality"]["ok"], false);
    let issues: Vec<&str> = out.doc_upload_json["quality"]["issues"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(
        issues.contains(&"blur"),
        "expected 'blur' in upload quality issues {issues:?}"
    );

    assert_eq!(out.result_json["status"], "rejected");
    assert_eq!(out.result_json["decision"]["outcome"], "rejected");
    let reasons: Vec<&str> = out.result_json["decision"]["reason_codes"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(
        reasons.contains(&"LOW_QUALITY"),
        "expected LOW_QUALITY in {reasons:?}"
    );
    assert_eq!(out.webhook.event, "session.completed");
    assert_eq!(out.webhook.payload["status"], "rejected");

    stack.shutdown().await;
}

#[tokio::test]
async fn e2e_dead_worker_manual_review_after_3_attempts() {
    let stack = start_isolated_stack("dead_worker", PipelineEngines::default()).await;
    let ktp_png = render_e2e_ktp_card_png(
        &SyntheticKtpInput {
            nik: "3171010101900001",
            nama: "BUDI SANTOSO",
            ttl: "JAKARTA, 01-01-1990",
            gender: "LAKI-LAKI",
        },
        &fixture_path("tests/golden/face_recognition_sface/001/input.png"),
    )
    .unwrap();

    let tenant = seed_tenant(&stack, "e2e-dead-worker").await;

    let create_body = serde_json::to_vec(&json!({
        "reference_id": "ref-dead-worker",
        "workflow": "ktp_selfie",
        "ttl_seconds": 900
    }))
    .unwrap();
    let create_resp = signed_api_call(
        &stack,
        reqwest::Method::POST,
        "/v1/sessions",
        &tenant,
        &create_body,
        Some(&format!("e2e-dead-{}", uuid::Uuid::new_v4())),
    )
    .await;
    assert_eq!(create_resp.status(), StatusCode::CREATED);
    let created: Value = create_resp.json().await.unwrap();
    let sid_str = created["id"].as_str().unwrap().to_owned();
    let sid: SessionId = sid_str.parse().unwrap();

    let aid_doc = ArtifactId::new();
    let stored_doc = stack
        .blob
        .put_encrypted(
            BlobContext {
                tenant_id: &tenant.tid,
                session_id: &sid,
                artifact_id: &aid_doc,
                kind: "doc_front",
                kek_ref: "local:e2e-kek",
            },
            &ktp_png,
        )
        .await
        .unwrap();
    artifacts::create(
        &stack.db,
        &tenant.tid,
        &NewArtifact {
            id: &aid_doc,
            session_id: &sid,
            kind: "doc_front",
            object_key: &stored_doc.object_key,
            sha256: &stored_doc.sha256,
            phash: None,
            wrapped_dek: &stored_doc.wrapped_dek,
            meta: None,
            delete_after: OffsetDateTime::now_utc() + Duration::days(30),
        },
    )
    .await
    .unwrap();

    sessions::update_status(
        &stack.db,
        &tenant.tid,
        &sid,
        SessionStatus::Created,
        SessionStatus::Capturing,
    )
    .await
    .unwrap();
    sessions::update_status(
        &stack.db,
        &tenant.tid,
        &sid,
        SessionStatus::Capturing,
        SessionStatus::Submitted,
    )
    .await
    .unwrap();

    let isolated_stream = format!("jobs:pipeline:e2e-dead-reap:{sid_str}");
    let group = "workers".to_owned();
    worker::ensure_group(&stack.redis_client, &isolated_stream, &group)
        .await
        .unwrap();

    let mut conn = stack
        .redis_client
        .get_multiplexed_async_connection()
        .await
        .unwrap();
    let _: String = redis::cmd("XADD")
        .arg(&isolated_stream)
        .arg("*")
        .arg("session_id")
        .arg(&sid_str)
        .arg("tenant_id")
        .arg(tenant.tid.to_string())
        .arg("attempt")
        .arg("1")
        .query_async(&mut conn)
        .await
        .unwrap();

    let reaper_settings = WorkerSettings {
        pipeline_stream: isolated_stream.clone(),
        pipeline_group: group.clone(),
        webhook_stream: stack.webhook_stream.clone(),
        consumer_name: "e2e-reaper".to_owned(),
        claim_idle_ms: 40,
        max_attempts: 3,
        ..WorkerSettings::default()
    };
    let reaper = WorkerApp::new(
        stack.db.clone(),
        stack.redis_client.clone(),
        Arc::clone(&stack.blob),
        PipelineEngines::default(),
        PipelineConfig::default(),
        reaper_settings,
    )
    .unwrap();

    for (attempt_idx, consumer) in ["dead-worker-1", "dead-worker-2"].iter().enumerate() {
        let reply: StreamReadReply = redis::cmd("XREADGROUP")
            .arg("GROUP")
            .arg(&group)
            .arg(consumer)
            .arg("COUNT")
            .arg(1_usize)
            .arg("STREAMS")
            .arg(&isolated_stream)
            .arg(">")
            .query_async(&mut conn)
            .await
            .unwrap();
        assert_eq!(reply.keys[0].ids.len(), 1, "attempt {}", attempt_idx + 1);
        tokio::time::sleep(std::time::Duration::from_millis(60)).await;
        let report = reaper.reap_once().await.unwrap();
        assert_eq!(report.requeued, 1);
        assert_eq!(report.failed_closed, 0);
    }

    let reply3: StreamReadReply = redis::cmd("XREADGROUP")
        .arg("GROUP")
        .arg(&group)
        .arg("dead-worker-3")
        .arg("COUNT")
        .arg(1_usize)
        .arg("STREAMS")
        .arg(&isolated_stream)
        .arg(">")
        .query_async(&mut conn)
        .await
        .unwrap();
    assert_eq!(reply3.keys[0].ids.len(), 1);
    tokio::time::sleep(std::time::Duration::from_millis(60)).await;
    let report3 = reaper.reap_once().await.unwrap();
    assert_eq!(report3.requeued, 0);
    assert_eq!(report3.failed_closed, 1);

    let res_resp = signed_api_call(
        &stack,
        reqwest::Method::GET,
        &format!("/v1/sessions/{sid_str}/result"),
        &tenant,
        b"",
        None,
    )
    .await;
    assert_eq!(res_resp.status(), StatusCode::OK);
    let result_json: Value = res_resp.json().await.unwrap();
    assert_eq!(result_json["status"], "manual_review");
    assert_eq!(result_json["decision"]["outcome"], "manual_review");
    assert_eq!(
        result_json["decision"]["reason_codes"],
        json!(["MODULE_ERROR"])
    );

    let wh = wait_for_webhook(&stack, &sid_str, &tenant.webhook_secret).await;
    assert_eq!(wh.event, "session.manual_review");
    assert_eq!(wh.payload["status"], "manual_review");

    let _: i64 = redis::cmd("DEL")
        .arg(&isolated_stream)
        .query_async(&mut conn)
        .await
        .unwrap();

    stack.shutdown().await;
}

#[tokio::test]
async fn e2e_document_reuse() {
    let stack = start_isolated_stack("doc_reuse", commercial_engines()).await;
    let tenant = seed_tenant(&stack, "e2e-doc-reuse").await;

    let ktp_png = render_e2e_ktp_card_png(
        &SyntheticKtpInput {
            nik: "3171010101900001",
            nama: "BUDI SANTOSO",
            ttl: "JAKARTA, 01-01-1990",
            gender: "LAKI-LAKI",
        },
        &fixture_path("tests/golden/face_recognition_sface/001/input.png"),
    )
    .unwrap();
    let selfie_frames = load_image_as_jpeg_frames(
        &fixture_path("tests/golden/face_recognition_sface/002/input.png"),
        3,
    )
    .unwrap();

    let out1 = run_http_session_flow_for_tenant(
        &stack,
        &tenant,
        "e2e-doc-reuse-1",
        "ktp.png",
        "image/png",
        &ktp_png,
        &selfie_frames,
    )
    .await;

    let out2 = run_http_session_flow_for_tenant(
        &stack,
        &tenant,
        "e2e-doc-reuse-2",
        "ktp.png",
        "image/png",
        &ktp_png,
        &selfie_frames,
    )
    .await;

    let sid1: SessionId = out1.session_id.parse().unwrap();
    let checks1 = ekyc_storage::results::list_check_results(&stack.db, &tenant.tid, &sid1)
        .await
        .unwrap();
    let integrity1 = checks1
        .iter()
        .find(|c| c.module == "integrity")
        .expect("session 1 integrity check result");
    assert_eq!(integrity1.status, "pass");
    assert!(integrity1.reason_codes.is_empty());

    let sid2: SessionId = out2.session_id.parse().unwrap();
    let checks2 = ekyc_storage::results::list_check_results(&stack.db, &tenant.tid, &sid2)
        .await
        .unwrap();
    let integrity2 = checks2
        .iter()
        .find(|c| c.module == "integrity")
        .expect("session 2 integrity check result");
    assert_eq!(integrity2.status, "fail");
    assert!(
        integrity2
            .reason_codes
            .contains(&"DUPLICATE_DOCUMENT".to_owned()),
        "expected DUPLICATE_DOCUMENT in {:?}",
        integrity2.reason_codes
    );
    assert!(
        integrity2.details["duplicate_hits"].as_u64().unwrap_or(0) >= 1,
        "expected duplicate_hits >= 1, got {}",
        integrity2.details
    );
    assert_eq!(integrity2.details["exact_sha256_hit"], json!(true));
    assert_eq!(integrity2.details["min_hamming_distance"], json!(0));

    stack.shutdown().await;
}

#[tokio::test]
async fn e2e_injection_replay() {
    let stack = start_isolated_stack("injection_replay", commercial_engines()).await;
    let tenant = seed_tenant_with_policy(&stack, "e2e-inj-replay", "default-financial@2").await;

    let ktp_png = render_e2e_ktp_card_png(
        &SyntheticKtpInput {
            nik: "3171010101900001",
            nama: "BUDI SANTOSO",
            ttl: "JAKARTA, 01-01-1990",
            gender: "LAKI-LAKI",
        },
        &fixture_path("tests/golden/face_recognition_sface/001/input.png"),
    )
    .unwrap();

    // 1. Verify wrong X-Capture-Mac is rejected with 401 Unauthorized.
    let create_body = serde_json::to_vec(&json!({
        "reference_id": "ref-e2e-bad-mac",
        "workflow": "ktp_selfie",
        "ttl_seconds": 900
    }))
    .unwrap();
    let create_resp = signed_api_call(
        &stack,
        reqwest::Method::POST,
        "/v1/sessions",
        &tenant,
        &create_body,
        Some("e2e-bad-mac-idem"),
    )
    .await;
    assert_eq!(create_resp.status(), StatusCode::CREATED);
    let created: Value = create_resp.json().await.unwrap();
    let bad_sid = created["id"].as_str().unwrap();
    let bad_token = created["session_token"].as_str().unwrap();

    let ch_resp = stack
        .http
        .get(format!(
            "{}/v1/sessions/{bad_sid}/challenge",
            stack.api_base
        ))
        .header("authorization", format!("Bearer {bad_token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(ch_resp.status(), StatusCode::OK);
    let ch: Value = ch_resp.json().await.unwrap();
    let nonce = URL_SAFE_NO_PAD
        .decode(ch["nonce"].as_str().unwrap())
        .unwrap();
    let capture_key: [u8; 32] = URL_SAFE_NO_PAD
        .decode(ch["capture_key"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();

    let ts = now_unix();
    let mut mp_bad = MultipartBuilder::new();
    mp_bad.text("side", "front");
    mp_bad.file("image", "ktp.png", "image/png", &ktp_png);
    let (bad_ct, bad_body) = mp_bad.finish();
    let bad_doc_resp = stack
        .http
        .post(format!("{}/v1/sessions/{bad_sid}/document", stack.api_base))
        .header("authorization", format!("Bearer {bad_token}"))
        .header("x-timestamp", ts.to_string())
        .header(
            "x-capture-mac",
            sign_capture_mac(&capture_key, &nonce, b"tampered-bytes", ts),
        )
        .header("content-type", bad_ct)
        .body(bad_body)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_doc_resp.status(), StatusCode::UNAUTHORIZED);

    // 2. Identical repeated selfie frames trigger INJECTION_DETECTED under Policy v2.
    let selfie_frames = load_image_as_jpeg_frames(
        &fixture_path("tests/golden/face_recognition_sface/002/input.png"),
        3,
    )
    .unwrap();
    let out = run_http_session_flow_custom(
        &stack,
        &tenant,
        "e2e-inj-replay",
        "ktp.png",
        "image/png",
        &ktp_png,
        &selfie_frames,
        None,
        r#"{"channel":"web"}"#,
    )
    .await;

    assert_eq!(out.result_json["status"], "rejected");
    assert_eq!(out.result_json["decision"]["outcome"], "rejected");
    assert_eq!(out.result_json["decision"]["policy"], "default-financial@2");
    let reasons: Vec<&str> = out.result_json["decision"]["reason_codes"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(
        reasons.contains(&"INJECTION_DETECTED"),
        "expected INJECTION_DETECTED in {reasons:?}"
    );

    let sid: SessionId = out.session_id.parse().unwrap();
    let checks = ekyc_storage::results::list_check_results(&stack.db, &tenant.tid, &sid)
        .await
        .unwrap();
    let inj = checks
        .iter()
        .find(|c| c.module == "injection")
        .expect("injection check result");
    assert_eq!(inj.status, "fail");
    assert!(inj.reason_codes.contains(&"INJECTION_DETECTED".to_owned()));
    let indicators: Vec<&str> = inj.details["indicators"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(
        indicators.contains(&"duplicate_frames_replay"),
        "expected duplicate_frames_replay in {indicators:?}"
    );

    stack.shutdown().await;
}

#[tokio::test]
async fn e2e_duplicate_face() {
    let stack = start_isolated_stack("dup_face", commercial_engines()).await;
    let tenant = seed_tenant_with_policy(&stack, "e2e-dup-face", "default-financial@1").await;

    let ktp1 = render_e2e_ktp_card_png(
        &SyntheticKtpInput {
            nik: "3171010101900001",
            nama: "BUDI SANTOSO",
            ttl: "JAKARTA, 01-01-1990",
            gender: "LAKI-LAKI",
        },
        &fixture_path("tests/golden/face_recognition_sface/001/input.png"),
    )
    .unwrap();
    let selfie1 = load_image_as_jpeg_frames(
        &fixture_path("tests/golden/face_recognition_sface/001/input.png"),
        3,
    )
    .unwrap();

    let out1 = run_http_session_flow_for_tenant(
        &stack,
        &tenant,
        "e2e-dup-face-1",
        "ktp1.png",
        "image/png",
        &ktp1,
        &selfie1,
    )
    .await;
    assert_eq!(
        out1.result_json["status"], "approved",
        "session 1 must approve to persist verified face_embedding: {}",
        out1.result_json
    );

    // Session 2: same tenant, different NIK/name (distinct card image) with same person's face.
    let ktp2 = render_e2e_ktp_card_png(
        &SyntheticKtpInput {
            nik: "3171010101900002",
            nama: "ANDI WIJAYA",
            ttl: "JAKARTA, 02-02-1992",
            gender: "LAKI-LAKI",
        },
        &fixture_path("tests/golden/face_recognition_sface/001/input.png"),
    )
    .unwrap();
    let selfie2 = load_image_as_jpeg_frames(
        &fixture_path("tests/golden/face_recognition_sface/002/input.png"),
        3,
    )
    .unwrap();

    let out2 = run_http_session_flow_for_tenant(
        &stack,
        &tenant,
        "e2e-dup-face-2",
        "ktp2.png",
        "image/png",
        &ktp2,
        &selfie2,
    )
    .await;

    assert_eq!(out2.result_json["status"], "manual_review");
    assert_eq!(out2.result_json["decision"]["outcome"], "manual_review");
    let reasons: Vec<&str> = out2.result_json["decision"]["reason_codes"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(
        reasons.contains(&"DUPLICATE_FACE"),
        "expected DUPLICATE_FACE in {reasons:?}"
    );
    assert!(
        out2.result_json["duplicates"]["face_hits"]
            .as_u64()
            .unwrap_or(0)
            >= 1,
        "expected duplicates.face_hits >= 1: {}",
        out2.result_json
    );

    let sid2: SessionId = out2.session_id.parse().unwrap();
    let open_reviews = reviews::list(&stack.db, Some(&tenant.tid), Some(ReviewStatus::Open), 20)
        .await
        .unwrap();
    assert!(
        open_reviews.iter().any(|r| r.session_id == sid2),
        "expected open manual review row for session {sid2}"
    );

    stack.shutdown().await;
}

#[tokio::test]
async fn e2e_policy_v2_screen_recapture_rejected() {
    let stack = start_isolated_stack("v2_recapture", commercial_engines()).await;
    let tenant = seed_tenant_with_policy(&stack, "e2e-v2-recap", "default-financial@2").await;

    let ktp_screen = render_e2e_screen_recaptured_ktp_png(
        &SyntheticKtpInput {
            nik: "3171010101900001",
            nama: "BUDI SANTOSO",
            ttl: "JAKARTA, 01-01-1990",
            gender: "LAKI-LAKI",
        },
        &fixture_path("tests/golden/face_recognition_sface/001/input.png"),
    )
    .unwrap();
    let selfie_frames = load_printed_photo_selfie_frames(
        &fixture_path("tests/golden/face_recognition_sface/002/input.png"),
        6,
    )
    .unwrap();
    let ts_ms = [0_u64, 185, 395, 620, 835, 1070];

    let out = run_http_session_flow_custom(
        &stack,
        &tenant,
        "e2e-v2-screen-recap",
        "ktp_screen.png",
        "image/png",
        &ktp_screen,
        &selfie_frames,
        Some(&ts_ms),
        r#"{"channel":"web"}"#,
    )
    .await;

    assert_eq!(out.result_json["status"], "rejected");
    assert_eq!(out.result_json["decision"]["outcome"], "rejected");
    assert_eq!(out.result_json["decision"]["policy"], "default-financial@2");
    let reasons: Vec<&str> = out.result_json["decision"]["reason_codes"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(
        reasons.contains(&"DOCUMENT_RECAPTURED"),
        "expected DOCUMENT_RECAPTURED in {reasons:?}"
    );

    let sid: SessionId = out.session_id.parse().unwrap();
    let checks = ekyc_storage::results::list_check_results(&stack.db, &tenant.tid, &sid)
        .await
        .unwrap();
    let forgery = checks
        .iter()
        .find(|c| c.module == "doc_forgery")
        .expect("doc_forgery check result");
    assert_eq!(forgery.status, "fail");
    assert!(
        forgery
            .reason_codes
            .contains(&"DOCUMENT_RECAPTURED".to_owned())
    );
    assert_eq!(forgery.details["recapture"], json!("screen"));

    stack.shutdown().await;
}

#[tokio::test]
async fn e2e_policy_v2_printed_photo_liveness_failed() {
    let stack = start_isolated_stack("v2_printed_liveness", commercial_engines()).await;
    let tenant = seed_tenant_with_policy(&stack, "e2e-v2-liveness", "default-financial@2").await;

    let ktp_png = render_e2e_ktp_card_png(
        &SyntheticKtpInput {
            nik: "3171010101900001",
            nama: "BUDI SANTOSO",
            ttl: "JAKARTA, 01-01-1990",
            gender: "LAKI-LAKI",
        },
        &fixture_path("tests/golden/face_recognition_sface/001/input.png"),
    )
    .unwrap();
    let selfie_frames = load_printed_photo_selfie_frames(
        &fixture_path("tests/golden/face_recognition_sface/002/input.png"),
        6,
    )
    .unwrap();
    let ts_ms = [0_u64, 185, 395, 620, 835, 1070];

    let out = run_http_session_flow_custom(
        &stack,
        &tenant,
        "e2e-v2-printed-liveness",
        "ktp.png",
        "image/png",
        &ktp_png,
        &selfie_frames,
        Some(&ts_ms),
        r#"{"channel":"web"}"#,
    )
    .await;

    assert_eq!(out.result_json["status"], "rejected");
    assert_eq!(out.result_json["decision"]["outcome"], "rejected");
    assert_eq!(out.result_json["decision"]["policy"], "default-financial@2");
    let reasons: Vec<&str> = out.result_json["decision"]["reason_codes"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(
        reasons.contains(&"LIVENESS_FAILED"),
        "expected LIVENESS_FAILED in {reasons:?}"
    );

    let sid: SessionId = out.session_id.parse().unwrap();
    let checks = ekyc_storage::results::list_check_results(&stack.db, &tenant.tid, &sid)
        .await
        .unwrap();
    let inj = checks
        .iter()
        .find(|c| c.module == "injection")
        .expect("injection check result");
    assert_eq!(
        inj.status, "pass",
        "printed photo with distinct pHashes & jittered timestamps must pass injection: {inj:?}"
    );
    let active = checks
        .iter()
        .find(|c| c.module == "active_liveness")
        .expect("active_liveness check result");
    assert_eq!(active.status, "fail");
    assert!(
        active.reason_codes.contains(&"LIVENESS_FAILED".to_owned()),
        "expected LIVENESS_FAILED in active_liveness: {active:?}"
    );

    stack.shutdown().await;
}

#[tokio::test]
#[ignore = "noncommercial"]
async fn e2e_happy_path_with_real_minifasnet_liveness() {
    let root = repo_root();
    let mut engines = commercial_engines();
    let manifest = ModelManifest::from_file(root.join("models").join("manifest.toml")).unwrap();
    let liveness = MiniFasNetLiveness::from_manifest(
        &manifest,
        &root.join("models").join("bin"),
        &LicensePolicy {
            env: "dev".to_owned(),
            allow_noncommercial_models: true,
        },
        1,
        ExecutionProvider::Cpu,
        PassiveLivenessConfig::default(),
    )
    .unwrap();
    liveness.warm_up().unwrap();
    engines.passive_liveness = Some(Arc::new(liveness));

    let stack = start_isolated_stack("noncommercial", engines).await;

    let ktp_png = render_e2e_ktp_card_png(
        &SyntheticKtpInput {
            nik: "3171010101900001",
            nama: "BUDI SANTOSO",
            ttl: "JAKARTA, 01-01-1990",
            gender: "LAKI-LAKI",
        },
        &fixture_path("tests/golden/face_recognition_sface/001/input.png"),
    )
    .unwrap();
    let selfie_frames = load_image_as_jpeg_frames(
        &fixture_path("tests/golden/face_recognition_sface/002/input.png"),
        3,
    )
    .unwrap();

    let tid = TenantId::new();
    tenants::create(
        &stack.db,
        &NewTenant {
            id: &tid,
            name: "e2e-noncommercial-6models",
            kek_ref: "local:e2e-kek",
            retention_days: 30,
            default_policy: "default-financial@1",
            webhook_url: None,
            webhook_secret: None,
            allow_unmask_nik: false,
        },
    )
    .await
    .unwrap();

    let sid = SessionId::new();
    let doc_types = vec!["ktp_el".to_owned()];
    sessions::create(
        &stack.db,
        &tid,
        &NewSession {
            id: &sid,
            reference_id: Some("ref-6models"),
            workflow: Workflow::KtpSelfie,
            document_types: &doc_types,
            policy_version: Some("default-financial@1"),
            redirect_url: None,
            webhook_url: None,
            locale: "id-ID",
            subject_ref: None,
            metadata: None,
            expires_at: OffsetDateTime::now_utc() + Duration::minutes(15),
        },
    )
    .await
    .unwrap();
    sessions::update_status(
        &stack.db,
        &tid,
        &sid,
        SessionStatus::Created,
        SessionStatus::Capturing,
    )
    .await
    .unwrap();
    sessions::update_status(
        &stack.db,
        &tid,
        &sid,
        SessionStatus::Capturing,
        SessionStatus::Submitted,
    )
    .await
    .unwrap();

    let aid_doc = ArtifactId::new();
    let doc_stored = stack
        .blob
        .put_encrypted(
            BlobContext {
                tenant_id: &tid,
                session_id: &sid,
                artifact_id: &aid_doc,
                kind: "doc_front",
                kek_ref: "local:e2e-kek",
            },
            &ktp_png,
        )
        .await
        .unwrap();
    artifacts::create(
        &stack.db,
        &tid,
        &NewArtifact {
            id: &aid_doc,
            session_id: &sid,
            kind: "doc_front",
            object_key: &doc_stored.object_key,
            sha256: &doc_stored.sha256,
            phash: None,
            wrapped_dek: &doc_stored.wrapped_dek,
            meta: None,
            delete_after: OffsetDateTime::now_utc() + Duration::days(30),
        },
    )
    .await
    .unwrap();

    for (idx, frame) in selfie_frames.iter().enumerate() {
        let aid = ArtifactId::new();
        let stored = stack
            .blob
            .put_encrypted(
                BlobContext {
                    tenant_id: &tid,
                    session_id: &sid,
                    artifact_id: &aid,
                    kind: "selfie_frame",
                    kek_ref: "local:e2e-kek",
                },
                frame,
            )
            .await
            .unwrap();
        artifacts::create(
            &stack.db,
            &tid,
            &NewArtifact {
                id: &aid,
                session_id: &sid,
                kind: "selfie_frame",
                object_key: &stored.object_key,
                sha256: &stored.sha256,
                phash: None,
                wrapped_dek: &stored.wrapped_dek,
                meta: Some(&json!({ "index": idx })),
                delete_after: OffsetDateTime::now_utc() + Duration::days(30),
            },
        )
        .await
        .unwrap();
    }

    let mut conn = stack
        .redis_client
        .get_multiplexed_async_connection()
        .await
        .unwrap();
    let _: String = redis::cmd("XADD")
        .arg(&stack.pipeline_stream)
        .arg("*")
        .arg("session_id")
        .arg(sid.to_string())
        .arg("tenant_id")
        .arg(tid.to_string())
        .arg("attempt")
        .arg("1")
        .query_async(&mut conn)
        .await
        .unwrap();

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
    let session = loop {
        let rec = sessions::get(&stack.db, &tid, &sid).await.unwrap().unwrap();
        if matches!(
            rec.status,
            SessionStatus::Approved | SessionStatus::Rejected | SessionStatus::ManualReview
        ) {
            break rec;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for 6-model pipeline completion"
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    };

    assert!(
        matches!(
            session.status,
            SessionStatus::Approved | SessionStatus::ManualReview
        ),
        "unexpected status with all 6 real ONNX models: {}",
        session.status
    );

    stack.shutdown().await;
}
