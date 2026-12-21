#![allow(clippy::unwrap_used)]

use api::build_router;
use api::middleware::rate_limit::InMemoryRateLimiter;
use api::queue::InMemoryJobQueue;
use api::routes::internal::{HEADER_REVIEWER_TOTP, compute_totp_for_counter};
use api::settings::Settings;
use api::state::{
    AlwaysReadyProbe, AppState, InMemoryAuthStore, InMemoryBlobStore, InMemoryIdempotencyStore,
    InMemorySessionStore, SessionStore,
};
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use ekyc_core::{
    ArtifactId, CheckResultId, ReviewId, SessionId, SessionStatus, TenantId, Workflow,
};
use ekyc_security::kms::{Kms, LocalKms};
use ekyc_security::token::{SessionTokenIssuer, SessionTokenVerifier};
use ekyc_storage::artifacts::NewArtifact;
use ekyc_storage::results::{CheckResultRecord, DecisionRecord};
use ekyc_storage::reviews::{ReviewRecord, ReviewStatus};
use ekyc_storage::sessions::NewSession;
use ekyc_storage::tenants::TenantRecord;
use ekyc_storage::{BlobContext, BlobStore};
use http_body_util::BodyExt;
use image::codecs::jpeg::JpegEncoder;
use image::{ColorType, ImageEncoder};
use serde_json::json;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use time::{Duration, OffsetDateTime};
use tower::ServiceExt;

const TOK_ALICE: &str = "rev_tok_alice_secret";
const TOK_BOB: &str = "rev_tok_bob_secret";

struct ReviewTestEnv {
    app: axum::Router,
    session_store: Arc<InMemorySessionStore>,
    tenant_id: TenantId,
    session_id: SessionId,
    review_id: ReviewId,
    doc_bytes: Vec<u8>,
}

fn make_jpeg(w: u32, h: u32) -> Vec<u8> {
    let data = vec![140_u8; (w * h * 3) as usize];
    let mut out = Vec::new();
    JpegEncoder::new_with_quality(&mut out, 85)
        .write_image(&data, w, h, ColorType::Rgb8.into())
        .unwrap();
    out
}

async fn setup_review_env(totp_secret: Option<String>) -> ReviewTestEnv {
    let session_store = Arc::new(InMemorySessionStore::default());
    let kms: Arc<dyn Kms> = Arc::new(LocalKms::from_bytes([19_u8; 32]));
    let blob_store = Arc::new(InMemoryBlobStore::new(kms.clone()));

    let tenant_id = TenantId::new();
    session_store.insert_tenant(TenantRecord {
        id: tenant_id,
        name: "review-tenant".to_owned(),
        kek_ref: "local:review-kek".to_owned(),
        retention_days: 30,
        default_policy: "default-financial@2".to_owned(),
        webhook_url: Some("https://hooks.example.com/ekyc".to_owned()),
        webhook_secret: Some("whsec_review".to_owned()),
        allow_unmask_nik: false,
        created_at: OffsetDateTime::now_utc(),
    });

    let session_id = SessionId::new();
    let doc_types = vec!["ktp_el".to_owned()];
    session_store
        .create_session(
            &tenant_id,
            &NewSession {
                id: &session_id,
                reference_id: Some("cust-42"),
                workflow: Workflow::KtpSelfie,
                document_types: &doc_types,
                policy_version: Some("default-financial@2"),
                redirect_url: None,
                webhook_url: Some("https://hooks.example.com/ekyc"),
                locale: "id-ID",
                subject_ref: None,
                metadata: None,
                expires_at: OffsetDateTime::now_utc() + Duration::minutes(15),
            },
        )
        .await
        .unwrap();

    // Advance Created -> Capturing -> Submitted -> Processing -> ManualReview
    for (from, to) in [
        (SessionStatus::Created, SessionStatus::Capturing),
        (SessionStatus::Capturing, SessionStatus::Submitted),
        (SessionStatus::Submitted, SessionStatus::Processing),
        (SessionStatus::Processing, SessionStatus::ManualReview),
    ] {
        session_store
            .update_session_status(&tenant_id, &session_id, from, to)
            .await
            .unwrap();
    }

    // Seed check results including PII in ocr_extract (which MUST be redacted) and integrity duplicate_hits
    session_store.insert_check_result(CheckResultRecord {
        id: CheckResultId::new(),
        tenant_id,
        session_id,
        module: "ocr_extract".to_owned(),
        status: "pass".to_owned(),
        model_name: "ppocr".to_owned(),
        model_version: "v4".to_owned(),
        model_sha256: vec![1, 2, 3],
        score: Some(0.95),
        passed: Some(true),
        reason_codes: vec![],
        details: json!({
            "fields": {
                "nik": { "value": "3171012345670001", "confidence": 0.99 },
                "name": { "value": "BUDI SANTOSO", "confidence": 0.97 }
            }
        }),
        latency_ms: 85,
        created_at: OffsetDateTime::now_utc(),
    });
    session_store.insert_check_result(CheckResultRecord {
        id: CheckResultId::new(),
        tenant_id,
        session_id,
        module: "integrity".to_owned(),
        status: "fail".to_owned(),
        model_name: "none".to_owned(),
        model_version: "1".to_owned(),
        model_sha256: vec![],
        score: None,
        passed: Some(false),
        reason_codes: vec!["DUPLICATE_DOCUMENT".to_owned()],
        details: json!({ "duplicate_hits": 2 }),
        latency_ms: 12,
        created_at: OffsetDateTime::now_utc(),
    });
    session_store.insert_check_result(CheckResultRecord {
        id: CheckResultId::new(),
        tenant_id,
        session_id,
        module: "face_match".to_owned(),
        status: "inconclusive".to_owned(),
        model_name: "sface".to_owned(),
        model_version: "2021dec".to_owned(),
        model_sha256: vec![4, 5, 6],
        score: Some(0.38),
        passed: Some(false),
        reason_codes: vec!["FACE_BORDERLINE".to_owned()],
        details: json!({ "band": "borderline" }),
        latency_ms: 40,
        created_at: OffsetDateTime::now_utc(),
    });

    session_store.insert_decision(DecisionRecord {
        session_id,
        tenant_id,
        outcome: "manual_review".to_owned(),
        risk_score: 52,
        reason_codes: vec![
            "FACE_BORDERLINE".to_owned(),
            "DUPLICATE_DOCUMENT".to_owned(),
        ],
        policy: "default-financial@2".to_owned(),
        decided_by: "engine".to_owned(),
        decided_at: OffsetDateTime::now_utc(),
    });

    // Store encrypted doc_front artifact
    let doc_bytes = make_jpeg(320, 200);
    let art_id = ArtifactId::new();
    let stored = blob_store
        .put_encrypted(
            BlobContext {
                tenant_id: &tenant_id,
                session_id: &session_id,
                artifact_id: &art_id,
                kind: "doc_front",
                kek_ref: "local:review-kek",
            },
            &doc_bytes,
        )
        .await
        .unwrap();
    session_store
        .create_artifact(
            &tenant_id,
            &NewArtifact {
                id: &art_id,
                session_id: &session_id,
                kind: "doc_front",
                object_key: &stored.object_key,
                sha256: &stored.sha256,
                phash: None,
                wrapped_dek: &stored.wrapped_dek,
                meta: None,
                delete_after: OffsetDateTime::now_utc() + Duration::days(30),
            },
        )
        .await
        .unwrap();

    let now = OffsetDateTime::now_utc();
    let review_id = ReviewId::new();
    session_store.insert_review(ReviewRecord {
        id: review_id,
        tenant_id,
        session_id,
        status: ReviewStatus::Open,
        claimed_by: None,
        claimed_at: None,
        note: None,
        created_at: now,
        updated_at: now,
    });

    let issuer = SessionTokenIssuer::generate("k1").unwrap();
    let verifier = SessionTokenVerifier::with_key("k1", issuer.public_key().unwrap());
    let settings = Settings {
        reviewer_tokens: vec![TOK_ALICE.to_owned(), TOK_BOB.to_owned()],
        reviewer_totp_secret: totp_secret,
        ..Default::default()
    };

    let state = AppState {
        auth_store: Arc::new(InMemoryAuthStore::default()),
        idempotency_store: Arc::new(InMemoryIdempotencyStore::default()),
        session_store: session_store.clone(),
        blob_store,
        kms,
        job_queue: Arc::new(InMemoryJobQueue::default()),
        rate_limiter: Arc::new(InMemoryRateLimiter::default()),
        readiness: Arc::new(AlwaysReadyProbe),
        token_issuer: issuer,
        token_verifier: verifier,
        prometheus: None,
        settings,
    };

    ReviewTestEnv {
        app: build_router(state),
        session_store,
        tenant_id,
        session_id,
        review_id,
        doc_bytes,
    }
}

async fn read_json(resp: axum::response::Response) -> serde_json::Value {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn internal_auth_rejects_missing_bad_token_and_enforces_totp() {
    let env_no_totp = setup_review_env(None).await;

    // Missing Authorization -> 401
    let resp = env_no_totp
        .app
        .clone()
        .oneshot(
            Request::get("/internal/reviews")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Bad Bearer token -> 401
    let resp = env_no_totp
        .app
        .clone()
        .oneshot(
            Request::get("/internal/reviews")
                .header(header::AUTHORIZATION, "Bearer wrong_token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Valid token -> 200
    let resp = env_no_totp
        .app
        .oneshot(
            Request::get("/internal/reviews?status=open")
                .header(header::AUTHORIZATION, format!("Bearer {TOK_ALICE}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // With TOTP secret configured
    let raw_secret = b"12345678901234567890";
    let env_totp = setup_review_env(Some("12345678901234567890".to_owned())).await;

    // Missing TOTP header -> 401
    let resp = env_totp
        .app
        .clone()
        .oneshot(
            Request::get("/internal/reviews")
                .header(header::AUTHORIZATION, format!("Bearer {TOK_ALICE}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Wrong TOTP header -> 401
    let resp = env_totp
        .app
        .clone()
        .oneshot(
            Request::get("/internal/reviews")
                .header(header::AUTHORIZATION, format!("Bearer {TOK_ALICE}"))
                .header(HEADER_REVIEWER_TOTP, "000000")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Valid TOTP code -> 200
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let code_bytes = compute_totp_for_counter(raw_secret, now_secs / 30);
    let code = std::str::from_utf8(&code_bytes).unwrap();
    let resp = env_totp
        .app
        .oneshot(
            Request::get("/internal/reviews")
                .header(header::AUTHORIZATION, format!("Bearer {TOK_ALICE}"))
                .header(HEADER_REVIEWER_TOTP, code)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn internal_claim_mutual_exclusion_and_release() {
    let env = setup_review_env(None).await;
    let rev_id = env.review_id;

    // Reviewer A claims -> 200
    let resp = env
        .app
        .clone()
        .oneshot(
            Request::post(format!("/internal/reviews/{rev_id}/claim"))
                .header(header::AUTHORIZATION, format!("Bearer {TOK_ALICE}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_json(resp).await;
    assert_eq!(body["review"]["status"], "claimed");
    let alice_id = body["review"]["claimed_by"].as_str().unwrap().to_owned();
    assert!(alice_id.starts_with("rev_"));

    // Reviewer B cannot claim same case -> 409
    let resp = env
        .app
        .clone()
        .oneshot(
            Request::post(format!("/internal/reviews/{rev_id}/claim"))
                .header(header::AUTHORIZATION, format!("Bearer {TOK_BOB}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CONFLICT);

    // Reviewer B cannot release Reviewer A's lock -> 409
    let resp = env
        .app
        .clone()
        .oneshot(
            Request::post(format!("/internal/reviews/{rev_id}/release"))
                .header(header::AUTHORIZATION, format!("Bearer {TOK_BOB}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CONFLICT);

    // Reviewer A releases -> 200
    let resp = env
        .app
        .clone()
        .oneshot(
            Request::post(format!("/internal/reviews/{rev_id}/release"))
                .header(header::AUTHORIZATION, format!("Bearer {TOK_ALICE}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let rel_body = read_json(resp).await;
    assert_eq!(rel_body["review"]["status"], "open");
    assert!(rel_body["review"]["claimed_by"].is_null());

    // Reviewer B can now claim -> 200
    let resp = env
        .app
        .clone()
        .oneshot(
            Request::post(format!("/internal/reviews/{rev_id}/claim"))
                .header(header::AUTHORIZATION, format!("Bearer {TOK_BOB}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bob_body = read_json(resp).await;
    assert_eq!(bob_body["review"]["status"], "claimed");
    assert_ne!(bob_body["review"]["claimed_by"].as_str().unwrap(), alice_id);

    // Expired claim lock allows Reviewer A to take over
    env.session_store
        .set_review_claimed_at(&rev_id, OffsetDateTime::now_utc() - Duration::minutes(20));
    let resp = env
        .app
        .oneshot(
            Request::post(format!("/internal/reviews/{rev_id}/claim"))
                .header(header::AUTHORIZATION, format!("Bearer {TOK_ALICE}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(read_json(resp).await["review"]["claimed_by"], alice_id);
}

#[tokio::test]
async fn internal_signed_artifact_url_audits_every_view_and_rejects_tamper_or_expiry() {
    let env = setup_review_env(None).await;
    let rev_id = env.review_id;

    // List reviews with status & tenant filters
    let list_resp = env
        .app
        .clone()
        .oneshot(
            Request::get(format!(
                "/internal/reviews?status=open&tenant={}",
                env.tenant_id
            ))
            .header(header::AUTHORIZATION, format!("Bearer {TOK_ALICE}"))
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_resp.status(), StatusCode::OK);
    let list_json = read_json(list_resp).await;
    assert_eq!(list_json["items"].as_array().unwrap().len(), 1);
    assert_eq!(list_json["items"][0]["decision_outcome"], "manual_review");
    assert_eq!(list_json["items"][0]["risk_score"], 52);

    // Get review detail
    let detail_resp = env
        .app
        .clone()
        .oneshot(
            Request::get(format!("/internal/reviews/{rev_id}"))
                .header(header::AUTHORIZATION, format!("Bearer {TOK_ALICE}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(detail_resp.status(), StatusCode::OK);
    let detail = read_json(detail_resp).await;

    // PII check: raw OCR values must NOT be present in document.fields
    assert!(detail["document"]["fields"]["nik"]["value"].is_null());
    assert!(detail["document"]["fields"]["name"]["value"].is_null());
    assert_eq!(detail["document"]["fields"]["nik"]["confidence"], 0.99);
    // duplicates.document_hits falls back to integrity.details.duplicate_hits
    assert_eq!(detail["duplicates"]["document_hits"], 2);

    let signed_url = detail["artifacts"][0]["signed_url"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(signed_url.starts_with("/internal/artifacts/art_"));

    // Fetch signed URL twice -> both return decrypted bytes and append 2 audit entries
    for expected_count in [1_usize, 2] {
        let art_resp = env
            .app
            .clone()
            .oneshot(Request::get(&signed_url).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(art_resp.status(), StatusCode::OK);
        assert_eq!(
            art_resp.headers().get(header::CONTENT_TYPE).unwrap(),
            "image/jpeg"
        );
        assert_eq!(
            art_resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        let bytes = art_resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(bytes.as_ref(), env.doc_bytes.as_slice());

        let viewed_audits = env
            .session_store
            .audit_entries()
            .into_iter()
            .filter(|a| a.action == "review.artifact_viewed")
            .count();
        assert_eq!(viewed_audits, expected_count);
    }

    // Tampered signature -> 401
    let tampered_sig = format!("{}00", &signed_url[..signed_url.len() - 2]);
    let resp = env
        .app
        .clone()
        .oneshot(Request::get(&tampered_sig).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Tampered exp (without re-signing) -> 401, and also test an expired timestamp
    let (base, query) = signed_url.split_once('?').unwrap();
    let expired_url = format!(
        "{base}?{}",
        query
            .split('&')
            .map(|kv| if kv.starts_with("exp=") {
                "exp=1000000".to_owned()
            } else {
                kv.to_owned()
            })
            .collect::<Vec<_>>()
            .join("&")
    );
    let resp = env
        .app
        .oneshot(Request::get(&expired_url).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn internal_decision_validation_claim_check_and_blocklist() {
    let env = setup_review_env(None).await;
    let rev_id = env.review_id;

    // Submitting decision on unclaimed review -> 409
    let resp = env
        .app
        .clone()
        .oneshot(
            Request::post(format!("/internal/reviews/{rev_id}/decision"))
                .header(header::AUTHORIZATION, format!("Bearer {TOK_ALICE}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "outcome": "approved",
                        "reason_codes": [],
                        "note": "looks good"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CONFLICT);

    // Claim by Alice
    let claim_resp = env
        .app
        .clone()
        .oneshot(
            Request::post(format!("/internal/reviews/{rev_id}/claim"))
                .header(header::AUTHORIZATION, format!("Bearer {TOK_ALICE}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(claim_resp.status(), StatusCode::OK);
    let alice_id = read_json(claim_resp).await["review"]["claimed_by"]
        .as_str()
        .unwrap()
        .to_owned();

    // Empty note -> 422
    let resp = env
        .app
        .clone()
        .oneshot(
            Request::post(format!("/internal/reviews/{rev_id}/decision"))
                .header(header::AUTHORIZATION, format!("Bearer {TOK_ALICE}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "outcome": "rejected",
                        "reason_codes": ["DOCUMENT_FORGED"],
                        "note": "   "
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // Valid decision by Alice -> 200
    let resp = env
        .app
        .clone()
        .oneshot(
            Request::post(format!("/internal/reviews/{rev_id}/decision"))
                .header(header::AUTHORIZATION, format!("Bearer {TOK_ALICE}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "outcome": "rejected",
                        "reason_codes": ["DOCUMENT_FORGED", "FACE_MISMATCH"],
                        "note": "Confirmed print recapture and face mismatch"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let dec_body = read_json(resp).await;
    assert_eq!(dec_body["review"]["status"], "done");
    assert_eq!(dec_body["review"]["decision_outcome"], "rejected");

    // Verify session status & decision record updated
    let session = env
        .session_store
        .get_session(&env.tenant_id, &env.session_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(session.status, SessionStatus::Rejected);

    let decision = env
        .session_store
        .get_decision(&env.tenant_id, &env.session_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(decision.outcome, "rejected");
    assert_eq!(decision.decided_by, alice_id);
    assert_eq!(
        decision.reason_codes,
        vec!["DOCUMENT_FORGED".to_owned(), "FACE_MISMATCH".to_owned()]
    );

    // Verify webhook delivery and audit log
    let deliveries = env.session_store.webhook_deliveries();
    assert_eq!(deliveries.len(), 1);
    assert_eq!(deliveries[0].event, "session.reviewed");

    assert!(
        env.session_store
            .audit_entries()
            .iter()
            .any(|a| a.action == "review.decided" && a.actor == alice_id)
    );

    // Once done, claiming again -> 409
    let reclaim_resp = env
        .app
        .clone()
        .oneshot(
            Request::post(format!("/internal/reviews/{rev_id}/claim"))
                .header(header::AUTHORIZATION, format!("Bearer {TOK_BOB}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reclaim_resp.status(), StatusCode::CONFLICT);

    // Blocklist session biometrics -> 200
    let bl_resp = env
        .app
        .oneshot(
            Request::post("/internal/blocklist")
                .header(header::AUTHORIZATION, format!("Bearer {TOK_ALICE}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "session_id": env.session_id.to_string(),
                        "target": "both",
                        "reason": "Confirmed fraud ring submission"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bl_resp.status(), StatusCode::OK);
    assert_eq!(read_json(bl_resp).await["status"], json!("blocked"));
    assert_eq!(
        env.session_store
            .blocked_biometrics(&env.tenant_id, &env.session_id),
        vec!["face".to_owned(), "document".to_owned()]
    );
    assert!(
        env.session_store
            .audit_entries()
            .iter()
            .any(|a| a.action == "review.blocklist" && a.target == env.session_id.to_string())
    );
}
