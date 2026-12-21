#![allow(clippy::unwrap_used)]
#![cfg(feature = "integration")]

use ekyc_core::{
    AlignedFace, ArtifactId, BBox, DetectedFace, Embedding, FaceDetector, FaceEmbedder,
    FaceQuality, Landmarks5, ModelId, ModuleError, OcrEngine, PassiveLiveness, ReasonCode,
    RgbImage, SessionId, SessionStatus, TenantId, TextLine, Workflow,
};
use ekyc_pipeline::{PipelineConfig, PipelineEngines};
use ekyc_security::kms::LocalKms;
use ekyc_storage::artifacts::NewArtifact;
use ekyc_storage::blob::{BlobContext, BlobStore, S3BlobStore, S3Config};
use ekyc_storage::sessions::NewSession;
use ekyc_storage::tenants::NewTenant;
use ekyc_storage::{DbPool, artifacts, audit, results, sessions, tenants, webhooks};
use image::{ImageBuffer, ImageFormat, Rgb};
use redis::streams::{StreamReadOptions, StreamReadReply};
use std::io::Cursor;
use std::sync::Arc;
use time::{Duration, OffsetDateTime};
use worker::{WorkerApp, WorkerSettings};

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

struct MockDetector;
impl FaceDetector for MockDetector {
    fn detect(&self, _img: &RgbImage) -> Result<Vec<DetectedFace>, ModuleError> {
        Ok(vec![DetectedFace {
            bbox: BBox {
                x: 80.0,
                y: 80.0,
                w: 140.0,
                h: 160.0,
            },
            landmarks: Landmarks5([
                (138.2946, 151.6963),
                (173.5318, 151.5014),
                (156.0252, 171.7366),
                (141.5493, 192.3655),
                (170.7299, 192.2041),
            ]),
            score: 0.99,
        }])
    }
}

struct MockQuality;
impl FaceQuality for MockQuality {
    fn score(&self, _aligned: &AlignedFace) -> Result<f32, ModuleError> {
        Ok(0.90)
    }
}

struct MockLiveness;
impl PassiveLiveness for MockLiveness {
    fn score(&self, _img: &RgbImage, _face: &DetectedFace) -> Result<f32, ModuleError> {
        Ok(0.96)
    }
}

struct MockEmbedder {
    model: ModelId,
}
impl FaceEmbedder for MockEmbedder {
    fn embed(&self, _aligned: &AlignedFace) -> Result<Embedding, ModuleError> {
        let mut v = vec![0.0_f32; 128];
        v[0] = 1.0;
        Ok(Embedding(v))
    }

    fn model_id(&self) -> &ModelId {
        &self.model
    }
}

struct MockOcr;
impl OcrEngine for MockOcr {
    fn recognize(&self, _img: &RgbImage) -> Result<Vec<TextLine>, ModuleError> {
        let q = [(0.0, 0.0), (100.0, 0.0), (100.0, 20.0), (0.0, 20.0)];
        Ok(vec![
            TextLine {
                text: "PROVINSI DKI JAKARTA".to_owned(),
                confidence: 0.99,
                quad: q,
            },
            TextLine {
                text: "KOTA JAKARTA PUSAT".to_owned(),
                confidence: 0.98,
                quad: q,
            },
            TextLine {
                text: "NIK : 3171011204950001".to_owned(),
                confidence: 0.99,
                quad: q,
            },
            TextLine {
                text: "Nama : BUDI SANTOSO".to_owned(),
                confidence: 0.98,
                quad: q,
            },
            TextLine {
                text: "Tempat/Tgl Lahir : JAKARTA, 12-04-1995".to_owned(),
                confidence: 0.97,
                quad: q,
            },
            TextLine {
                text: "Jenis Kelamin : LAKI-LAKI".to_owned(),
                confidence: 0.99,
                quad: q,
            },
        ])
    }
}

fn mock_engines() -> PipelineEngines {
    PipelineEngines {
        face_detector: Some(Arc::new(MockDetector)),
        face_quality: Some(Arc::new(MockQuality)),
        passive_liveness: Some(Arc::new(MockLiveness)),
        face_embedder: Some(Arc::new(MockEmbedder {
            model: ModelId {
                name: "sface".to_owned(),
                version: "2021dec".to_owned(),
            },
        })),
        ocr_engine: Some(Arc::new(MockOcr)),
        ..PipelineEngines::default()
    }
}

fn synthetic_clean_ktp_jpeg() -> Vec<u8> {
    let card_w = 856_u32;
    let card_h = 540_u32;
    let frame_w = 1020_u32;
    let frame_h = 680_u32;
    let off_x = (frame_w - card_w) / 2;
    let off_y = (frame_h - card_h) / 2;

    let mut frame =
        ImageBuffer::<Rgb<u8>, Vec<u8>>::from_pixel(frame_w, frame_h, Rgb([28, 32, 38]));
    let mut seed = 0x5EED_CAFE_1234_5678_u64;

    for y in 0..card_h {
        for x in 0..card_w {
            let gx = x as f32 / card_w as f32;
            let gy = y as f32 / card_h as f32;
            let mut r = 175.0 + 18.0 * gx + 10.0 * gy;
            let mut g = 212.0 + 12.0 * gx + 8.0 * gy;
            let mut b = 232.0 - 8.0 * gx + 6.0 * gy;

            for row_idx in 0..11_usize {
                let ry0 = 104 + row_idx * 32;
                let ry1 = ry0 + 14;
                if (ry0..ry1).contains(&(y as usize))
                    && ((40..170).contains(&x) || (210..500).contains(&x))
                {
                    let cell_hash = (((x as usize) / 7).wrapping_mul(2_246_822_519)
                        ^ row_idx.wrapping_mul(374_761_393))
                        & 0x0F;
                    if cell_hash < 10 {
                        r = 30.0;
                        g = 35.0;
                        b = 45.0;
                    }
                }
            }

            if (640..820).contains(&x) && (110..330).contains(&y) {
                r = 188.0;
                g = 42.0;
                b = 46.0;
                let dx = x as f32 - 730.0;
                let dy = (y as f32 - 195.0) / 1.25;
                if dx * dx + dy * dy <= 46.0 * 46.0 {
                    r = 216.0 - 0.18 * dx.abs();
                    g = 172.0 - 0.16 * dx.abs();
                    b = 142.0 - 0.14 * dx.abs();
                }
            }

            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let u = ((seed >> 32) as f32) / (u32::MAX as f32) - 0.5;
            let n = u * 3.0;

            frame.put_pixel(
                off_x + x,
                off_y + y,
                Rgb([
                    (r + n).clamp(0.0, 255.0).round() as u8,
                    (g + n).clamp(0.0, 255.0).round() as u8,
                    (b + n).clamp(0.0, 255.0).round() as u8,
                ]),
            );
        }
    }

    let mut buf = Vec::new();
    let mut encoder = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut buf, 92);
    encoder.encode_image(&frame).unwrap();
    buf
}

fn synthetic_sharp_jpeg(width: u32, height: u32) -> Vec<u8> {
    let mut img = ImageBuffer::<Rgb<u8>, Vec<u8>>::new(width, height);
    for (x, y, pixel) in img.enumerate_pixels_mut() {
        // High-contrast checkerboard pattern inside dark border so blur/glare/contour checks pass cleanly.
        let border = x < 24 || y < 24 || x >= width - 24 || y >= height - 24;
        let val = if border {
            35
        } else if ((x / 8) + (y / 8)) % 2 == 0 {
            170
        } else {
            85
        };
        *pixel = Rgb([val, val, val]);
    }
    let mut buf = Cursor::new(Vec::new());
    img.write_to(&mut buf, ImageFormat::Jpeg).unwrap();
    buf.into_inner()
}

async fn setup_tenant_and_session(db: &DbPool, webhook_url: Option<&str>) -> (TenantId, SessionId) {
    let tid = TenantId::new();
    tenants::create(
        db,
        &NewTenant {
            id: &tid,
            name: "worker-recovery-test",
            kek_ref: "local:test-kek",
            retention_days: 30,
            default_policy: "default-financial",
            webhook_url,
            webhook_secret: Some("whsec_test_secret"),
            allow_unmask_nik: false,
        },
    )
    .await
    .unwrap();

    let sid = SessionId::new();
    let doc_types = vec!["ktp_el".to_owned()];
    sessions::create(
        db,
        &tid,
        &NewSession {
            id: &sid,
            reference_id: Some("user-recovery-1"),
            workflow: Workflow::KtpSelfie,
            document_types: &doc_types,
            policy_version: Some("default-financial@1"),
            redirect_url: None,
            webhook_url,
            locale: "id-ID",
            subject_ref: None,
            metadata: None,
            expires_at: OffsetDateTime::now_utc() + Duration::minutes(15),
        },
    )
    .await
    .unwrap();

    sessions::update_status(
        db,
        &tid,
        &sid,
        SessionStatus::Created,
        SessionStatus::Capturing,
    )
    .await
    .unwrap();
    sessions::update_status(
        db,
        &tid,
        &sid,
        SessionStatus::Capturing,
        SessionStatus::Submitted,
    )
    .await
    .unwrap();

    (tid, sid)
}

#[tokio::test]
async fn worker_crash_recovery() {
    let db = DbPool::connect(&db_url()).await.unwrap();
    db.migrate().await.unwrap();

    let redis_client = redis::Client::open(redis_url()).unwrap();
    let kms = Arc::new(LocalKms::from_bytes([11u8; 32]));
    let blob: Arc<dyn BlobStore> = Arc::new(S3BlobStore::new(&s3_config(), kms).await);

    let (tid, sid) = setup_tenant_and_session(&db, Some("https://example.com/hook")).await;

    // Upload encrypted document & selfie artifacts.
    let doc_bytes = synthetic_clean_ktp_jpeg();
    let selfie_bytes = synthetic_sharp_jpeg(480, 480);

    let doc_aid = ArtifactId::new();
    let doc_stored = blob
        .put_encrypted(
            BlobContext {
                tenant_id: &tid,
                session_id: &sid,
                artifact_id: &doc_aid,
                kind: "doc_front",
                kek_ref: "local:test-kek",
            },
            &doc_bytes,
        )
        .await
        .unwrap();
    artifacts::create(
        &db,
        &tid,
        &NewArtifact {
            id: &doc_aid,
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

    let selfie_aid = ArtifactId::new();
    let selfie_stored = blob
        .put_encrypted(
            BlobContext {
                tenant_id: &tid,
                session_id: &sid,
                artifact_id: &selfie_aid,
                kind: "selfie_frame",
                kek_ref: "local:test-kek",
            },
            &selfie_bytes,
        )
        .await
        .unwrap();
    artifacts::create(
        &db,
        &tid,
        &NewArtifact {
            id: &selfie_aid,
            session_id: &sid,
            kind: "selfie_frame",
            object_key: &selfie_stored.object_key,
            sha256: &selfie_stored.sha256,
            phash: None,
            wrapped_dek: &selfie_stored.wrapped_dek,
            meta: Some(&serde_json::json!({ "index": 0 })),
            delete_after: OffsetDateTime::now_utc() + Duration::days(30),
        },
    )
    .await
    .unwrap();

    let suffix = sid.to_string();
    let pipeline_stream = format!("jobs:pipeline:test:{suffix}");
    let webhook_stream = format!("jobs:webhook:test:{suffix}");
    let group = "workers".to_owned();

    // Create consumer group and enqueue job.
    worker::ensure_group(&redis_client, &pipeline_stream, &group)
        .await
        .unwrap();

    let mut conn = redis_client
        .get_multiplexed_async_connection()
        .await
        .unwrap();
    let _: String = redis::cmd("XADD")
        .arg(&pipeline_stream)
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

    // Simulate worker-1 reading via XREADGROUP, transitioning submitted -> processing, and crashing before XACK.
    let opts = StreamReadOptions::default()
        .group(&group, "worker-1")
        .count(1);
    let reply: StreamReadReply = redis::cmd("XREADGROUP")
        .arg("GROUP")
        .arg(&group)
        .arg("worker-1")
        .arg("COUNT")
        .arg(1_usize)
        .arg("STREAMS")
        .arg(&pipeline_stream)
        .arg(">")
        .query_async(&mut conn)
        .await
        .unwrap();
    let _ = opts;
    assert_eq!(reply.keys[0].ids.len(), 1);
    sessions::update_status(
        &db,
        &tid,
        &sid,
        SessionStatus::Submitted,
        SessionStatus::Processing,
    )
    .await
    .unwrap();

    // Wait past short claim_idle_ms (50ms) and run worker-2 reaper + consumer.
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;

    let settings = WorkerSettings {
        pipeline_stream: pipeline_stream.clone(),
        pipeline_group: group.clone(),
        webhook_stream: webhook_stream.clone(),
        consumer_name: "worker-2".to_owned(),
        claim_idle_ms: 50,
        read_block_ms: 50,
        ..WorkerSettings::default()
    };

    let worker2 = WorkerApp::new(
        db.clone(),
        redis_client.clone(),
        Arc::clone(&blob),
        mock_engines(),
        PipelineConfig::default(),
        settings,
    )
    .unwrap();

    let reap_report = worker2.reap_once().await.unwrap();
    assert_eq!(reap_report.requeued, 1);
    assert_eq!(reap_report.failed_closed, 0);

    let processed = worker2.consume_once(4, 100).await.unwrap();
    assert_eq!(processed, 1);

    // Verify exactly 1 decision and 1 set of check_results, and terminal session status.
    let session = sessions::get(&db, &tid, &sid).await.unwrap().unwrap();
    assert_eq!(session.status, SessionStatus::Approved);

    let decision = results::get_decision(&db, &tid, &sid)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(decision.outcome, "approved");

    let check_rows = results::list_check_results(&db, &tid, &sid).await.unwrap();
    assert_eq!(check_rows.len(), 17);

    let webhook_rows = webhooks::list_for_session(&db, &tid, &sid).await.unwrap();
    assert_eq!(webhook_rows.len(), 1);
    assert_eq!(webhook_rows[0].event, "session.completed");

    // Verify Redis PEL is empty and webhook stream has 1 entry.
    let pending_count: i64 = redis::cmd("XPENDING")
        .arg(&pipeline_stream)
        .arg(&group)
        .query_async::<(i64, redis::Value, redis::Value, redis::Value)>(&mut conn)
        .await
        .unwrap()
        .0;
    assert_eq!(pending_count, 0);

    let wh_len: i64 = redis::cmd("XLEN")
        .arg(&webhook_stream)
        .query_async(&mut conn)
        .await
        .unwrap();
    assert_eq!(wh_len, 1);

    assert!(audit::verify_all(&db).await.unwrap().is_ok());

    // Cleanup test stream keys & S3 blobs.
    let _: i64 = redis::cmd("DEL")
        .arg(&pipeline_stream)
        .arg(&webhook_stream)
        .query_async(&mut conn)
        .await
        .unwrap();
    blob.delete(&doc_stored.object_key).await.unwrap();
    blob.delete(&selfie_stored.object_key).await.unwrap();
}

#[tokio::test]
async fn max_attempts_fail_closed() {
    let db = DbPool::connect(&db_url()).await.unwrap();
    db.migrate().await.unwrap();

    let redis_client = redis::Client::open(redis_url()).unwrap();
    let kms = Arc::new(LocalKms::from_bytes([12u8; 32]));
    let blob: Arc<dyn BlobStore> = Arc::new(S3BlobStore::new(&s3_config(), kms).await);

    let (tid, sid) = setup_tenant_and_session(&db, Some("https://example.com/hook")).await;

    let suffix = sid.to_string();
    let pipeline_stream = format!("jobs:pipeline:test:{suffix}");
    let webhook_stream = format!("jobs:webhook:test:{suffix}");
    let group = "workers".to_owned();

    worker::ensure_group(&redis_client, &pipeline_stream, &group)
        .await
        .unwrap();

    let mut conn = redis_client
        .get_multiplexed_async_connection()
        .await
        .unwrap();
    let _: String = redis::cmd("XADD")
        .arg(&pipeline_stream)
        .arg("*")
        .arg("session_id")
        .arg(sid.to_string())
        .arg("tenant_id")
        .arg(tid.to_string())
        .arg("attempt")
        .arg("3")
        .query_async(&mut conn)
        .await
        .unwrap();

    // Simulate worker-1 reading attempt=3 and crashing without XACK.
    let reply: StreamReadReply = redis::cmd("XREADGROUP")
        .arg("GROUP")
        .arg(&group)
        .arg("worker-1")
        .arg("COUNT")
        .arg(1_usize)
        .arg("STREAMS")
        .arg(&pipeline_stream)
        .arg(">")
        .query_async(&mut conn)
        .await
        .unwrap();
    assert_eq!(reply.keys[0].ids.len(), 1);

    tokio::time::sleep(std::time::Duration::from_millis(80)).await;

    let settings = WorkerSettings {
        pipeline_stream: pipeline_stream.clone(),
        pipeline_group: group.clone(),
        webhook_stream: webhook_stream.clone(),
        consumer_name: "worker-reaper".to_owned(),
        claim_idle_ms: 50,
        max_attempts: 3,
        ..WorkerSettings::default()
    };

    let worker2 = WorkerApp::new(
        db.clone(),
        redis_client.clone(),
        blob,
        PipelineEngines::default(),
        PipelineConfig::default(),
        settings,
    )
    .unwrap();

    let reap_report = worker2.reap_once().await.unwrap();
    assert_eq!(reap_report.failed_closed, 1);
    assert_eq!(reap_report.requeued, 0);

    let session = sessions::get(&db, &tid, &sid).await.unwrap().unwrap();
    assert_eq!(session.status, SessionStatus::ManualReview);

    let decision = results::get_decision(&db, &tid, &sid)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(decision.outcome, "manual_review");
    assert_eq!(
        decision.reason_codes,
        vec![ReasonCode::ModuleError.as_str()]
    );

    let webhook_rows = webhooks::list_for_session(&db, &tid, &sid).await.unwrap();
    assert_eq!(webhook_rows.len(), 1);
    assert_eq!(webhook_rows[0].event, "session.manual_review");

    let pending_count: i64 = redis::cmd("XPENDING")
        .arg(&pipeline_stream)
        .arg(&group)
        .query_async::<(i64, redis::Value, redis::Value, redis::Value)>(&mut conn)
        .await
        .unwrap()
        .0;
    assert_eq!(pending_count, 0);

    let _: i64 = redis::cmd("DEL")
        .arg(&pipeline_stream)
        .arg(&webhook_stream)
        .query_async(&mut conn)
        .await
        .unwrap();
}
