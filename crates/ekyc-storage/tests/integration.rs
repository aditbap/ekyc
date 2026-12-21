#![cfg(feature = "integration")]
#![allow(clippy::unwrap_used)]

use ekyc_core::{ArtifactId, CredentialId, SessionId, SessionStatus, TenantId, Workflow};
use ekyc_security::kms::LocalKms;
use ekyc_storage::artifacts::NewArtifact;
use ekyc_storage::blob::{BlobContext, BlobStore, S3BlobStore, S3Config};
use ekyc_storage::credentials::NewCredential;
use ekyc_storage::sessions::NewSession;
use ekyc_storage::tenants::NewTenant;
use ekyc_storage::{DbPool, StorageError, artifacts, audit, credentials, sessions, tenants};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use time::{Duration, OffsetDateTime};

fn db_url() -> String {
    std::env::var("EKYC_DATABASE_URL")
        .unwrap_or_else(|_| "postgres://ekyc:ekyc@127.0.0.1:5432/ekyc".to_owned())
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

async fn setup_tenant(db: &DbPool, name: &str) -> TenantId {
    let tid = TenantId::new();
    tenants::create(
        db,
        &NewTenant {
            id: &tid,
            name,
            kek_ref: "local:test-kek",
            retention_days: 30,
            default_policy: "default-financial",
            webhook_url: None,
            webhook_secret: None,
            allow_unmask_nik: false,
        },
    )
    .await
    .unwrap();
    tid
}

#[tokio::test]
async fn session_crud_and_tenant_isolation() {
    let db = DbPool::connect(&db_url()).await.unwrap();
    db.migrate().await.unwrap();
    db.health_check().await.unwrap();

    let tenant_a = setup_tenant(&db, "tenant-a").await;
    let tenant_b = setup_tenant(&db, "tenant-b").await;

    let cred_id = CredentialId::new();
    let prefix = format!("p{}", &cred_id.to_string()[4..11]);
    credentials::create(
        &db,
        &tenant_a,
        &NewCredential {
            id: &cred_id,
            key_prefix: &prefix,
            secret_hash: "$argon2id$v=19$m=19456,t=2,p=1$dummy$dummy",
            scopes: &["sessions:write".to_owned()],
        },
    )
    .await
    .unwrap();
    assert!(
        credentials::find_active_by_prefix(&db, &prefix)
            .await
            .unwrap()
            .is_some()
    );

    let ses_id = SessionId::new();
    let doc_types = vec!["ktp_el".to_owned()];
    let created = sessions::create(
        &db,
        &tenant_a,
        &NewSession {
            id: &ses_id,
            reference_id: Some("user-42"),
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
    assert_eq!(created.status, SessionStatus::Created);

    // Tenant A reads its own session
    let fetched = sessions::get(&db, &tenant_a, &ses_id).await.unwrap();
    assert!(fetched.is_some());

    // Tenant B MUST NOT see Tenant A's session
    let cross = sessions::get(&db, &tenant_b, &ses_id).await.unwrap();
    assert!(cross.is_none());

    // Valid transition Created -> Capturing -> Submitted
    let cap = sessions::update_status(
        &db,
        &tenant_a,
        &ses_id,
        SessionStatus::Created,
        SessionStatus::Capturing,
    )
    .await
    .unwrap();
    assert_eq!(cap.status, SessionStatus::Capturing);

    // Invalid transition Submitted -> Created fails in core transition check
    let invalid = sessions::update_status(
        &db,
        &tenant_a,
        &ses_id,
        SessionStatus::Capturing,
        SessionStatus::Created,
    )
    .await;
    assert!(matches!(invalid, Err(StorageError::Transition(_))));
}

#[tokio::test]
async fn encrypted_blob_roundtrip_and_raw_ciphertext_differs() {
    let db = DbPool::connect(&db_url()).await.unwrap();
    db.migrate().await.unwrap();

    let tid = setup_tenant(&db, "blob-tenant").await;
    let other_tid = setup_tenant(&db, "blob-other").await;

    let ses_id = SessionId::new();
    let doc_types = vec!["ktp_el".to_owned()];
    sessions::create(
        &db,
        &tid,
        &NewSession {
            id: &ses_id,
            reference_id: None,
            workflow: Workflow::KtpOnly,
            document_types: &doc_types,
            policy_version: None,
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

    let kms = Arc::new(LocalKms::from_bytes([9u8; 32]));
    let store = S3BlobStore::new(&s3_config(), kms).await;
    store.health_check().await.unwrap();

    let aid = ArtifactId::new();
    let plaintext = b"synthetic-ktp-payload-not-plaintext-in-minio";
    let ctx = BlobContext {
        tenant_id: &tid,
        session_id: &ses_id,
        artifact_id: &aid,
        kind: "doc_front",
        kek_ref: "local:test-kek",
    };
    let stored = store.put_encrypted(ctx, plaintext).await.unwrap();

    // Assert MinIO does not store plaintext
    let raw_s3_bytes = store.get_raw_bytes(&stored.object_key).await.unwrap();
    assert_ne!(raw_s3_bytes.as_slice(), plaintext);
    assert!(
        !raw_s3_bytes
            .windows(plaintext.len())
            .any(|w| w == plaintext)
    );

    // Persist metadata & isolate by tenant
    artifacts::create(
        &db,
        &tid,
        &NewArtifact {
            id: &aid,
            session_id: &ses_id,
            kind: "doc_front",
            object_key: &stored.object_key,
            sha256: &stored.sha256,
            phash: Some(123_456),
            wrapped_dek: &stored.wrapped_dek,
            meta: None,
            delete_after: OffsetDateTime::now_utc() + Duration::days(30),
        },
    )
    .await
    .unwrap();

    assert!(
        artifacts::get(&db, &other_tid, &aid)
            .await
            .unwrap()
            .is_none()
    );

    let decrypted = store
        .get_decrypted(ctx, &stored.wrapped_dek, &stored.object_key)
        .await
        .unwrap();
    assert_eq!(decrypted, plaintext);

    // Clean up blob in MinIO
    let keys = artifacts::soft_delete_for_session(&db, &tid, &ses_id)
        .await
        .unwrap();
    assert_eq!(keys, vec![stored.object_key.clone()]);
    store.delete(&stored.object_key).await.unwrap();
}

#[tokio::test]
async fn audit_log_append_verify_and_immutability_trigger() {
    let db = DbPool::connect(&db_url()).await.unwrap();
    db.migrate().await.unwrap();

    let tid = setup_tenant(&db, "audit-tenant").await;
    let payload_hash = Sha256::digest(b"{\"event\":\"test\"}").to_vec();

    let rec = audit::append(
        &db,
        Some(&tid),
        "integration-test",
        "tenant.created",
        &tid.to_string(),
        &payload_hash,
    )
    .await
    .unwrap();

    let verify_res = audit::verify_all(&db).await.unwrap();
    assert!(
        verify_res.is_ok(),
        "audit chain verification failed: {verify_res:?}"
    );

    // Direct SQL UPDATE and DELETE must be rejected by trigger
    let update_res = sqlx::query("UPDATE audit_log SET action = 'tampered' WHERE seq = $1")
        .bind(rec.seq)
        .execute(db.pool())
        .await;
    assert!(update_res.is_err(), "expected UPDATE on audit_log to fail");

    let delete_res = sqlx::query("DELETE FROM audit_log WHERE seq = $1")
        .bind(rec.seq)
        .execute(db.pool())
        .await;
    assert!(delete_res.is_err(), "expected DELETE on audit_log to fail");
}
