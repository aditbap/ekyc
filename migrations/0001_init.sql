-- Initial eKYC database schema (PostgreSQL 16 + pgvector).
-- Forward-only migration; audit_log is strictly append-only.

CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE tenants (
    id              TEXT PRIMARY KEY,
    name            TEXT NOT NULL,
    kek_ref         TEXT NOT NULL,
    retention_days  INT NOT NULL DEFAULT 30,
    default_policy  TEXT NOT NULL,
    webhook_url     TEXT,
    webhook_secret  TEXT,
    allow_unmask_nik BOOLEAN NOT NULL DEFAULT FALSE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE api_credentials (
    id          TEXT PRIMARY KEY,
    tenant_id   TEXT NOT NULL REFERENCES tenants(id),
    key_prefix  TEXT NOT NULL UNIQUE,
    secret_hash TEXT NOT NULL,
    scopes      TEXT[] NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at  TIMESTAMPTZ
);
CREATE INDEX idx_api_credentials_tenant ON api_credentials (tenant_id);

CREATE TABLE wilayah (
    kode            TEXT NOT NULL,
    nama            TEXT NOT NULL,
    tingkat         SMALLINT NOT NULL,
    berlaku_sejak   TEXT NOT NULL,
    berlaku_hingga  TEXT,
    PRIMARY KEY (kode, berlaku_sejak)
);
CREATE INDEX idx_wilayah_kode ON wilayah (kode);

CREATE TABLE sessions (
    id                    TEXT PRIMARY KEY,
    tenant_id             TEXT NOT NULL REFERENCES tenants(id),
    reference_id          TEXT,
    workflow              TEXT NOT NULL,
    status                TEXT NOT NULL,
    document_types        TEXT[] NOT NULL DEFAULT ARRAY['ktp_el']::TEXT[],
    policy_version        TEXT,
    redirect_url          TEXT,
    webhook_url           TEXT,
    locale                TEXT NOT NULL DEFAULT 'id-ID',
    subject_ref           TEXT,
    metadata              JSONB,
    challenge_nonce       BYTEA,
    capture_key_wrapped   BYTEA,
    challenge_steps       TEXT[],
    challenge_expires_at  TIMESTAMPTZ,
    capture_channel       TEXT,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at            TIMESTAMPTZ NOT NULL,
    completed_at          TIMESTAMPTZ
);
CREATE INDEX idx_sessions_tenant_status ON sessions (tenant_id, status);
CREATE INDEX idx_sessions_tenant_created ON sessions (tenant_id, created_at DESC);

CREATE TABLE artifacts (
    id           TEXT PRIMARY KEY,
    tenant_id    TEXT NOT NULL REFERENCES tenants(id),
    session_id   TEXT NOT NULL REFERENCES sessions(id),
    kind         TEXT NOT NULL,
    object_key   TEXT NOT NULL,
    sha256       BYTEA NOT NULL,
    phash        BIGINT,
    wrapped_dek  BYTEA NOT NULL,
    meta         JSONB,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    delete_after TIMESTAMPTZ NOT NULL,
    deleted_at   TIMESTAMPTZ
);
CREATE INDEX idx_artifacts_tenant_session ON artifacts (tenant_id, session_id);
CREATE INDEX idx_artifacts_delete_after ON artifacts (delete_after) WHERE deleted_at IS NULL;

CREATE TABLE check_results (
    id            TEXT PRIMARY KEY,
    tenant_id     TEXT NOT NULL REFERENCES tenants(id),
    session_id    TEXT NOT NULL REFERENCES sessions(id),
    module        TEXT NOT NULL,
    status        TEXT NOT NULL,
    model_name    TEXT NOT NULL,
    model_version TEXT NOT NULL,
    model_sha256  BYTEA NOT NULL,
    score         REAL,
    passed        BOOLEAN,
    reason_codes  TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    details       JSONB NOT NULL,
    latency_ms    INT NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (session_id, module)
);
CREATE INDEX idx_check_results_tenant_session ON check_results (tenant_id, session_id);

CREATE TABLE decisions (
    session_id   TEXT PRIMARY KEY REFERENCES sessions(id),
    tenant_id    TEXT NOT NULL REFERENCES tenants(id),
    outcome      TEXT NOT NULL,
    risk_score   INT NOT NULL,
    reason_codes TEXT[] NOT NULL,
    policy       TEXT NOT NULL,
    decided_by   TEXT NOT NULL,
    decided_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_decisions_tenant_outcome ON decisions (tenant_id, outcome);

CREATE TABLE audit_log (
    seq          BIGSERIAL PRIMARY KEY,
    tenant_id    TEXT,
    actor        TEXT NOT NULL,
    action       TEXT NOT NULL,
    target       TEXT NOT NULL,
    payload_hash BYTEA NOT NULL,
    prev_hash    BYTEA NOT NULL,
    entry_hash   BYTEA NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_audit_log_tenant_seq ON audit_log (tenant_id, seq);

CREATE OR REPLACE FUNCTION prevent_audit_log_mutation()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'audit_log is append-only; % is prohibited', TG_OP;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER audit_log_no_mutate
    BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW
    EXECUTE FUNCTION prevent_audit_log_mutation();

REVOKE UPDATE, DELETE ON audit_log FROM PUBLIC;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ekyc_app') THEN
        CREATE ROLE ekyc_app NOLOGIN;
    END IF;
END
$$;

GRANT SELECT, INSERT ON audit_log TO ekyc_app;
REVOKE UPDATE, DELETE ON audit_log FROM ekyc_app;

CREATE TABLE idempotency_keys (
    tenant_id     TEXT NOT NULL REFERENCES tenants(id),
    key           TEXT NOT NULL,
    request_hash  BYTEA NOT NULL,
    response_body JSONB NOT NULL,
    status_code   SMALLINT NOT NULL,
    expires_at    TIMESTAMPTZ NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, key)
);
CREATE INDEX idx_idempotency_keys_expires ON idempotency_keys (expires_at);

CREATE TABLE reviews (
    id         TEXT PRIMARY KEY,
    tenant_id  TEXT NOT NULL REFERENCES tenants(id),
    session_id TEXT NOT NULL UNIQUE REFERENCES sessions(id),
    status     TEXT NOT NULL,
    claimed_by TEXT,
    claimed_at TIMESTAMPTZ,
    note       TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_reviews_tenant_status ON reviews (tenant_id, status);

CREATE TABLE webhook_deliveries (
    id              TEXT PRIMARY KEY,
    tenant_id       TEXT NOT NULL REFERENCES tenants(id),
    session_id      TEXT NOT NULL REFERENCES sessions(id),
    event           TEXT NOT NULL,
    target_url      TEXT NOT NULL,
    payload         JSONB NOT NULL,
    status          TEXT NOT NULL,
    attempt         INT NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_status     INT,
    last_error      TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_webhook_deliveries_tenant_session ON webhook_deliveries (tenant_id, session_id);
CREATE INDEX idx_webhook_deliveries_due ON webhook_deliveries (status, next_attempt_at);

CREATE TABLE face_embeddings (
    id         TEXT PRIMARY KEY,
    tenant_id  TEXT NOT NULL REFERENCES tenants(id),
    session_id TEXT NOT NULL REFERENCES sessions(id),
    model_id   TEXT NOT NULL,
    embedding  vector(128) NOT NULL,
    nik_hash   BYTEA,
    status     TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_face_embeddings_tenant_status ON face_embeddings (tenant_id, status);
CREATE INDEX idx_face_embeddings_hnsw ON face_embeddings USING hnsw (embedding vector_cosine_ops);

CREATE TABLE document_fingerprints (
    id         TEXT PRIMARY KEY,
    tenant_id  TEXT NOT NULL REFERENCES tenants(id),
    session_id TEXT NOT NULL REFERENCES sessions(id),
    sha256     BYTEA NOT NULL,
    phash      BIGINT,
    nik_hash   BYTEA,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_document_fingerprints_tenant_sha ON document_fingerprints (tenant_id, sha256);
CREATE INDEX idx_document_fingerprints_tenant_nik ON document_fingerprints (tenant_id, nik_hash);
