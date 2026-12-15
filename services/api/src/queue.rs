//! Pipeline job queue abstraction backed by Redis Streams (`jobs:pipeline`) and an in-memory test double.

use crate::error::ApiError;
use async_trait::async_trait;
use ekyc_core::{SessionId, TenantId};
use std::sync::Mutex;

/// Redis Stream name for verification pipeline jobs.
pub const PIPELINE_STREAM: &str = "jobs:pipeline";

/// Approximate maximum length retained on the pipeline stream.
pub const PIPELINE_STREAM_MAXLEN: usize = 100_000;

/// Job queue contract for enqueuing submitted sessions into the worker pipeline.
#[async_trait]
pub trait JobQueue: Send + Sync {
    /// Enqueue a verification pipeline job for `(tenant_id, session_id)` at `attempt = 1`.
    async fn enqueue_pipeline(
        &self,
        tenant_id: &TenantId,
        session_id: &SessionId,
    ) -> Result<(), ApiError>;
}

/// Redis Streams [`JobQueue`] (`XADD jobs:pipeline MAXLEN ~ 100000 * ...`).
#[derive(Clone)]
pub struct RedisJobQueue {
    client: redis::Client,
    stream: String,
}

impl RedisJobQueue {
    /// Construct a [`RedisJobQueue`] targeting the default [`PIPELINE_STREAM`].
    #[must_use]
    pub fn new(client: redis::Client) -> Self {
        Self {
            client,
            stream: PIPELINE_STREAM.to_owned(),
        }
    }

    /// Construct a [`RedisJobQueue`] targeting a custom Redis stream name (useful for isolated tests).
    #[must_use]
    pub fn with_stream(client: redis::Client, stream: impl Into<String>) -> Self {
        Self {
            client,
            stream: stream.into(),
        }
    }
}

#[async_trait]
impl JobQueue for RedisJobQueue {
    async fn enqueue_pipeline(
        &self,
        tenant_id: &TenantId,
        session_id: &SessionId,
    ) -> Result<(), ApiError> {
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "redis connection failed during job enqueue");
                ApiError::Unavailable("job queue unavailable".to_owned())
            })?;

        let sid = session_id.to_string();
        let tid = tenant_id.to_string();
        let _: String = redis::cmd("XADD")
            .arg(&self.stream)
            .arg("MAXLEN")
            .arg("~")
            .arg(PIPELINE_STREAM_MAXLEN)
            .arg("*")
            .arg("session_id")
            .arg(&sid)
            .arg("tenant_id")
            .arg(&tid)
            .arg("attempt")
            .arg("1")
            .query_async(&mut conn)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, session_id = %sid, "redis XADD failed");
                ApiError::Unavailable("job queue unavailable".to_owned())
            })?;

        Ok(())
    }
}

/// Recorded job entry stored by [`InMemoryJobQueue`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueuedJob {
    /// Owning tenant ID.
    pub tenant_id: TenantId,
    /// Submitted session ID.
    pub session_id: SessionId,
    /// Attempt number (always `1` on initial enqueue).
    pub attempt: u32,
}

/// Thread-safe in-memory [`JobQueue`] for offline unit tests.
#[derive(Default)]
pub struct InMemoryJobQueue {
    jobs: Mutex<Vec<QueuedJob>>,
}

impl InMemoryJobQueue {
    /// Return a snapshot of all enqueued jobs.
    #[must_use]
    pub fn jobs(&self) -> Vec<QueuedJob> {
        self.jobs
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }
}

#[async_trait]
impl JobQueue for InMemoryJobQueue {
    async fn enqueue_pipeline(
        &self,
        tenant_id: &TenantId,
        session_id: &SessionId,
    ) -> Result<(), ApiError> {
        let mut guard = self.jobs.lock().map_err(|_| ApiError::Internal)?;
        guard.push(QueuedJob {
            tenant_id: *tenant_id,
            session_id: *session_id,
            attempt: 1,
        });
        Ok(())
    }
}
