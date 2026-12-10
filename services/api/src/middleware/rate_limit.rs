//! Tenant token-bucket rate limiter (Redis-backed in production, in-memory for unit tests).

use crate::error::ApiError;
use async_trait::async_trait;
use axum::http::{HeaderName, HeaderValue};
use axum::response::Response;
use ekyc_core::TenantId;
use redis::AsyncCommands;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// Standard rate limit response headers.
pub const HEADER_LIMIT: HeaderName = HeaderName::from_static("ratelimit-limit");
/// Remaining requests in current window.
pub const HEADER_REMAINING: HeaderName = HeaderName::from_static("ratelimit-remaining");
/// Seconds until current window resets.
pub const HEADER_RESET: HeaderName = HeaderName::from_static("ratelimit-reset");

/// Outcome of a rate limit check.
#[derive(Debug, Clone, Copy)]
pub struct RateLimitDecision {
    /// Whether the request is allowed.
    pub allowed: bool,
    /// Configured limit per minute.
    pub limit: u32,
    /// Remaining requests in this 60-second window.
    pub remaining: u32,
    /// Seconds until window reset.
    pub reset_secs: u64,
}

/// Rate limiting abstraction for tenant buckets.
#[async_trait]
pub trait RateLimiter: Send + Sync {
    /// Consume one token from `(tenant_id, bucket)` with capacity `limit_per_minute`.
    async fn check(
        &self,
        tenant_id: &TenantId,
        bucket: &str,
        limit_per_minute: u32,
    ) -> Result<RateLimitDecision, ApiError>;
}

/// Attach `RateLimit-*` headers to an HTTP response.
pub fn apply_rate_limit_headers(resp: &mut Response, decision: RateLimitDecision) {
    if let Ok(v) = HeaderValue::from_str(&decision.limit.to_string()) {
        resp.headers_mut().insert(HEADER_LIMIT, v);
    }
    if let Ok(v) = HeaderValue::from_str(&decision.remaining.to_string()) {
        resp.headers_mut().insert(HEADER_REMAINING, v);
    }
    if let Ok(v) = HeaderValue::from_str(&decision.reset_secs.to_string()) {
        resp.headers_mut().insert(HEADER_RESET, v);
    }
}

/// Fixed-window/token-bucket rate limiter backed by Redis (`rl:{tenant}:{bucket}`).
pub struct RedisRateLimiter {
    client: redis::Client,
}

impl RedisRateLimiter {
    /// Construct a [`RedisRateLimiter`] around a [`redis::Client`].
    #[must_use]
    pub const fn new(client: redis::Client) -> Self {
        Self { client }
    }
}

#[async_trait]
impl RateLimiter for RedisRateLimiter {
    async fn check(
        &self,
        tenant_id: &TenantId,
        bucket: &str,
        limit_per_minute: u32,
    ) -> Result<RateLimitDecision, ApiError> {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let window = now_secs / 60;
        let reset_secs = 60 - (now_secs % 60);
        let key = format!("rl:{tenant_id}:{bucket}:{window}");

        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "redis connection failed during rate limit check");
                ApiError::Unavailable("rate limiter unavailable".to_owned())
            })?;

        let count: u32 = conn.incr(&key, 1_u32).await.map_err(|e| {
            tracing::error!(error = %e, "redis incr failed during rate limit check");
            ApiError::Unavailable("rate limiter unavailable".to_owned())
        })?;

        if count == 1 {
            let _: bool = conn.expire(&key, 60).await.unwrap_or(false);
        }

        let allowed = count <= limit_per_minute;
        let remaining = limit_per_minute.saturating_sub(count);
        Ok(RateLimitDecision {
            allowed,
            limit: limit_per_minute,
            remaining,
            reset_secs,
        })
    }
}

/// Thread-safe in-memory [`RateLimiter`] for offline unit tests.
#[derive(Default)]
pub struct InMemoryRateLimiter {
    counts: Mutex<HashMap<String, (u64, u32)>>,
}

#[async_trait]
impl RateLimiter for InMemoryRateLimiter {
    async fn check(
        &self,
        tenant_id: &TenantId,
        bucket: &str,
        limit_per_minute: u32,
    ) -> Result<RateLimitDecision, ApiError> {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let window = now_secs / 60;
        let reset_secs = 60 - (now_secs % 60);
        let key = format!("rl:{tenant_id}:{bucket}");

        let mut guard = self.counts.lock().map_err(|_| ApiError::Internal)?;
        let entry = guard.entry(key).or_insert((window, 0));
        if entry.0 != window {
            *entry = (window, 0);
        }
        entry.1 = entry.1.saturating_add(1);
        let count = entry.1;

        Ok(RateLimitDecision {
            allowed: count <= limit_per_minute,
            limit: limit_per_minute,
            remaining: limit_per_minute.saturating_sub(count),
            reset_secs,
        })
    }
}
