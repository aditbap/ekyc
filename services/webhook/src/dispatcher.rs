//! Redis Streams consumer, retry poller, and HMAC-SHA256 webhook dispatcher.

use crate::settings::{SettingsError, WebhookSettings};
use crate::ssrf::{SsrfError, validate_resolved_addrs, validate_target_url};
use ekyc_core::{DeliveryId, IdError, TenantId};
use ekyc_security::hmac_sig::sign_webhook;
use ekyc_storage::webhooks::{
    WebhookDeliveryRecord, claim_pending_or_due, list_due_retries, mark_failed, mark_succeeded,
    schedule_retry,
};
use ekyc_storage::{DbPool, StorageError, tenants};
use redis::AsyncCommands;
use redis::streams::{StreamReadOptions, StreamReadReply};
use reqwest::Client;
use std::collections::HashMap;
use std::future::Future;
use std::time::Duration;
use thiserror::Error;
use time::OffsetDateTime;

/// Errors returned during webhook dispatching and stream consumption.
#[derive(Debug, Error)]
pub enum WebhookError {
    /// Configuration validation failure.
    #[error("settings error: {0}")]
    Settings(#[from] SettingsError),

    /// PostgreSQL storage failure.
    #[error("storage error: {0}")]
    Storage(#[from] StorageError),

    /// Redis stream or connection failure.
    #[error("redis error: {0}")]
    Redis(#[from] redis::RedisError),

    /// HTTP client construction or request failure.
    #[error("http client error: {0}")]
    Http(#[from] reqwest::Error),

    /// JSON serialization error.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    /// Prefixed ULID parse error.
    #[error("id error: {0}")]
    Id(#[from] IdError),

    /// Target URL failed SSRF validation.
    #[error("ssrf check failed: {0}")]
    Ssrf(#[from] SsrfError),

    /// Malformed Redis stream message.
    #[error("invalid webhook job payload: {0}")]
    InvalidJob(String),
}

/// Outbound HMAC-SHA256 webhook dispatcher backed by Redis Streams and PostgreSQL retries.
#[derive(Clone)]
pub struct WebhookDispatcher {
    db: DbPool,
    redis: redis::Client,
    http: Client,
    settings: WebhookSettings,
}

impl WebhookDispatcher {
    /// Construct a [`WebhookDispatcher`] with validated settings and a redirect-disabled HTTP client.
    pub fn new(
        db: DbPool,
        redis: redis::Client,
        settings: WebhookSettings,
    ) -> Result<Self, WebhookError> {
        settings.validate()?;
        let http = Client::builder()
            .timeout(Duration::from_millis(settings.http_timeout_ms))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;

        Ok(Self {
            db,
            redis,
            http,
            settings,
        })
    }

    /// Ensure the Redis consumer group exists (`XGROUP CREATE ... 0 MKSTREAM`), ignoring `BUSYGROUP`.
    pub async fn ensure_consumer_group(&self) -> Result<(), WebhookError> {
        let mut conn = self.redis.get_multiplexed_async_connection().await?;
        let res: redis::RedisResult<String> = redis::cmd("XGROUP")
            .arg("CREATE")
            .arg(&self.settings.webhook_stream)
            .arg(&self.settings.webhook_group)
            .arg("0")
            .arg("MKSTREAM")
            .query_async(&mut conn)
            .await;

        match res {
            Ok(_) => Ok(()),
            Err(err) if err.code() == Some("BUSYGROUP") => Ok(()),
            Err(err) => Err(WebhookError::Redis(err)),
        }
    }

    /// Consume up to `count` messages from `jobs:webhook` via `XREADGROUP` and dispatch them.
    pub async fn consume_once(&self, count: usize, block_ms: usize) -> Result<usize, WebhookError> {
        let mut conn = self.redis.get_multiplexed_async_connection().await?;
        let mut opts = StreamReadOptions::default()
            .group(&self.settings.webhook_group, &self.settings.consumer_name)
            .count(count);
        if block_ms > 0 {
            opts = opts.block(block_ms);
        }

        let reply: StreamReadReply = conn
            .xread_options(&[&self.settings.webhook_stream], &[">"], &opts)
            .await?;

        let mut handled = 0_usize;
        for stream_key in reply.keys {
            for entry in stream_key.ids {
                let stream_id = entry.id;
                match parse_webhook_job(&entry.map) {
                    Ok((delivery_id, tenant_id)) => {
                        self.deliver_by_id(&tenant_id, &delivery_id).await?;
                    }
                    Err(err) => {
                        tracing::error!(
                            stream_id = %stream_id,
                            error = %err,
                            "malformed webhook job payload; acknowledging"
                        );
                    }
                }
                self.xack(&stream_id).await?;
                handled += 1;
            }
        }

        Ok(handled)
    }

    /// Poll `webhook_deliveries` for due retries and dispatch up to `limit` rows.
    pub async fn poll_due_retries(&self, limit: i64) -> Result<usize, WebhookError> {
        let due = list_due_retries(&self.db, limit).await?;
        let mut processed = 0_usize;
        for rec in due {
            self.deliver_by_id(&rec.tenant_id, &rec.id).await?;
            processed += 1;
        }
        Ok(processed)
    }

    /// Claim and attempt delivery of a single webhook record identified by `(tenant_id, delivery_id)`.
    pub async fn deliver_by_id(
        &self,
        tenant_id: &TenantId,
        delivery_id: &DeliveryId,
    ) -> Result<(), WebhookError> {
        let Some(record) = claim_pending_or_due(&self.db, tenant_id, delivery_id).await? else {
            return Ok(());
        };
        self.dispatch_claimed(&record).await
    }

    /// Run both the Redis stream consumer and periodic PostgreSQL due-retry poller until `shutdown`.
    pub async fn run<F>(&self, shutdown: F) -> Result<(), WebhookError>
    where
        F: Future<Output = ()> + Send,
    {
        self.ensure_consumer_group().await?;

        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);

        let shutdown_watcher = async {
            shutdown.await;
            tracing::info!("webhook shutdown signal received; exiting dispatcher");
            let _ = stop_tx.send(true);
        };

        let mut consumer_stop = stop_rx.clone();
        let consumer_loop = async {
            loop {
                if *consumer_stop.borrow_and_update() {
                    break;
                }
                if let Err(err) = self.consume_once(8, self.settings.read_block_ms).await {
                    tracing::error!(error = %err, "webhook stream consume failed");
                    tokio::select! {
                        _ = consumer_stop.changed() => break,
                        () = tokio::time::sleep(Duration::from_millis(250)) => {}
                    }
                }
            }
        };

        let mut poll_stop = stop_rx;
        let poll_loop = async {
            let mut poll_tick =
                tokio::time::interval(Duration::from_millis(self.settings.poll_interval_ms.max(5)));
            poll_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                if *poll_stop.borrow_and_update() {
                    break;
                }
                tokio::select! {
                    changed = poll_stop.changed() => {
                        if changed.is_err() || *poll_stop.borrow() {
                            break;
                        }
                    }
                    _ = poll_tick.tick() => {}
                }
                if *poll_stop.borrow_and_update() {
                    break;
                }
                if let Err(err) = self.poll_due_retries(50).await {
                    tracing::error!(error = %err, "webhook due-retry poll failed");
                }
            }
        };

        tokio::join!(shutdown_watcher, consumer_loop, poll_loop);

        Ok(())
    }

    async fn dispatch_claimed(&self, record: &WebhookDeliveryRecord) -> Result<(), WebhookError> {
        let next_attempt = record.attempt + 1;

        let parsed_url = match validate_target_url(
            &record.target_url,
            &self.settings.env,
            self.settings.allow_private_targets,
        ) {
            Ok(url) => url,
            Err(err) => {
                let msg = err.to_string();
                tracing::warn!(
                    delivery_id = %record.id,
                    tenant_id = %record.tenant_id,
                    error = %msg,
                    "webhook target URL rejected by SSRF policy; marking failed"
                );
                mark_failed(
                    &self.db,
                    &record.tenant_id,
                    &record.id,
                    next_attempt,
                    None,
                    Some(&msg),
                )
                .await?;
                metrics::counter!("webhook_deliveries_total", "result" => "ssrf_blocked")
                    .increment(1);
                return Ok(());
            }
        };

        if let Err(err) =
            validate_resolved_addrs(&parsed_url, self.settings.allow_private_targets).await
        {
            let msg = err.to_string();
            tracing::warn!(
                delivery_id = %record.id,
                tenant_id = %record.tenant_id,
                error = %msg,
                "webhook resolved IP rejected by SSRF policy; marking failed"
            );
            mark_failed(
                &self.db,
                &record.tenant_id,
                &record.id,
                next_attempt,
                None,
                Some(&msg),
            )
            .await?;
            metrics::counter!("webhook_deliveries_total", "result" => "ssrf_blocked").increment(1);
            return Ok(());
        }

        let Some(tenant) = tenants::get(&self.db, &record.tenant_id).await? else {
            mark_failed(
                &self.db,
                &record.tenant_id,
                &record.id,
                next_attempt,
                None,
                Some("tenant not found"),
            )
            .await?;
            return Ok(());
        };

        let Some(secret) = tenant
            .webhook_secret
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        else {
            mark_failed(
                &self.db,
                &record.tenant_id,
                &record.id,
                next_attempt,
                None,
                Some("tenant webhook_secret not configured"),
            )
            .await?;
            metrics::counter!("webhook_deliveries_total", "result" => "missing_secret")
                .increment(1);
            return Ok(());
        };

        let raw_body = serde_json::to_vec(&record.payload)?;
        let timestamp = OffsetDateTime::now_utc().unix_timestamp();
        let signature = sign_webhook(secret, timestamp, &raw_body);

        let response = self
            .http
            .post(parsed_url)
            .header("Content-Type", "application/json")
            .header("X-Ekyc-Event", &record.event)
            .header("X-Ekyc-Delivery", record.id.to_string())
            .header("X-Ekyc-Timestamp", timestamp.to_string())
            .header("X-Ekyc-Signature", signature)
            .body(raw_body)
            .send()
            .await;

        match response {
            Ok(resp) => {
                let status_code = i32::from(resp.status().as_u16());
                if resp.status().is_success() {
                    mark_succeeded(
                        &self.db,
                        &record.tenant_id,
                        &record.id,
                        next_attempt,
                        status_code,
                    )
                    .await?;
                    metrics::counter!("webhook_deliveries_total", "result" => "succeeded")
                        .increment(1);
                    tracing::info!(
                        delivery_id = %record.id,
                        tenant_id = %record.tenant_id,
                        attempt = next_attempt,
                        status = status_code,
                        "webhook delivered"
                    );
                } else {
                    let err_msg = format!("HTTP {status_code}");
                    self.handle_failure(record, next_attempt, Some(status_code), &err_msg)
                        .await?;
                }
            }
            Err(err) => {
                let err_msg = err.to_string();
                self.handle_failure(record, next_attempt, None, &err_msg)
                    .await?;
            }
        }

        Ok(())
    }

    async fn handle_failure(
        &self,
        record: &WebhookDeliveryRecord,
        attempt_num: i32,
        last_status: Option<i32>,
        err_msg: &str,
    ) -> Result<(), WebhookError> {
        let retry_idx = usize::try_from(attempt_num.saturating_sub(1)).unwrap_or(usize::MAX);
        if retry_idx < self.settings.retry_delays_ms.len() {
            let delay_ms = self.settings.retry_delays_ms[retry_idx];
            let next_attempt_at = OffsetDateTime::now_utc()
                + time::Duration::milliseconds(i64::try_from(delay_ms).unwrap_or(i64::MAX));
            schedule_retry(
                &self.db,
                &record.tenant_id,
                &record.id,
                attempt_num,
                next_attempt_at,
                last_status,
                Some(err_msg),
            )
            .await?;
            metrics::counter!("webhook_deliveries_total", "result" => "retry_scheduled")
                .increment(1);
            tracing::warn!(
                delivery_id = %record.id,
                tenant_id = %record.tenant_id,
                attempt = attempt_num,
                delay_ms,
                last_status = ?last_status,
                error = %err_msg,
                "webhook delivery failed; scheduled retry"
            );
        } else {
            mark_failed(
                &self.db,
                &record.tenant_id,
                &record.id,
                attempt_num,
                last_status,
                Some(err_msg),
            )
            .await?;
            metrics::counter!("webhook_deliveries_total", "result" => "failed_dlq").increment(1);
            tracing::error!(
                delivery_id = %record.id,
                tenant_id = %record.tenant_id,
                attempt = attempt_num,
                last_status = ?last_status,
                error = %err_msg,
                "webhook delivery exhausted retries; moved to DLQ"
            );
        }
        Ok(())
    }

    async fn xack(&self, stream_id: &str) -> Result<(), WebhookError> {
        let mut conn = self.redis.get_multiplexed_async_connection().await?;
        let _: i64 = redis::cmd("XACK")
            .arg(&self.settings.webhook_stream)
            .arg(&self.settings.webhook_group)
            .arg(stream_id)
            .query_async(&mut conn)
            .await?;
        Ok(())
    }
}

fn parse_webhook_job(
    fields: &HashMap<String, redis::Value>,
) -> Result<(DeliveryId, TenantId), WebhookError> {
    let delivery_raw = get_string_field(fields, "delivery_id")?;
    let tenant_raw = get_string_field(fields, "tenant_id")?;
    let delivery_id = delivery_raw.parse::<DeliveryId>()?;
    let tenant_id = tenant_raw.parse::<TenantId>()?;
    Ok((delivery_id, tenant_id))
}

fn get_string_field(
    fields: &HashMap<String, redis::Value>,
    key: &str,
) -> Result<String, WebhookError> {
    let val = fields
        .get(key)
        .ok_or_else(|| WebhookError::InvalidJob(format!("missing '{key}' field")))?;
    redis::from_redis_value::<String>(val)
        .map_err(|e| WebhookError::InvalidJob(format!("invalid '{key}' field: {e}")))
}
