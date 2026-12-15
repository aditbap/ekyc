//! Redis Streams consumer loop and reaper coordinator for the verification worker.

use crate::processor::{JobProcessor, WorkerError, parse_pipeline_job, xack_message};
use crate::reaper::{ReapReport, reap_once};
use crate::settings::WorkerSettings;
use ekyc_pipeline::{PipelineConfig, PipelineEngines};
use ekyc_storage::{BlobStore, DbPool};
use redis::AsyncCommands;
use redis::streams::{StreamReadOptions, StreamReadReply};
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

/// Coordinated verification pipeline worker consuming `jobs:pipeline` and running the crash reaper.
#[derive(Clone)]
pub struct WorkerApp {
    processor: JobProcessor,
}

impl WorkerApp {
    /// Construct a [`WorkerApp`] with validated settings and injected pipeline engines.
    pub fn new(
        db: DbPool,
        redis: redis::Client,
        blob: Arc<dyn BlobStore>,
        engines: PipelineEngines,
        pipeline_config: PipelineConfig,
        settings: WorkerSettings,
    ) -> Result<Self, crate::settings::SettingsError> {
        settings.validate()?;
        Ok(Self {
            processor: JobProcessor {
                db,
                redis,
                blob,
                engines,
                pipeline_config,
                settings,
            },
        })
    }

    /// Borrow the underlying [`JobProcessor`].
    #[must_use]
    pub const fn processor(&self) -> &JobProcessor {
        &self.processor
    }

    /// Ensure the Redis consumer group exists (`XGROUP CREATE ... 0 MKSTREAM`), ignoring `BUSYGROUP`.
    pub async fn ensure_consumer_group(&self) -> Result<(), WorkerError> {
        ensure_group(
            &self.processor.redis,
            &self.processor.settings.pipeline_stream,
            &self.processor.settings.pipeline_group,
        )
        .await
    }

    /// Read and process up to `count` available jobs from `jobs:pipeline` using `XREADGROUP`.
    ///
    /// Returns the number of jobs processed/acknowledged in this batch.
    pub async fn consume_once(&self, count: usize, block_ms: usize) -> Result<usize, WorkerError> {
        let mut conn = self
            .processor
            .redis
            .get_multiplexed_async_connection()
            .await?;

        let mut opts = StreamReadOptions::default()
            .group(
                &self.processor.settings.pipeline_group,
                &self.processor.settings.consumer_name,
            )
            .count(count);
        if block_ms > 0 {
            opts = opts.block(block_ms);
        }

        let reply: StreamReadReply = conn
            .xread_options(&[&self.processor.settings.pipeline_stream], &[">"], &opts)
            .await?;

        let mut processed = 0_usize;
        for stream_key in reply.keys {
            for entry in stream_key.ids {
                let stream_id = entry.id;
                let job = match parse_pipeline_job(stream_id.clone(), &entry.map) {
                    Ok(job) => job,
                    Err(err) => {
                        tracing::error!(
                            stream_id = %stream_id,
                            error = %err,
                            "malformed pipeline job payload; acknowledging and skipping"
                        );
                        xack_message(
                            &self.processor.redis,
                            &self.processor.settings.pipeline_stream,
                            &self.processor.settings.pipeline_group,
                            &stream_id,
                        )
                        .await?;
                        processed += 1;
                        continue;
                    }
                };

                if let Err(err) = self.processor.process_job(&job).await {
                    tracing::error!(
                        tenant_id = %job.tenant_id,
                        session_id = %job.session_id,
                        stream_id = %job.stream_id,
                        attempt = job.attempt,
                        error = %err,
                        "pipeline job processing failed; leaving pending for reaper"
                    );
                    metrics::counter!("worker_job_errors_total").increment(1);
                } else {
                    processed += 1;
                }
            }
        }

        Ok(processed)
    }

    /// Run a single reaper sweep over idle pending entries in `jobs:pipeline`.
    pub async fn reap_once(&self) -> Result<ReapReport, WorkerError> {
        reap_once(
            &self.processor.db,
            &self.processor.redis,
            &self.processor.settings,
        )
        .await
    }

    /// Run the consumer loop and periodic reaper until `shutdown` resolves.
    pub async fn run<F>(&self, shutdown: F) -> Result<(), WorkerError>
    where
        F: Future<Output = ()> + Send,
    {
        self.ensure_consumer_group().await?;

        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);

        let shutdown_watcher = async {
            shutdown.await;
            tracing::info!("worker shutdown signal received; exiting consumer loop");
            let _ = stop_tx.send(true);
        };

        let mut consumer_stop = stop_rx.clone();
        let consumer_loop = async {
            loop {
                if *consumer_stop.borrow_and_update() {
                    break;
                }
                if let Err(err) = self
                    .consume_once(4, self.processor.settings.read_block_ms)
                    .await
                {
                    tracing::error!(error = %err, "worker consume batch failed");
                    tokio::select! {
                        _ = consumer_stop.changed() => break,
                        () = tokio::time::sleep(Duration::from_millis(250)) => {}
                    }
                }
            }
        };

        let mut reaper_stop = stop_rx;
        let reaper_loop = async {
            let mut reaper_tick = tokio::time::interval(Duration::from_millis(
                self.processor.settings.reaper_interval_ms.max(10),
            ));
            reaper_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                if *reaper_stop.borrow_and_update() {
                    break;
                }
                tokio::select! {
                    changed = reaper_stop.changed() => {
                        if changed.is_err() || *reaper_stop.borrow() {
                            break;
                        }
                    }
                    _ = reaper_tick.tick() => {}
                }
                if *reaper_stop.borrow_and_update() {
                    break;
                }
                if let Err(err) = self.reap_once().await {
                    tracing::error!(error = %err, "worker reaper sweep failed");
                }
            }
        };

        tokio::join!(shutdown_watcher, consumer_loop, reaper_loop);

        Ok(())
    }
}

/// Create a Redis consumer group starting at `0` with `MKSTREAM`, ignoring `BUSYGROUP`.
pub async fn ensure_group(
    redis_client: &redis::Client,
    stream: &str,
    group: &str,
) -> Result<(), WorkerError> {
    let mut conn = redis_client.get_multiplexed_async_connection().await?;
    let res: redis::RedisResult<String> = redis::cmd("XGROUP")
        .arg("CREATE")
        .arg(stream)
        .arg(group)
        .arg("0")
        .arg("MKSTREAM")
        .query_async(&mut conn)
        .await;

    match res {
        Ok(_) => Ok(()),
        Err(err) if err.code() == Some("BUSYGROUP") => Ok(()),
        Err(err) => Err(WorkerError::Redis(err)),
    }
}
