//! PostgreSQL connection pool and migration helpers.

use crate::error::StorageError;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use std::time::Duration;

/// Wrapper around [`PgPool`] providing connection, migration, and readiness checks.
#[derive(Clone, Debug)]
pub struct DbPool {
    pool: PgPool,
}

impl DbPool {
    /// Connect to PostgreSQL with sensible pool limits.
    pub async fn connect(database_url: &str) -> Result<Self, StorageError> {
        let pool = PgPoolOptions::new()
            .max_connections(20)
            .acquire_timeout(Duration::from_secs(5))
            .connect(database_url)
            .await?;
        Ok(Self { pool })
    }

    /// Wrap an existing [`PgPool`].
    #[must_use]
    pub const fn from_pool(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Borrow the underlying [`PgPool`].
    #[must_use]
    pub const fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Run embedded SQLx migrations from `../../migrations`.
    pub async fn migrate(&self) -> Result<(), StorageError> {
        sqlx::migrate!("../../migrations").run(&self.pool).await?;
        Ok(())
    }

    /// Execute a lightweight `SELECT 1` readiness probe.
    pub async fn health_check(&self) -> Result<(), StorageError> {
        sqlx::query_scalar!("SELECT 1 AS ok")
            .fetch_one(&self.pool)
            .await?;
        Ok(())
    }
}
