//! Thread-safe ONNX Runtime [`SessionPool`] with RAII checkout and warm-up.

use std::{
    ops::{Deref, DerefMut},
    path::{Path, PathBuf},
    sync::{Condvar, Mutex, MutexGuard, OnceLock},
};

use ekyc_core::ModelRef;
use ndarray::{ArrayD, IxDyn};
use ort::{
    environment::Environment,
    ep,
    session::{Session, builder::GraphOptimizationLevel},
    value::{TensorRef, ValueType},
};
use tracing::{debug, info};

use crate::{
    error::InferenceError,
    gate::{LicensePolicy, verify_model_bytes},
    manifest::ModelEntry,
};

/// Process-wide ONNX Runtime [`Environment`] holder (`ort` permits at most one live environment).
static ORT_ENV: OnceLock<Result<Environment, String>> = OnceLock::new();

const ORT_DYLIB_CANDIDATES: &[&str] = &[
    "/opt/homebrew/lib/libonnxruntime.dylib",
    "/usr/local/lib/libonnxruntime.dylib",
    "/usr/lib/libonnxruntime.so",
    "/usr/lib/x86_64-linux-gnu/libonnxruntime.so",
    "/usr/lib/aarch64-linux-gnu/libonnxruntime.so",
];

fn probe_ort_dylib() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("ORT_DYLIB_PATH") {
        let path = PathBuf::from(path);
        if !path.as_os_str().is_empty() {
            return Some(path);
        }
    }
    ORT_DYLIB_CANDIDATES
        .iter()
        .map(PathBuf::from)
        .find(|p| p.exists())
}

/// Initialize the process-wide ONNX Runtime [`Environment`] idempotently.
///
/// Resolution order when `load-dynamic` is enabled:
/// 1. `ORT_DYLIB_PATH` environment variable (if set and non-empty).
/// 2. Standard system library paths (`/opt/homebrew/lib`, `/usr/local/lib`, `/usr/lib*`).
/// 3. Default dynamic linker lookup via `ort::init()`.
pub fn init_ort() -> Result<Environment, InferenceError> {
    let res = ORT_ENV.get_or_init(|| {
        let builder = match probe_ort_dylib() {
            Some(path) => ort::init_from(&path).map_err(|e| {
                format!(
                    "failed to load ONNX Runtime dylib from '{}': {e}",
                    path.display()
                )
            })?,
            None => ort::init(),
        };
        builder
            .with_name("ekyc-inference")
            .build()
            .map_err(|e| format!("failed to initialize ONNX Runtime environment: {e}"))
    });
    res.clone()
        .map_err(|msg| InferenceError::Ort(ort::Error::new(msg)))
}

/// Execution provider target for ONNX Runtime sessions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ExecutionProvider {
    /// Default CPU execution provider.
    #[default]
    Cpu,
    /// NVIDIA CUDA execution provider (requires the `cuda` Cargo feature).
    Cuda,
}

impl std::str::FromStr for ExecutionProvider {
    type Err = InferenceError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "cpu" => Ok(Self::Cpu),
            "cuda" => Ok(Self::Cuda),
            other => Err(InferenceError::InvalidTensor(format!(
                "unsupported execution provider '{other}' (expected 'cpu' or 'cuda')"
            ))),
        }
    }
}

/// Pool of identical ONNX Runtime [`Session`] instances guarded by a [`Mutex`] + [`Condvar`].
///
/// Each concurrent worker checks out an exclusive [`PooledSession`] guard (`DerefMut<Target = Session>`),
/// avoiding lock contention during `Session::run(&mut self, ...)` while bounding memory to `N` sessions.
pub struct SessionPool {
    model_name: String,
    model_version: String,
    model_sha256: String,
    size: usize,
    sessions: Mutex<Vec<Session>>,
    available: Condvar,
}

impl std::fmt::Debug for SessionPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionPool")
            .field("model_name", &self.model_name)
            .field("model_version", &self.model_version)
            .field("size", &self.size)
            .finish_non_exhaustive()
    }
}

/// RAII checkout guard returning a [`Session`] back to its [`SessionPool`] on drop.
pub struct PooledSession<'a> {
    pool: &'a SessionPool,
    session: Option<Session>,
}

impl Deref for PooledSession<'_> {
    type Target = Session;

    fn deref(&self) -> &Self::Target {
        // INVARIANT: `session` is initialized to `Some` in `SessionPool::checkout` / `try_checkout`
        // and only taken once in `PooledSession::drop`.
        self.session
            .as_ref()
            .expect("PooledSession always holds a session until Drop")
    }
}

impl DerefMut for PooledSession<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        // INVARIANT: `session` is initialized to `Some` in `SessionPool::checkout` / `try_checkout`
        // and only taken once in `PooledSession::drop`.
        self.session
            .as_mut()
            .expect("PooledSession always holds a session until Drop")
    }
}

impl Drop for PooledSession<'_> {
    fn drop(&mut self) {
        if let Some(session) = self.session.take() {
            let mut guard = match self.pool.sessions.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            guard.push(session);
            self.pool.available.notify_one();
        }
    }
}

fn build_session(
    env: &Environment,
    model_bytes: &[u8],
    ep: ExecutionProvider,
) -> Result<Session, InferenceError> {
    let mut builder = Session::builder(env)?
        // Use `All` (`ORT_ENABLE_ALL`) instead of `Level3` (`ORT_ENABLE_LAYOUT`, ORT 1.22+),
        // because CI and Dockerfile.backend run ONNX Runtime 1.20.1.
        .with_optimization_level(GraphOptimizationLevel::All)?
        .with_intra_threads(1)?;

    builder = match ep {
        ExecutionProvider::Cpu => builder.with_execution_providers([ep::CPU::default().build()])?,
        ExecutionProvider::Cuda => {
            #[cfg(feature = "cuda")]
            {
                builder.with_execution_providers([
                    ep::CUDA::default().build(),
                    ep::CPU::default().build(),
                ])?
            }
            #[cfg(not(feature = "cuda"))]
            {
                return Err(InferenceError::Ort(ort::Error::new(
                    "CUDA execution provider requested, but ekyc-inference was built without the `cuda` feature",
                )));
            }
        }
    };

    Ok(builder.commit_from_memory(model_bytes)?)
}

impl SessionPool {
    /// Verify license & SHA-256 of `model_path` against `entry` + `policy`, then create `threads.max(1)`
    /// ONNX Runtime sessions configured with `ep`.
    pub fn load_model(
        entry: &ModelEntry,
        model_path: &Path,
        policy: &LicensePolicy,
        threads: usize,
        ep: ExecutionProvider,
    ) -> Result<Self, InferenceError> {
        let bytes = std::fs::read(model_path)?;
        verify_model_bytes(entry, &bytes, policy)?;

        let env = init_ort()?;
        let pool_size = threads.max(1);
        let mut sessions = Vec::with_capacity(pool_size);
        for _ in 0..pool_size {
            sessions.push(build_session(&env, &bytes, ep)?);
        }

        info!(
            model = %entry.name,
            version = %entry.version,
            pool_size,
            ?ep,
            "loaded ONNX model into session pool"
        );

        Ok(Self {
            model_name: entry.name.clone(),
            model_version: entry.version.clone(),
            model_sha256: entry.sha256.trim().to_ascii_lowercase(),
            size: pool_size,
            sessions: Mutex::new(sessions),
            available: Condvar::new(),
        })
    }

    /// Number of sessions managed by this pool.
    #[must_use]
    pub fn size(&self) -> usize {
        self.size
    }

    /// Logical model name from the manifest.
    #[must_use]
    pub fn model_name(&self) -> &str {
        &self.model_name
    }

    /// Concrete [`ModelRef`] for recording model provenance in verification results.
    #[must_use]
    pub fn model_ref(&self) -> ModelRef {
        ModelRef {
            name: self.model_name.clone(),
            version: self.model_version.clone(),
            sha256: self.model_sha256.clone(),
        }
    }

    fn lock_sessions(&self) -> Result<MutexGuard<'_, Vec<Session>>, InferenceError> {
        self.sessions
            .lock()
            .map_err(|_| InferenceError::PoolExhausted {
                model: self.model_name.clone(),
            })
    }

    /// Acquire a session from the pool, blocking until one becomes available.
    pub fn checkout(&self) -> Result<PooledSession<'_>, InferenceError> {
        let mut guard = self.lock_sessions()?;
        while guard.is_empty() {
            guard = self
                .available
                .wait(guard)
                .map_err(|_| InferenceError::PoolExhausted {
                    model: self.model_name.clone(),
                })?;
        }
        let session = guard.pop().ok_or_else(|| InferenceError::PoolExhausted {
            model: self.model_name.clone(),
        })?;
        Ok(PooledSession {
            pool: self,
            session: Some(session),
        })
    }

    /// Attempt to acquire a session without blocking, returning [`InferenceError::PoolExhausted`] if none are free.
    pub fn try_checkout(&self) -> Result<PooledSession<'_>, InferenceError> {
        let mut guard = self.lock_sessions()?;
        let session = guard.pop().ok_or_else(|| InferenceError::PoolExhausted {
            model: self.model_name.clone(),
        })?;
        Ok(PooledSession {
            pool: self,
            session: Some(session),
        })
    }

    /// Run a zeroed `f32` dummy tensor through the model to prime ONNX Runtime buffers and caches.
    pub fn warm_up(&self, input_name: &str, input_shape: &[usize]) -> Result<(), InferenceError> {
        if input_name.is_empty() {
            return Err(InferenceError::InvalidTensor(
                "warm_up input_name must not be empty".to_owned(),
            ));
        }
        if input_shape.is_empty() || input_shape.contains(&0) {
            return Err(InferenceError::InvalidTensor(format!(
                "warm_up input_shape must be non-empty with positive dims, got {input_shape:?}"
            )));
        }
        let _total = input_shape
            .iter()
            .try_fold(1_usize, |acc, &d| acc.checked_mul(d))
            .ok_or_else(|| {
                InferenceError::InvalidTensor(format!(
                    "warm_up input_shape {input_shape:?} overflows usize"
                ))
            })?;

        let dummy = ArrayD::<f32>::zeros(IxDyn(input_shape));
        let tensor_ref = TensorRef::from_array_view(&dummy)?;

        let mut session = self.checkout()?;
        let _outputs = session.run(ort::inputs![input_name => tensor_ref])?;
        debug!(model = %self.model_name, input_name, ?input_shape, "warm_up completed");
        Ok(())
    }

    /// Infer the primary input name and static shape (substituting `1` for dynamic `-1` dims)
    /// from the loaded ONNX graph, then run [`Self::warm_up`].
    pub fn warm_up_auto(&self) -> Result<(), InferenceError> {
        let (input_name, input_shape) = {
            let session = self.checkout()?;
            let first = session.inputs().first().ok_or_else(|| {
                InferenceError::InvalidTensor(format!(
                    "model '{}' exposes no graph inputs",
                    self.model_name
                ))
            })?;
            let shape = match first.dtype() {
                ValueType::Tensor { shape, .. } => shape
                    .iter()
                    .map(|&d| if d > 0 { d as usize } else { 1_usize })
                    .collect::<Vec<_>>(),
                other => {
                    return Err(InferenceError::InvalidTensor(format!(
                        "model '{}' primary input '{}' is not a tensor: {other:?}",
                        self.model_name,
                        first.name()
                    )));
                }
            };
            (first.name().to_owned(), shape)
        };
        self.warm_up(&input_name, &input_shape)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use ndarray::Array2;
    use sha2::{Digest, Sha256};
    use std::path::PathBuf;
    use std::sync::Arc;

    fn identity_fixture_path() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("tests")
            .join("fixtures")
            .join("identity.onnx")
    }

    fn identity_entry(path: &Path) -> ModelEntry {
        let bytes = std::fs::read(path).unwrap();
        let sha256 = hex::encode(Sha256::digest(&bytes));
        ModelEntry {
            name: "identity".to_owned(),
            version: "v1".to_owned(),
            file: "identity.onnx".to_owned(),
            url: "https://example.com/identity.onnx".to_owned(),
            sha256,
            source: "https://example.com".to_owned(),
            code_license: "Apache-2.0".to_owned(),
            weights_license: "Apache-2.0".to_owned(),
            training_data: "Synthetic".to_owned(),
            attribution: String::new(),
            commercial_ok: true,
            reviewed_by: "test".to_owned(),
            reviewed_at: "2026-12-10".to_owned(),
            input_contract: "identity_v1".to_owned(),
        }
    }

    #[test]
    fn load_warm_up_and_run_concurrent_identity() {
        let path = identity_fixture_path();
        let entry = identity_entry(&path);
        let policy = LicensePolicy::production();

        let pool = Arc::new(
            SessionPool::load_model(&entry, &path, &policy, 2, ExecutionProvider::Cpu).unwrap(),
        );
        assert_eq!(pool.size(), 2);
        pool.warm_up("x", &[1, 4]).unwrap();
        pool.warm_up_auto().unwrap();

        // Exhaustion check with try_checkout
        {
            let _s1 = pool.try_checkout().unwrap();
            let _s2 = pool.try_checkout().unwrap();
            let err = pool.try_checkout().err().unwrap();
            assert!(matches!(err, InferenceError::PoolExhausted { .. }));
        }

        // Concurrent inference across 4 threads sharing 2 pooled sessions
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let pool = Arc::clone(&pool);
                std::thread::spawn(move || {
                    for _ in 0..5 {
                        let input =
                            Array2::from_shape_vec((1, 4), vec![1.0_f32, 2.0, 3.0, 4.0]).unwrap();
                        let tensor_ref = TensorRef::from_array_view(&input).unwrap();
                        let mut session = pool.checkout().unwrap();
                        let outputs = session.run(ort::inputs!["x" => tensor_ref]).unwrap();
                        let (_shape, data) = outputs["y"].try_extract_tensor::<f32>().unwrap();
                        assert_eq!(data, &[1.0_f32, 2.0, 3.0, 4.0]);
                    }
                })
            })
            .collect();

        for handle in handles {
            handle.join().unwrap();
        }
    }
}
