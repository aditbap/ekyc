# `crates/` — Shared Rust Libraries

All domain logic, ML inference wrappers, security primitives, and storage repositories are modularized into 10 crates:

| Crate | Purpose |
|---|---|
| [ekyc-core/](ekyc-core/) | Domain types, typed ULID IDs, `SessionStatus` transitions, NIK parser/validator, `ReasonCode`, `Redacted<T>`, module traits |
| [ekyc-wilayah/](ekyc-wilayah/) | Static compile-time Kepmendagri region code lookup (`phf::Map`, zero runtime I/O) |
| [ekyc-security/](ekyc-security/) | API key generation/Argon2 hashing, HMAC request/capture/webhook signing, PASETO v4 tokens, AES-256-GCM envelope crypto, audit hash chain |
| [ekyc-imaging/](ekyc-imaging/) | Magic-byte safe decode, resize, perspective warp, 5-landmark face align, quality metrics (blur/glare/luma), SHA-256 & pHash |
| [ekyc-inference/](ekyc-inference/) | ONNX Runtime (`ort`) `SessionPool`, `ModelManifest` parser, SHA-256 and commercial license gate |
| [ekyc-document/](ekyc-document/) | ID-1 KTP contour locator/normalizer, PP-OCRv4 det/rec, KTP field parser, classic forgery signals (ELA, noise, FFT moire, layout), ONNX recapture wrapper |
| [ekyc-face/](ekyc-face/) | YuNet detection, eDifFIQA quality, SFace embeddings, `FaceMatcher`, passive/active liveness, server-side injection detector |
| [ekyc-decision/](ekyc-decision/) | YAML policy AST parser/validator, hard rules, soft weighted risk score, outcome evaluator |
| [ekyc-storage/](ekyc-storage/) | SQLx PostgreSQL/pgvector repositories (tenant-scoped) + envelope-encrypted S3/MinIO `BlobStore` |
| [ekyc-pipeline/](ekyc-pipeline/) | Async DAG orchestrator running all verification check nodes with timeouts, parallelism, and fail-closed error handling |

## Dependency & Safety Rules

- `ekyc-core` has **no I/O or async dependencies** so it remains WASM/FFI-compatible.
- `unsafe` is forbidden workspace-wide except inside `ekyc-inference` (ONNX Runtime boundary).
- `ekyc-document` and `ekyc-face` are synchronous and CPU-bound; async lives only in `ekyc-pipeline`, `ekyc-storage`, and `services/`.
- All sensitive values are wrapped in `Redacted<T>` and never logged.

Full dependency diagram: [docs/ARCHITECTURE.md](../docs/ARCHITECTURE.md#4-crate-layout-c4-level-3).
