//! Administrative CLI for tenant, API key, encryption key, audit, wilayah, evaluation, and model management.

mod eval;

use anyhow::{Context, bail};
use clap::{Parser, Subcommand};
use ekyc_core::{CredentialId, TenantId};
use ekyc_security::SecurityError;
use ekyc_security::apikey::generate_api_key;
use ekyc_security::kms::generate_kek_file;
use ekyc_security::token::generate_ed25519_key_file;
use ekyc_storage::credentials::NewCredential;
use ekyc_storage::tenants::NewTenant;
use ekyc_storage::{DbPool, audit, credentials, tenants};
use eval::EvalSuite;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;

#[derive(Parser)]
#[command(name = "ekyc-cli", about = "eKYC platform administration CLI")]
struct Cli {
    /// PostgreSQL connection URL.
    #[arg(
        long,
        env = "EKYC_DATABASE_URL",
        default_value = "postgres://ekyc:ekyc@localhost:5432/ekyc"
    )]
    database_url: String,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Manage tenants.
    Tenant {
        #[command(subcommand)]
        sub: TenantCmd,
    },
    /// Manage tenant API credentials.
    Apikey {
        #[command(subcommand)]
        sub: ApikeyCmd,
    },
    /// Generate or inspect Key Encryption Keys (KEK).
    Kek {
        #[command(subcommand)]
        sub: KekCmd,
    },
    /// Generate PASETO Ed25519 signing keys.
    PasetoKey {
        #[command(subcommand)]
        sub: PasetoKeyCmd,
    },
    /// Audit log verification commands.
    Audit {
        #[command(subcommand)]
        sub: AuditCmd,
    },
    /// Model manifest validation commands.
    Models {
        #[command(subcommand)]
        sub: ModelsCmd,
    },
    /// Indonesian region code import commands.
    Wilayah {
        #[command(subcommand)]
        sub: WilayahCmd,
    },
    /// Offline evaluation harness commands.
    Eval {
        #[command(subcommand)]
        sub: EvalCmd,
    },
}

#[derive(Subcommand)]
enum TenantCmd {
    /// Create a new tenant and print its tenant ID.
    Create {
        /// Human-readable tenant name.
        #[arg(long)]
        name: String,
        /// Default decision policy name.
        #[arg(long, default_value = "default-financial")]
        policy: String,
        /// Raw artifact retention days.
        #[arg(long, default_value_t = 30)]
        retention_days: i32,
        /// KMS key reference for wrapping artifact DEKs.
        #[arg(long, default_value = "local:.secrets/kek-dev")]
        kek_ref: String,
    },
}

#[derive(Subcommand)]
enum ApikeyCmd {
    /// Create an API key for a tenant (prints key and HMAC secret once).
    Create {
        /// Target tenant ID (`ten_...`).
        #[arg(long)]
        tenant: String,
        /// Comma-separated authorization scopes.
        #[arg(long, default_value = "sessions:write,sessions:read")]
        scopes: String,
        /// Environment tag (`dev`, `staging`, `live`).
        #[arg(long, default_value = "dev")]
        env: String,
    },
    /// Revoke an active API key.
    Revoke {
        /// Owning tenant ID (`ten_...`).
        #[arg(long)]
        tenant: String,
        /// Credential ID (`crd_...`).
        #[arg(long)]
        id: String,
    },
}

#[derive(Subcommand)]
enum KekCmd {
    /// Generate a 32-byte random KEK file with 0600 permissions.
    Generate {
        /// Output file path.
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Subcommand)]
enum PasetoKeyCmd {
    /// Generate a PASETO v4 Ed25519 signing key file with 0600 permissions.
    Generate {
        /// Output file path.
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Subcommand)]
enum AuditCmd {
    /// Verify the tamper-evident hash chain across all `audit_log` rows.
    Verify,
}

#[derive(Subcommand)]
enum ModelsCmd {
    /// Verify `models/manifest.toml` and downloaded ONNX files.
    Check {
        /// Path to model manifest TOML.
        #[arg(long, default_value = "models/manifest.toml")]
        manifest: PathBuf,
        /// Directory containing model `.onnx` binaries.
        #[arg(long, default_value = "models/bin")]
        dir: PathBuf,
    },
}

#[derive(Subcommand)]
enum WilayahCmd {
    /// Import region codes CSV (`kode,nama,tingkat,berlaku_sejak`) into PostgreSQL.
    Import {
        /// Path to CSV file.
        #[arg(long)]
        csv: PathBuf,
    },
}

#[derive(Subcommand)]
enum EvalCmd {
    /// Run an evaluation suite over a JSONL dataset and write a Markdown report.
    Run {
        /// Evaluation suite to run.
        #[arg(long, value_enum)]
        suite: EvalSuite,
        /// Input JSONL dataset path.
        #[arg(long)]
        dataset: PathBuf,
        /// Output Markdown report path.
        #[arg(long)]
        report: PathBuf,
        /// Optional model manifest TOML path.
        #[arg(long, default_value = "models/manifest.toml")]
        manifest: PathBuf,
        /// Mark report as a synthetic dry-run (not real evaluation data).
        #[arg(long, default_value_t = false)]
        synthetic: bool,
        /// Optional JSON field name (top-level or under `metadata`) for demographic bias slicing (`face`/`pad`).
        #[arg(long)]
        group_field: Option<String>,
    },
}

#[derive(Deserialize)]
struct ManifestFile {
    #[serde(default)]
    model: Vec<ManifestEntry>,
}

#[derive(Deserialize)]
struct ManifestEntry {
    name: String,
    version: String,
    file: String,
    sha256: String,
    commercial_ok: bool,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Command::Kek {
            sub: KekCmd::Generate { out },
        } => {
            generate_kek_file(&out).context("generate KEK file")?;
            write_line(&format!("Generated KEK at {}", out.display()))?;
        }
        Command::PasetoKey {
            sub: PasetoKeyCmd::Generate { out },
        } => {
            generate_ed25519_key_file(&out).context("generate PASETO Ed25519 key")?;
            write_line(&format!("Generated PASETO key at {}", out.display()))?;
        }
        Command::Models {
            sub: ModelsCmd::Check { manifest, dir },
        } => {
            check_models(&manifest, &dir)?;
        }
        Command::Tenant {
            sub:
                TenantCmd::Create {
                    name,
                    policy,
                    retention_days,
                    kek_ref,
                },
        } => {
            let db = DbPool::connect(&cli.database_url)
                .await
                .context("connect database")?;
            let tid = TenantId::new();
            tenants::create(
                &db,
                &NewTenant {
                    id: &tid,
                    name: &name,
                    kek_ref: &kek_ref,
                    retention_days,
                    default_policy: &policy,
                    webhook_url: None,
                    webhook_secret: None,
                    allow_unmask_nik: false,
                },
            )
            .await
            .context("insert tenant")?;

            let payload_hash = Sha256::digest(format!("tenant:{tid}:{name}").as_bytes()).to_vec();
            audit::append(
                &db,
                Some(&tid),
                "ekyc-cli",
                "tenant.created",
                &tid.to_string(),
                &payload_hash,
            )
            .await
            .context("append audit entry")?;

            write_line(&tid.to_string())?;
        }
        Command::Apikey {
            sub:
                ApikeyCmd::Create {
                    tenant,
                    scopes,
                    env,
                },
        } => {
            let tid = TenantId::from_str(&tenant).context("invalid tenant id")?;
            let db = DbPool::connect(&cli.database_url)
                .await
                .context("connect database")?;
            let Some(_) = tenants::get(&db, &tid).await? else {
                bail!("tenant {tid} not found");
            };

            let scope_list: Vec<String> = scopes
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect();
            if scope_list.is_empty() {
                bail!("at least one scope must be provided");
            }

            let generated = generate_api_key(&env).context("generate API key")?;
            let cred_id = CredentialId::new();
            credentials::create(
                &db,
                &tid,
                &NewCredential {
                    id: &cred_id,
                    key_prefix: &generated.key_prefix,
                    secret_hash: &generated.secret_hash,
                    scopes: &scope_list,
                },
            )
            .await
            .context("store API credential")?;

            let payload_hash = Sha256::digest(cred_id.to_string().as_bytes()).to_vec();
            audit::append(
                &db,
                Some(&tid),
                "ekyc-cli",
                "apikey.created",
                &cred_id.to_string(),
                &payload_hash,
            )
            .await
            .context("append audit entry")?;

            write_line(&format!("CREDENTIAL_ID={cred_id}"))?;
            write_line(&format!("API_KEY={}", generated.full_key.expose()))?;
            write_line(&format!("SECRET={}", generated.secret.expose()))?;
        }
        Command::Apikey {
            sub: ApikeyCmd::Revoke { tenant, id },
        } => {
            let tid = TenantId::from_str(&tenant).context("invalid tenant id")?;
            let cid = CredentialId::from_str(&id).context("invalid credential id")?;
            let db = DbPool::connect(&cli.database_url)
                .await
                .context("connect database")?;
            let revoked = credentials::revoke(&db, &tid, &cid)
                .await
                .context("revoke credential")?;
            if !revoked {
                bail!("credential {cid} not found or already revoked for tenant {tid}");
            }

            let payload_hash = Sha256::digest(cid.to_string().as_bytes()).to_vec();
            audit::append(
                &db,
                Some(&tid),
                "ekyc-cli",
                "apikey.revoked",
                &cid.to_string(),
                &payload_hash,
            )
            .await
            .context("append audit entry")?;

            write_line(&format!("Revoked credential {cid}"))?;
        }
        Command::Audit {
            sub: AuditCmd::Verify,
        } => {
            let db = DbPool::connect(&cli.database_url)
                .await
                .context("connect database")?;
            match audit::verify_all(&db).await? {
                Ok(count) => {
                    write_line(&format!("Audit chain verified OK ({count} entries)"))?;
                }
                Err(err) => {
                    bail!("Audit chain verification FAILED: {err}");
                }
            }
        }
        Command::Wilayah {
            sub: WilayahCmd::Import { csv },
        } => {
            let db = DbPool::connect(&cli.database_url)
                .await
                .context("connect database")?;
            let count = import_wilayah_csv(&db, &csv).await?;
            write_line(&format!("Imported {count} wilayah rows"))?;
        }
        Command::Eval {
            sub:
                EvalCmd::Run {
                    suite,
                    dataset,
                    report,
                    manifest,
                    synthetic,
                    group_field,
                },
        } => {
            let sha256 = eval::run_eval_with_options(
                suite,
                &dataset,
                &report,
                &manifest,
                synthetic,
                group_field.as_deref(),
            )?;
            write_line(&format!(
                "Wrote {} evaluation report to {} (dataset sha256={sha256})",
                suite.as_str(),
                report.display()
            ))?;
        }
    }

    Ok(())
}

fn check_models(manifest_path: &Path, models_dir: &Path) -> anyhow::Result<()> {
    if !manifest_path.exists() {
        write_line(&format!(
            "No model manifest found at {} (models will be added in T1.1/T1.2)",
            manifest_path.display()
        ))?;
        return Ok(());
    }

    let raw = fs::read_to_string(manifest_path)
        .with_context(|| format!("read manifest {}", manifest_path.display()))?;
    let parsed: ManifestFile = toml::from_str(&raw).context("parse model manifest TOML")?;

    if parsed.model.is_empty() {
        write_line("Model manifest contains 0 entries.")?;
        return Ok(());
    }

    for entry in &parsed.model {
        let path = models_dir.join(&entry.file);
        if !path.exists() {
            if !entry.commercial_ok {
                write_line(&format!(
                    "SKIP non-commercial model {}@{} (not downloaded)",
                    entry.name, entry.version
                ))?;
                continue;
            }
            bail!("missing model file: {}", path.display());
        }
        let bytes = fs::read(&path).with_context(|| format!("read {}", path.display()))?;
        let actual = hex::encode(Sha256::digest(&bytes));
        if !actual.eq_ignore_ascii_case(&entry.sha256) {
            return Err(SecurityError::Crypto).with_context(|| {
                format!(
                    "sha256 mismatch for {}@{} (expected {}, got {actual})",
                    entry.name, entry.version, entry.sha256
                )
            });
        }
        write_line(&format!(
            "OK {}@{} (commercial_ok={})",
            entry.name, entry.version, entry.commercial_ok
        ))?;
    }
    Ok(())
}

async fn import_wilayah_csv(db: &DbPool, csv_path: &Path) -> anyhow::Result<u64> {
    let file = fs::File::open(csv_path)
        .with_context(|| format!("open wilayah CSV {}", csv_path.display()))?;
    let reader = BufReader::new(file);
    let mut tx = db.pool().begin().await?;
    let mut count = 0_u64;

    for (idx, line) in reader.lines().enumerate() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() || (idx == 0 && trimmed.starts_with("kode,")) {
            continue;
        }
        let parts: Vec<&str> = trimmed.splitn(4, ',').collect();
        if parts.len() < 4 {
            bail!("invalid CSV line {}: {trimmed}", idx + 1);
        }
        let kode = parts[0].trim();
        let nama = parts[1].trim();
        let tingkat: i16 = parts[2]
            .trim()
            .parse()
            .with_context(|| format!("invalid tingkat on line {}", idx + 1))?;
        let versi = parts[3].trim();

        sqlx::query!(
            r#"
            INSERT INTO wilayah (kode, nama, tingkat, berlaku_sejak)
            VALUES ($1, $2, $3, $4)
            ON CONFLICT (kode, berlaku_sejak) DO UPDATE SET nama = EXCLUDED.nama
            "#,
            kode,
            nama,
            tingkat,
            versi,
        )
        .execute(&mut *tx)
        .await?;
        count += 1;
    }

    tx.commit().await?;
    Ok(count)
}

fn write_line(line: &str) -> anyhow::Result<()> {
    let mut out = std::io::stdout().lock();
    writeln!(out, "{line}")?;
    Ok(())
}
