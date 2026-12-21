//! Evaluation harness CLI subcommand (`ekyc-cli eval run`).

use anyhow::{Context, bail};
use clap::ValueEnum;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read};
use std::path::Path;

/// Supported evaluation benchmark suites.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum EvalSuite {
    /// 1:1 face verification (FMR, FNMR, EER, ROC AUC, DET table).
    Face,
    /// Presentation attack detection / passive liveness (APCER, BPCER, ACER).
    Pad,
    /// Document forgery and recapture detection (per-class P/R/F1, ROC AUC).
    Forgery,
    /// Document OCR extraction (Levenshtein CER and per-field exact-match accuracy).
    Ocr,
    /// End-to-end session decision accuracy, confusion matrix, FAR, and latency percentiles.
    E2e,
}

impl EvalSuite {
    /// Canonical lowercase suite name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Face => "face",
            Self::Pad => "pad",
            Self::Forgery => "forgery",
            Self::Ocr => "ocr",
            Self::E2e => "e2e",
        }
    }
}

/// Summary metadata for a single model loaded from `models/manifest.toml`.
#[derive(Debug, Clone, Deserialize)]
pub struct ManifestSummaryEntry {
    /// Logical model identifier.
    pub name: String,
    /// Manifest version string.
    pub version: String,
    /// Expected SHA-256 hex digest.
    #[serde(default)]
    pub sha256: String,
    /// Whether the model weights are cleared for commercial deployment.
    #[serde(default)]
    pub commercial_ok: bool,
}

#[derive(Debug, Deserialize)]
struct ManifestSummaryFile {
    #[serde(default)]
    model: Vec<ManifestSummaryEntry>,
}

/// Stream wrapper computing the SHA-256 digest of all bytes read.
struct HashingReader<R> {
    inner: R,
    hasher: Sha256,
}

impl<R: Read> HashingReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
        }
    }

    fn finish_hex(self) -> String {
        hex::encode(self.hasher.finalize())
    }
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.hasher.update(&buf[..n]);
        }
        Ok(n)
    }
}

/// Run an evaluation suite over a JSONL dataset and write a Markdown report.
#[cfg(test)]
pub fn run_eval(
    suite: EvalSuite,
    dataset_path: &Path,
    report_path: &Path,
    manifest_path: &Path,
    synthetic: bool,
) -> anyhow::Result<String> {
    run_eval_with_options(
        suite,
        dataset_path,
        report_path,
        manifest_path,
        synthetic,
        None,
    )
}

/// Run an evaluation suite with optional demographic bias grouping (`--group-field`).
pub fn run_eval_with_options(
    suite: EvalSuite,
    dataset_path: &Path,
    report_path: &Path,
    manifest_path: &Path,
    synthetic: bool,
    group_field: Option<&str>,
) -> anyhow::Result<String> {
    let manifest_entries = load_manifest_optional(manifest_path)?;
    let (sha256, body) = match suite {
        EvalSuite::Face => evaluate_face_file(dataset_path, group_field)?,
        EvalSuite::Pad => evaluate_pad_file(dataset_path, group_field)?,
        EvalSuite::Forgery => evaluate_forgery_file(dataset_path)?,
        EvalSuite::Ocr => evaluate_ocr_file(dataset_path)?,
        EvalSuite::E2e => evaluate_e2e_file(dataset_path)?,
    };

    let markdown = render_report(
        suite,
        dataset_path,
        &sha256,
        manifest_path,
        manifest_entries.as_deref(),
        synthetic,
        &body,
    );

    if let Some(parent) = report_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("create report directory {}", parent.display()))?;
    }
    fs::write(report_path, &markdown)
        .with_context(|| format!("write report {}", report_path.display()))?;

    Ok(sha256)
}

fn load_manifest_optional(path: &Path) -> anyhow::Result<Option<Vec<ManifestSummaryEntry>>> {
    if !path.exists() {
        return Ok(None);
    }
    let raw = fs::read_to_string(path)
        .with_context(|| format!("read model manifest {}", path.display()))?;
    let parsed: ManifestSummaryFile =
        toml::from_str(&raw).with_context(|| format!("parse model manifest {}", path.display()))?;
    Ok(Some(parsed.model))
}

fn render_report(
    suite: EvalSuite,
    dataset_path: &Path,
    dataset_sha256: &str,
    manifest_path: &Path,
    manifest: Option<&[ManifestSummaryEntry]>,
    synthetic: bool,
    metrics_body: &str,
) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# eKYC Evaluation Report: `{}`", suite.as_str());
    let _ = writeln!(out);

    if synthetic {
        let _ = writeln!(
            out,
            "> **[SYNTHETIC / DRY-RUN — NOT REAL EVALUATION DATA]**"
        );
        let _ = writeln!(
            out,
            "> This report was generated with `--synthetic` for harness verification only. Do not use as benchmark evidence."
        );
        let _ = writeln!(out);
    }

    let _ = writeln!(out, "## Run Metadata");
    let _ = writeln!(out);
    let _ = writeln!(out, "| Field | Value |");
    let _ = writeln!(out, "| --- | --- |");
    let _ = writeln!(out, "| Suite | `{}` |", suite.as_str());
    let _ = writeln!(out, "| Dataset | `{}` |", dataset_path.display());
    let _ = writeln!(out, "| Dataset SHA-256 | `{dataset_sha256}` |");
    let _ = writeln!(out, "| Model manifest | `{}` |", manifest_path.display());
    let _ = writeln!(out, "| Synthetic dry-run | `{synthetic}` |");
    let _ = writeln!(out);

    let _ = writeln!(out, "## Models");
    let _ = writeln!(out);
    match manifest {
        Some(entries) if !entries.is_empty() => {
            let _ = writeln!(out, "| Name | Version | Commercial OK | SHA-256 Prefix |");
            let _ = writeln!(out, "| --- | --- | --- | --- |");
            for entry in entries {
                let prefix: String = entry.sha256.chars().take(12).collect();
                let _ = writeln!(
                    out,
                    "| `{}` | `{}` | `{}` | `{}` |",
                    entry.name, entry.version, entry.commercial_ok, prefix
                );
            }
        }
        Some(_) => {
            let _ = writeln!(out, "Model manifest loaded with 0 entries.");
        }
        None => {
            let _ = writeln!(
                out,
                "Model manifest not found at `{}` (skipped).",
                manifest_path.display()
            );
        }
    }
    let _ = writeln!(out);
    out.push_str(metrics_body);
    out
}

fn open_hashing_lines(path: &Path) -> anyhow::Result<BufReader<HashingReader<File>>> {
    let file = File::open(path).with_context(|| format!("open dataset {}", path.display()))?;
    Ok(BufReader::new(HashingReader::new(file)))
}

fn finish_reader_sha256(reader: BufReader<HashingReader<File>>) -> String {
    reader.into_inner().finish_hex()
}

fn parse_finite_f64(value: f64, field: &str, line_no: usize) -> anyhow::Result<f64> {
    if !value.is_finite() {
        bail!("line {line_no}: '{field}' must be finite, got {value}");
    }
    Ok(value)
}

fn roc_auc_binary(pos_scores: &[f64], neg_scores: &[f64]) -> Option<f64> {
    if pos_scores.is_empty() || neg_scores.is_empty() {
        return None;
    }

    let mut tagged: Vec<(f64, bool)> = Vec::with_capacity(pos_scores.len() + neg_scores.len());
    for &s in pos_scores {
        tagged.push((s, true));
    }
    for &s in neg_scores {
        tagged.push((s, false));
    }
    tagged.sort_by(|a, b| b.0.total_cmp(&a.0));

    let total_pos = pos_scores.len() as f64;
    let total_neg = neg_scores.len() as f64;
    let mut tp = 0_usize;
    let mut fp = 0_usize;
    let mut auc = 0.0_f64;

    let mut i = 0;
    while i < tagged.len() {
        let score = tagged[i].0;
        let mut group_tp = 0_usize;
        let mut group_fp = 0_usize;
        while i < tagged.len() && tagged[i].0.total_cmp(&score).is_eq() {
            if tagged[i].1 {
                group_tp += 1;
            } else {
                group_fp += 1;
            }
            i += 1;
        }
        let prev_tpr = tp as f64 / total_pos;
        let prev_fpr = fp as f64 / total_neg;
        tp += group_tp;
        fp += group_fp;
        let new_tpr = tp as f64 / total_pos;
        let new_fpr = fp as f64 / total_neg;
        auc += (new_fpr - prev_fpr) * (prev_tpr + new_tpr) * 0.5;
    }

    Some(auc)
}

fn count_ge(sorted: &[f64], threshold: f64) -> usize {
    let idx = sorted.partition_point(|&v| v < threshold);
    sorted.len() - idx
}

fn count_lt(sorted: &[f64], threshold: f64) -> usize {
    sorted.partition_point(|&v| v < threshold)
}

fn format_pct(rate: f64) -> String {
    format!("{:.2}%", rate * 100.0)
}

// ---------------------------------------------------------------------------
// Face verification suite
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct FaceRow {
    label: FaceLabel,
    similarity: f64,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum FaceLabel {
    Genuine,
    Impostor,
}

fn compute_eer(genuines_sorted: &[f64], impostors_sorted: &[f64]) -> (f64, f64) {
    let mut thresholds: Vec<f64> =
        Vec::with_capacity(genuines_sorted.len() + impostors_sorted.len() + 2);
    thresholds.extend_from_slice(genuines_sorted);
    thresholds.extend_from_slice(impostors_sorted);
    thresholds.sort_by(f64::total_cmp);
    thresholds.dedup_by(|a, b| a.total_cmp(b).is_eq());

    if let (Some(&min_v), Some(&max_v)) = (thresholds.first(), thresholds.last()) {
        thresholds.push(max_v + 1e-6);
        thresholds.insert(0, min_v - 1e-6);
    }

    let n_gen = genuines_sorted.len() as f64;
    let n_imp = impostors_sorted.len() as f64;

    let mut prev: Option<(f64, f64, f64)> = None;
    let mut best = (1.0_f64, 0.0_f64, f64::INFINITY);

    for t in thresholds {
        let fmr = count_ge(impostors_sorted, t) as f64 / n_imp;
        let fnmr = count_lt(genuines_sorted, t) as f64 / n_gen;
        let diff = (fmr - fnmr).abs();
        if diff < best.2 {
            best = ((fmr + fnmr) * 0.5, t, diff);
        }
        if diff <= 1e-12 {
            return (fmr, t);
        }
        if let Some((pt, pfmr, pfnmr)) = prev
            && pfmr > pfnmr
            && fnmr > fmr
        {
            let d0 = pfmr - pfnmr;
            let d1 = fnmr - fmr;
            let alpha = d0 / (d0 + d1);
            let eer = pfmr + alpha * (fmr - pfmr);
            let eer_t = pt + alpha * (t - pt);
            return (eer, eer_t);
        }
        prev = Some((t, fmr, fnmr));
    }

    (best.0, best.1)
}

fn extract_group_value(value: &serde_json::Value, field: &str) -> Option<String> {
    if let Some(s) = value
        .get(field)
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(s.to_owned());
    }
    value
        .get("metadata")
        .and_then(|m| m.get(field))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn disparity_ratio(rates: &[f64]) -> Option<f64> {
    if rates.len() < 2 {
        return None;
    }
    let min_r = rates.iter().copied().fold(f64::INFINITY, f64::min);
    let max_r = rates.iter().copied().fold(0.0_f64, f64::max);
    if max_r <= 0.0 {
        None
    } else if min_r <= 0.0 {
        Some(f64::INFINITY)
    } else {
        Some(max_r / min_r)
    }
}

struct BiasRow {
    group: String,
    n_pos: usize,
    n_neg: usize,
    rate_a: Option<f64>,
    rate_b: Option<f64>,
}

fn render_bias_section(
    group_field: &str,
    threshold: f64,
    metric_a_name: &str,
    metric_b_name: &str,
    rows: &[BiasRow],
) -> String {
    let mut out = String::new();
    let _ = writeln!(out);
    let _ = writeln!(out, "## Demographic Bias Breakdown");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "Grouped by `{group_field}` at threshold `{threshold:.4}` (T4.4 blocker threshold: disparity > 2.0x)."
    );
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "| Group | Positive/Genuine | Negative/Attack | {metric_a_name} | {metric_b_name} |"
    );
    let _ = writeln!(out, "| --- | --- | --- | --- | --- |");

    let mut rates_a = Vec::new();
    let mut rates_b = Vec::new();
    for row in rows {
        let a_str = row.rate_a.map_or_else(|| "n/a".to_owned(), format_pct);
        let b_str = row.rate_b.map_or_else(|| "n/a".to_owned(), format_pct);
        if let Some(v) = row.rate_a {
            rates_a.push(v);
        }
        if let Some(v) = row.rate_b {
            rates_b.push(v);
        }
        let _ = writeln!(
            out,
            "| `{}` | {} | {} | {a_str} | {b_str} |",
            row.group, row.n_pos, row.n_neg
        );
    }

    let ratio_a = disparity_ratio(&rates_a);
    let ratio_b = disparity_ratio(&rates_b);
    let max_ratio = [ratio_a, ratio_b]
        .into_iter()
        .flatten()
        .fold(0.0_f64, f64::max);

    let _ = writeln!(out);
    if let Some(r) = ratio_a {
        if r.is_infinite() {
            let _ = writeln!(
                out,
                "- {metric_a_name} max/min disparity ratio: **inf (>2.0x; at least one group has 0.00%)**"
            );
        } else {
            let _ = writeln!(
                out,
                "- {metric_a_name} max/min disparity ratio: **{r:.2}x**"
            );
        }
    }
    if let Some(r) = ratio_b {
        if r.is_infinite() {
            let _ = writeln!(
                out,
                "- {metric_b_name} max/min disparity ratio: **inf (>2.0x; at least one group has 0.00%)**"
            );
        } else {
            let _ = writeln!(
                out,
                "- {metric_b_name} max/min disparity ratio: **{r:.2}x**"
            );
        }
    }
    if max_ratio > 2.0 {
        let _ = writeln!(out, "- Bias check status: **BLOCKER (>2.0x disparity)**");
    } else if ratio_a.is_some() || ratio_b.is_some() {
        let _ = writeln!(out, "- Bias check status: **PASS (<=2.0x disparity)**");
    } else {
        let _ = writeln!(
            out,
            "- Bias check status: **INSUFFICIENT DATA** (need >=2 groups with non-zero error rates)"
        );
    }
    out
}

fn evaluate_face_file(path: &Path, group_field: Option<&str>) -> anyhow::Result<(String, String)> {
    let mut reader = open_hashing_lines(path)?;
    let mut genuines = Vec::new();
    let mut impostors = Vec::new();
    let mut by_group: BTreeMap<String, (Vec<f64>, Vec<f64>)> = BTreeMap::new();
    let mut line_buf = String::new();
    let mut line_no = 0_usize;

    loop {
        line_buf.clear();
        if reader.read_line(&mut line_buf)? == 0 {
            break;
        }
        line_no += 1;
        let trimmed = line_buf.trim();
        if trimmed.is_empty() {
            continue;
        }
        let raw_val: serde_json::Value = serde_json::from_str(trimmed)
            .with_context(|| format!("parse face JSONL line {line_no}"))?;
        let row: FaceRow = serde_json::from_value(raw_val.clone())
            .with_context(|| format!("parse face JSONL line {line_no}"))?;
        let sim = parse_finite_f64(row.similarity, "similarity", line_no)?;
        let group = group_field.and_then(|field| extract_group_value(&raw_val, field));
        match row.label {
            FaceLabel::Genuine => {
                genuines.push(sim);
                if let Some(g) = group {
                    by_group.entry(g).or_default().0.push(sim);
                }
            }
            FaceLabel::Impostor => {
                impostors.push(sim);
                if let Some(g) = group {
                    by_group.entry(g).or_default().1.push(sim);
                }
            }
        }
    }

    let sha256 = finish_reader_sha256(reader);
    if genuines.is_empty() || impostors.is_empty() {
        bail!(
            "face dataset requires at least 1 genuine and 1 impostor pair (got {} genuine, {} impostor)",
            genuines.len(),
            impostors.len()
        );
    }

    let mut report = render_face_metrics(&mut genuines, &mut impostors);
    if let Some(field) = group_field
        && !by_group.is_empty()
    {
        let (_eer, eer_thr) = compute_eer(&genuines, &impostors);
        let rows: Vec<_> = by_group
            .iter()
            .map(|(group, (g_scores, i_scores))| {
                let fnmr = if g_scores.is_empty() {
                    None
                } else {
                    Some(
                        g_scores.iter().filter(|&&s| s < eer_thr).count() as f64
                            / g_scores.len() as f64,
                    )
                };
                let fmr = if i_scores.is_empty() {
                    None
                } else {
                    Some(
                        i_scores.iter().filter(|&&s| s >= eer_thr).count() as f64
                            / i_scores.len() as f64,
                    )
                };
                BiasRow {
                    group: group.clone(),
                    n_pos: g_scores.len(),
                    n_neg: i_scores.len(),
                    rate_a: fmr,
                    rate_b: fnmr,
                }
            })
            .collect();
        report.push_str(&render_bias_section(field, eer_thr, "FMR", "FNMR", &rows));
    }

    Ok((sha256, report))
}

fn render_face_metrics(genuines: &mut [f64], impostors: &mut [f64]) -> String {
    genuines.sort_by(f64::total_cmp);
    impostors.sort_by(f64::total_cmp);

    let (eer, eer_thr) = compute_eer(genuines, impostors);
    let auc = roc_auc_binary(genuines, impostors).unwrap_or(0.0);
    let n_gen = genuines.len() as f64;
    let n_imp = impostors.len() as f64;

    let mut out = String::new();
    let _ = writeln!(out, "## Face Verification Metrics");
    let _ = writeln!(out);
    let _ = writeln!(out, "| Metric | Value |");
    let _ = writeln!(out, "| --- | --- |");
    let _ = writeln!(out, "| Genuine pairs | {} |", genuines.len());
    let _ = writeln!(out, "| Impostor pairs | {} |", impostors.len());
    let _ = writeln!(out, "| EER | {} |", format_pct(eer));
    let _ = writeln!(out, "| EER threshold | {eer_thr:.4} |");
    let _ = writeln!(out, "| ROC AUC | {auc:.6} |");
    let _ = writeln!(out);

    let _ = writeln!(out, "### DET Threshold Sweep");
    let _ = writeln!(out);
    let _ = writeln!(out, "| Threshold | FMR | FNMR | TAR |");
    let _ = writeln!(out, "| --- | --- | --- | --- |");
    for t in [
        0.10, 0.20, 0.30, 0.35, 0.40, 0.45, 0.50, 0.60, 0.70, 0.80, 0.90,
    ] {
        let fmr = count_ge(impostors, t) as f64 / n_imp;
        let fnmr = count_lt(genuines, t) as f64 / n_gen;
        let tar = 1.0 - fnmr;
        let _ = writeln!(
            out,
            "| {t:.2} | {} | {} | {} |",
            format_pct(fmr),
            format_pct(fnmr),
            format_pct(tar)
        );
    }
    out
}

// ---------------------------------------------------------------------------
// PAD / Passive liveness suite
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct PadRow {
    label: PadLabel,
    p_real: f64,
    #[serde(default)]
    attack_type: Option<String>,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum PadLabel {
    Bonafide,
    Attack,
}

fn evaluate_pad_file(path: &Path, group_field: Option<&str>) -> anyhow::Result<(String, String)> {
    let mut reader = open_hashing_lines(path)?;
    let mut bonafide = Vec::new();
    let mut attacks = Vec::new();
    let mut by_attack_type: BTreeMap<String, Vec<f64>> = BTreeMap::new();
    let mut by_group: BTreeMap<String, (Vec<f64>, Vec<f64>)> = BTreeMap::new();
    let mut line_buf = String::new();
    let mut line_no = 0_usize;

    loop {
        line_buf.clear();
        if reader.read_line(&mut line_buf)? == 0 {
            break;
        }
        line_no += 1;
        let trimmed = line_buf.trim();
        if trimmed.is_empty() {
            continue;
        }
        let raw_val: serde_json::Value = serde_json::from_str(trimmed)
            .with_context(|| format!("parse pad JSONL line {line_no}"))?;
        let row: PadRow = serde_json::from_value(raw_val.clone())
            .with_context(|| format!("parse pad JSONL line {line_no}"))?;
        let p_real = parse_finite_f64(row.p_real, "p_real", line_no)?;
        let group = group_field.and_then(|field| extract_group_value(&raw_val, field));
        match row.label {
            PadLabel::Bonafide => {
                bonafide.push(p_real);
                if let Some(g) = group {
                    by_group.entry(g).or_default().0.push(p_real);
                }
            }
            PadLabel::Attack => {
                attacks.push(p_real);
                if let Some(kind) = row.attack_type {
                    by_attack_type.entry(kind).or_default().push(p_real);
                }
                if let Some(g) = group {
                    by_group.entry(g).or_default().1.push(p_real);
                }
            }
        }
    }

    let sha256 = finish_reader_sha256(reader);
    if bonafide.is_empty() || attacks.is_empty() {
        bail!(
            "pad dataset requires at least 1 bonafide and 1 attack sample (got {} bonafide, {} attack)",
            bonafide.len(),
            attacks.len()
        );
    }

    let mut report = render_pad_metrics(&mut bonafide, &mut attacks, &by_attack_type);
    if let Some(field) = group_field
        && !by_group.is_empty()
    {
        let best_t = find_best_acer_threshold(&bonafide, &attacks);
        let rows: Vec<_> = by_group
            .iter()
            .map(|(group, (bf_scores, att_scores))| {
                let bpcer = if bf_scores.is_empty() {
                    None
                } else {
                    Some(
                        bf_scores.iter().filter(|&&s| s < best_t).count() as f64
                            / bf_scores.len() as f64,
                    )
                };
                let apcer = if att_scores.is_empty() {
                    None
                } else {
                    Some(
                        att_scores.iter().filter(|&&s| s >= best_t).count() as f64
                            / att_scores.len() as f64,
                    )
                };
                BiasRow {
                    group: group.clone(),
                    n_pos: bf_scores.len(),
                    n_neg: att_scores.len(),
                    rate_a: apcer,
                    rate_b: bpcer,
                }
            })
            .collect();
        report.push_str(&render_bias_section(field, best_t, "APCER", "BPCER", &rows));
    }

    Ok((sha256, report))
}

fn find_best_acer_threshold(bonafide_sorted: &[f64], attacks_sorted: &[f64]) -> f64 {
    let n_bf = bonafide_sorted.len() as f64;
    let n_att = attacks_sorted.len() as f64;
    let sweep = [0.10, 0.20, 0.30, 0.40, 0.50, 0.60, 0.70, 0.80, 0.90];
    let mut candidates: Vec<f64> = sweep.to_vec();
    candidates.extend_from_slice(bonafide_sorted);
    candidates.extend_from_slice(attacks_sorted);
    candidates.sort_by(f64::total_cmp);
    candidates.dedup_by(|a, b| a.total_cmp(b).is_eq());

    let mut best_t = 0.5_f64;
    let mut best_acer = f64::INFINITY;
    for t in candidates {
        let apcer = count_ge(attacks_sorted, t) as f64 / n_att;
        let bpcer = count_lt(bonafide_sorted, t) as f64 / n_bf;
        let acer = (apcer + bpcer) * 0.5;
        if acer < best_acer {
            best_t = t;
            best_acer = acer;
        }
    }
    best_t
}

fn render_pad_metrics(
    bonafide: &mut [f64],
    attacks: &mut [f64],
    by_attack_type: &BTreeMap<String, Vec<f64>>,
) -> String {
    bonafide.sort_by(f64::total_cmp);
    attacks.sort_by(f64::total_cmp);

    let n_bf = bonafide.len() as f64;
    let n_att = attacks.len() as f64;
    let sweep = [0.10, 0.20, 0.30, 0.40, 0.50, 0.60, 0.70, 0.80, 0.90];

    let mut candidates: Vec<f64> = sweep.to_vec();
    candidates.extend_from_slice(bonafide);
    candidates.extend_from_slice(attacks);
    candidates.sort_by(f64::total_cmp);
    candidates.dedup_by(|a, b| a.total_cmp(b).is_eq());

    let mut best_t = 0.5_f64;
    let mut best_apcer = 1.0_f64;
    let mut best_bpcer = 1.0_f64;
    let mut best_acer = 1.0_f64;

    for t in candidates {
        let apcer = count_ge(attacks, t) as f64 / n_att;
        let bpcer = count_lt(bonafide, t) as f64 / n_bf;
        let acer = (apcer + bpcer) * 0.5;
        if acer < best_acer {
            best_t = t;
            best_apcer = apcer;
            best_bpcer = bpcer;
            best_acer = acer;
        }
    }

    let mut out = String::new();
    let _ = writeln!(out, "## PAD / Passive Liveness Metrics");
    let _ = writeln!(out);
    let _ = writeln!(out, "| Metric | Value |");
    let _ = writeln!(out, "| --- | --- |");
    let _ = writeln!(out, "| Bonafide samples | {} |", bonafide.len());
    let _ = writeln!(out, "| Attack samples | {} |", attacks.len());
    let _ = writeln!(out, "| Best ACER threshold | {best_t:.4} |");
    let _ = writeln!(
        out,
        "| APCER at best threshold | {} |",
        format_pct(best_apcer)
    );
    let _ = writeln!(
        out,
        "| BPCER at best threshold | {} |",
        format_pct(best_bpcer)
    );
    let _ = writeln!(out, "| Best ACER | {} |", format_pct(best_acer));
    let _ = writeln!(out);

    let _ = writeln!(out, "### Threshold Sweep");
    let _ = writeln!(out);
    let _ = writeln!(out, "| Threshold | APCER | BPCER | ACER |");
    let _ = writeln!(out, "| --- | --- | --- | --- |");
    for t in sweep {
        let apcer = count_ge(attacks, t) as f64 / n_att;
        let bpcer = count_lt(bonafide, t) as f64 / n_bf;
        let acer = (apcer + bpcer) * 0.5;
        let _ = writeln!(
            out,
            "| {t:.2} | {} | {} | {} |",
            format_pct(apcer),
            format_pct(bpcer),
            format_pct(acer)
        );
    }

    if !by_attack_type.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "### Per-Attack APCER at Threshold {best_t:.4}");
        let _ = writeln!(out);
        let _ = writeln!(out, "| Attack Type | Samples | APCER |");
        let _ = writeln!(out, "| --- | --- | --- |");
        for (kind, scores) in by_attack_type {
            let false_accepts = scores.iter().filter(|&&s| s >= best_t).count();
            let rate = false_accepts as f64 / scores.len() as f64;
            let _ = writeln!(
                out,
                "| `{kind}` | {} | {} |",
                scores.len(),
                format_pct(rate)
            );
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Document forgery / recapture suite
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct ForgeryRow {
    label: String,
    #[serde(default)]
    predicted_class: Option<String>,
    score: f64,
}

#[derive(Default)]
struct ClassCounts {
    tp: usize,
    fp: usize,
    fn_count: usize,
}

fn is_genuine_label(label: &str) -> bool {
    matches!(label.to_ascii_lowercase().as_str(), "genuine" | "bonafide")
}

fn evaluate_forgery_file(path: &Path) -> anyhow::Result<(String, String)> {
    let mut reader = open_hashing_lines(path)?;
    let mut rows = Vec::new();
    let mut line_buf = String::new();
    let mut line_no = 0_usize;

    loop {
        line_buf.clear();
        if reader.read_line(&mut line_buf)? == 0 {
            break;
        }
        line_no += 1;
        let trimmed = line_buf.trim();
        if trimmed.is_empty() {
            continue;
        }
        let row: ForgeryRow = serde_json::from_str(trimmed)
            .with_context(|| format!("parse forgery JSONL line {line_no}"))?;
        let score = parse_finite_f64(row.score, "score", line_no)?;
        let predicted = row.predicted_class.unwrap_or_else(|| {
            if score >= 0.5 {
                "forgery".to_owned()
            } else {
                "genuine".to_owned()
            }
        });
        rows.push((row.label, predicted, score));
    }

    let sha256 = finish_reader_sha256(reader);
    if rows.is_empty() {
        bail!("forgery dataset is empty");
    }

    Ok((sha256, render_forgery_metrics(&rows)))
}

fn render_forgery_metrics(rows: &[(String, String, f64)]) -> String {
    let mut classes: BTreeSet<&str> = BTreeSet::new();
    let mut counts: BTreeMap<&str, ClassCounts> = BTreeMap::new();
    let mut pos_scores = Vec::new();
    let mut neg_scores = Vec::new();

    for (label, pred, score) in rows {
        classes.insert(label.as_str());
        classes.insert(pred.as_str());
        if label == pred {
            counts.entry(label.as_str()).or_default().tp += 1;
        } else {
            counts.entry(label.as_str()).or_default().fn_count += 1;
            counts.entry(pred.as_str()).or_default().fp += 1;
        }
        if is_genuine_label(label) {
            neg_scores.push(*score);
        } else {
            pos_scores.push(*score);
        }
    }

    let auc_display = roc_auc_binary(&pos_scores, &neg_scores)
        .map_or_else(|| "N/A".to_owned(), |v| format!("{v:.6}"));

    let mut out = String::new();
    let _ = writeln!(out, "## Document Forgery & Recapture Metrics");
    let _ = writeln!(out);
    let _ = writeln!(out, "| Metric | Value |");
    let _ = writeln!(out, "| --- | --- |");
    let _ = writeln!(out, "| Total samples | {} |", rows.len());
    let _ = writeln!(
        out,
        "| Overall ROC AUC (attack vs genuine) | {auc_display} |"
    );
    let _ = writeln!(out);

    let _ = writeln!(out, "### Per-Class Precision / Recall / F1");
    let _ = writeln!(out);
    let _ = writeln!(out, "| Class | TP | FP | FN | Precision | Recall | F1 |");
    let _ = writeln!(out, "| --- | --- | --- | --- | --- | --- | --- |");
    for class in classes {
        let c = counts.get(class).unwrap_or(&ClassCounts {
            tp: 0,
            fp: 0,
            fn_count: 0,
        });
        let precision = if c.tp + c.fp == 0 {
            0.0
        } else {
            c.tp as f64 / (c.tp + c.fp) as f64
        };
        let recall = if c.tp + c.fn_count == 0 {
            0.0
        } else {
            c.tp as f64 / (c.tp + c.fn_count) as f64
        };
        let f1 = if precision + recall == 0.0 {
            0.0
        } else {
            2.0 * precision * recall / (precision + recall)
        };
        let _ = writeln!(
            out,
            "| `{class}` | {} | {} | {} | {} | {} | {} |",
            c.tp,
            c.fp,
            c.fn_count,
            format_pct(precision),
            format_pct(recall),
            format_pct(f1)
        );
    }
    out
}

// ---------------------------------------------------------------------------
// OCR suite
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct OcrRow {
    predicted: BTreeMap<String, String>,
    ground_truth: BTreeMap<String, String>,
}

#[derive(Default)]
struct OcrFieldStats {
    edits: usize,
    ref_chars: usize,
    exact_matches: usize,
    samples: usize,
}

/// Compute Unicode scalar Levenshtein edit distance between two strings.
pub(crate) fn levenshtein(a: &str, b: &str) -> usize {
    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();
    if a_chars.is_empty() {
        return b_chars.len();
    }
    if b_chars.is_empty() {
        return a_chars.len();
    }

    let mut prev: Vec<usize> = (0..=b_chars.len()).collect();
    let mut curr: Vec<usize> = vec![0; b_chars.len() + 1];

    for (i, &ac) in a_chars.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &bc) in b_chars.iter().enumerate() {
            let cost = usize::from(ac != bc);
            let del = prev[j + 1] + 1;
            let ins = curr[j] + 1;
            let sub = prev[j] + cost;
            curr[j + 1] = del.min(ins).min(sub);
        }
        std::mem::swap(&mut prev, &mut curr);
    }

    prev[b_chars.len()]
}

fn evaluate_ocr_file(path: &Path) -> anyhow::Result<(String, String)> {
    let mut reader = open_hashing_lines(path)?;
    let mut field_stats: BTreeMap<String, OcrFieldStats> = BTreeMap::new();
    let mut total_edits = 0_usize;
    let mut total_chars = 0_usize;
    let mut doc_count = 0_usize;
    let mut line_buf = String::new();
    let mut line_no = 0_usize;

    loop {
        line_buf.clear();
        if reader.read_line(&mut line_buf)? == 0 {
            break;
        }
        line_no += 1;
        let trimmed = line_buf.trim();
        if trimmed.is_empty() {
            continue;
        }
        let row: OcrRow = serde_json::from_str(trimmed)
            .with_context(|| format!("parse ocr JSONL line {line_no}"))?;
        doc_count += 1;

        for (field, gt) in &row.ground_truth {
            let pred = row.predicted.get(field).map_or("", String::as_str);
            let dist = levenshtein(pred, gt);
            let chars = gt.chars().count();
            total_edits += dist;
            total_chars += chars;

            let entry = field_stats.entry(field.clone()).or_default();
            entry.edits += dist;
            entry.ref_chars += chars;
            entry.samples += 1;
            if pred == gt {
                entry.exact_matches += 1;
            }
        }
    }

    let sha256 = finish_reader_sha256(reader);
    if doc_count == 0 {
        bail!("ocr dataset is empty");
    }

    Ok((
        sha256,
        render_ocr_metrics(doc_count, total_edits, total_chars, &field_stats),
    ))
}

fn render_ocr_metrics(
    doc_count: usize,
    total_edits: usize,
    total_chars: usize,
    field_stats: &BTreeMap<String, OcrFieldStats>,
) -> String {
    let overall_cer = if total_chars == 0 {
        0.0
    } else {
        total_edits as f64 / total_chars as f64
    };

    let mut out = String::new();
    let _ = writeln!(out, "## OCR Metrics");
    let _ = writeln!(out);
    let _ = writeln!(out, "| Metric | Value |");
    let _ = writeln!(out, "| --- | --- |");
    let _ = writeln!(out, "| Documents evaluated | {doc_count} |");
    let _ = writeln!(out, "| Total edit distance | {total_edits} |");
    let _ = writeln!(out, "| Total ground-truth characters | {total_chars} |");
    let _ = writeln!(out, "| Overall CER | {} |", format_pct(overall_cer));
    let _ = writeln!(out);

    let _ = writeln!(out, "### Per-Field CER & Exact-Match Accuracy");
    let _ = writeln!(out);
    let _ = writeln!(out, "| Field | Samples | CER | Exact Match |");
    let _ = writeln!(out, "| --- | --- | --- | --- |");
    for (field, stats) in field_stats {
        let cer = if stats.ref_chars == 0 {
            0.0
        } else {
            stats.edits as f64 / stats.ref_chars as f64
        };
        let exact = if stats.samples == 0 {
            0.0
        } else {
            stats.exact_matches as f64 / stats.samples as f64
        };
        let _ = writeln!(
            out,
            "| `{field}` | {} | {} | {} |",
            stats.samples,
            format_pct(cer),
            format_pct(exact)
        );
    }
    out
}

// ---------------------------------------------------------------------------
// End-to-end decision suite
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum E2eOutcome {
    Approved,
    ManualReview,
    Rejected,
}

impl E2eOutcome {
    const ALL: [Self; 3] = [Self::Approved, Self::ManualReview, Self::Rejected];

    const fn idx(self) -> usize {
        match self {
            Self::Approved => 0,
            Self::ManualReview => 1,
            Self::Rejected => 2,
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::ManualReview => "manual_review",
            Self::Rejected => "rejected",
        }
    }
}

#[derive(Deserialize)]
struct E2eRow {
    expected: E2eOutcome,
    actual: E2eOutcome,
    #[serde(default)]
    latency_ms: Option<u64>,
}

fn nearest_rank_percentile(sorted: &[u64], pct: usize) -> Option<u64> {
    if sorted.is_empty() {
        return None;
    }
    let idx = (pct * sorted.len())
        .div_ceil(100)
        .saturating_sub(1)
        .min(sorted.len() - 1);
    Some(sorted[idx])
}

fn evaluate_e2e_file(path: &Path) -> anyhow::Result<(String, String)> {
    let mut reader = open_hashing_lines(path)?;
    let mut matrix = [[0_u64; 3]; 3];
    let mut latencies = Vec::new();
    let mut total = 0_u64;
    let mut line_buf = String::new();
    let mut line_no = 0_usize;

    loop {
        line_buf.clear();
        if reader.read_line(&mut line_buf)? == 0 {
            break;
        }
        line_no += 1;
        let trimmed = line_buf.trim();
        if trimmed.is_empty() {
            continue;
        }
        let row: E2eRow = serde_json::from_str(trimmed)
            .with_context(|| format!("parse e2e JSONL line {line_no}"))?;
        matrix[row.expected.idx()][row.actual.idx()] += 1;
        if let Some(ms) = row.latency_ms {
            latencies.push(ms);
        }
        total += 1;
    }

    let sha256 = finish_reader_sha256(reader);
    if total == 0 {
        bail!("e2e dataset is empty");
    }

    latencies.sort_unstable();
    Ok((sha256, render_e2e_metrics(total, &matrix, &latencies)))
}

fn render_e2e_metrics(total: u64, matrix: &[[u64; 3]; 3], sorted_latencies: &[u64]) -> String {
    let correct = matrix[0][0] + matrix[1][1] + matrix[2][2];
    let accuracy = correct as f64 / total as f64;
    let expected_rejected: u64 = matrix[2].iter().sum();
    let far_display = if expected_rejected == 0 {
        "N/A (0 expected rejected)".to_owned()
    } else {
        format_pct(matrix[2][0] as f64 / expected_rejected as f64)
    };

    let mut out = String::new();
    let _ = writeln!(out, "## End-to-End Decision Metrics");
    let _ = writeln!(out);
    let _ = writeln!(out, "| Metric | Value |");
    let _ = writeln!(out, "| --- | --- |");
    let _ = writeln!(out, "| Total sessions | {total} |");
    let _ = writeln!(out, "| Overall accuracy | {} |", format_pct(accuracy));
    let _ = writeln!(
        out,
        "| False-accept rate (expected rejected -> approved) | {far_display} |"
    );
    if let (Some(p50), Some(p95)) = (
        nearest_rank_percentile(sorted_latencies, 50),
        nearest_rank_percentile(sorted_latencies, 95),
    ) {
        let _ = writeln!(out, "| Latency p50 | {p50} ms |");
        let _ = writeln!(out, "| Latency p95 | {p95} ms |");
    }
    let _ = writeln!(out);

    let _ = writeln!(out, "### 3x3 Confusion Matrix");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "| Expected \\ Actual | `approved` | `manual_review` | `rejected` |"
    );
    let _ = writeln!(out, "| --- | --- | --- | --- |");
    for exp in E2eOutcome::ALL {
        let row = matrix[exp.idx()];
        let _ = writeln!(
            out,
            "| `{}` | {} | {} | {} |",
            exp.as_str(),
            row[0],
            row[1],
            row[2]
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_path(name: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        std::env::temp_dir().join(format!("ekyc_eval_{name}_{nanos}"))
    }

    #[test]
    fn levenshtein_computes_exact_unicode_distance() {
        assert_eq!(levenshtein("", ""), 0);
        assert_eq!(levenshtein("BUDI", "BUDI"), 0);
        assert_eq!(levenshtein("BUDI", "BVD1"), 2);
        assert_eq!(levenshtein("kitten", "sitting"), 3);
        assert_eq!(levenshtein("cafe\u{0301}", "cafe"), 1);
    }

    #[test]
    fn roc_auc_exact_cases() {
        assert_eq!(roc_auc_binary(&[0.9, 0.8], &[0.2, 0.1]), Some(1.0));
        assert_eq!(roc_auc_binary(&[0.5], &[0.5]), Some(0.5));
        assert_eq!(roc_auc_binary(&[0.1], &[0.9]), Some(0.0));
        assert_eq!(roc_auc_binary(&[], &[0.1]), None);
    }

    #[test]
    fn face_suite_metrics_and_synthetic_banner() {
        let dataset = temp_path("face.jsonl");
        let report = temp_path("face_report.md");
        let content = concat!(
            r#"{"label":"genuine","similarity":0.90}"#,
            "\n",
            r#"{"label":"genuine","similarity":0.80}"#,
            "\n",
            r#"{"label":"genuine","similarity":0.60}"#,
            "\n",
            r#"{"label":"impostor","similarity":0.20}"#,
            "\n",
            r#"{"label":"impostor","similarity":0.40}"#,
            "\n",
            r#"{"label":"impostor","similarity":0.50}"#,
            "\n",
        );
        fs::write(&dataset, content).expect("write dataset");
        let expected_sha = hex::encode(Sha256::digest(content.as_bytes()));

        let actual_sha = run_eval(
            EvalSuite::Face,
            &dataset,
            &report,
            Path::new("/nonexistent/manifest.toml"),
            true,
        )
        .expect("run face eval");
        assert_eq!(actual_sha, expected_sha);

        let md = fs::read_to_string(&report).expect("read report");
        assert!(md.contains("[SYNTHETIC / DRY-RUN — NOT REAL EVALUATION DATA]"));
        assert!(md.contains(&expected_sha));
        assert!(md.contains("| EER | 0.00% |"));
        assert!(md.contains("| ROC AUC | 1.000000 |"));
        assert!(md.contains("### DET Threshold Sweep"));

        let _ = fs::remove_file(dataset);
        let _ = fs::remove_file(report);
    }

    #[test]
    fn pad_suite_computes_apcer_bpcer_acer() {
        let dataset = temp_path("pad.jsonl");
        let report = temp_path("pad_report.md");
        let content = concat!(
            r#"{"label":"bonafide","p_real":0.90}"#,
            "\n",
            r#"{"label":"bonafide","p_real":0.40}"#,
            "\n",
            r#"{"label":"attack","p_real":0.60,"attack_type":"print"}"#,
            "\n",
            r#"{"label":"attack","p_real":0.10,"attack_type":"replay"}"#,
            "\n",
        );
        fs::write(&dataset, content).expect("write dataset");

        run_eval(
            EvalSuite::Pad,
            &dataset,
            &report,
            Path::new("/nonexistent/manifest.toml"),
            false,
        )
        .expect("run pad eval");

        let md = fs::read_to_string(&report).expect("read report");
        assert!(!md.contains("[SYNTHETIC / DRY-RUN"));
        // At threshold 0.50: APCER = 1/2 = 50.00%, BPCER = 1/2 = 50.00%, ACER = 50.00%
        assert!(md.contains("| 0.50 | 50.00% | 50.00% | 50.00% |"));
        // At threshold 0.70: APCER = 0/2 = 0.00%, BPCER = 1/2 = 50.00%, ACER = 25.00%
        assert!(md.contains("| 0.70 | 0.00% | 50.00% | 25.00% |"));
        assert!(md.contains("| Best ACER | 25.00% |"));

        let _ = fs::remove_file(dataset);
        let _ = fs::remove_file(report);
    }

    #[test]
    fn forgery_suite_computes_per_class_f1_and_auc() {
        let dataset = temp_path("forgery.jsonl");
        let report = temp_path("forgery_report.md");
        let content = concat!(
            r#"{"label":"genuine","predicted_class":"genuine","score":0.10}"#,
            "\n",
            r#"{"label":"genuine","predicted_class":"splice","score":0.55}"#,
            "\n",
            r#"{"label":"splice","predicted_class":"splice","score":0.90}"#,
            "\n",
            r#"{"label":"recapture","predicted_class":"recapture","score":0.85}"#,
            "\n",
        );
        fs::write(&dataset, content).expect("write dataset");

        run_eval(
            EvalSuite::Forgery,
            &dataset,
            &report,
            Path::new("/nonexistent/manifest.toml"),
            false,
        )
        .expect("run forgery eval");

        let md = fs::read_to_string(&report).expect("read report");
        assert!(md.contains("| Overall ROC AUC (attack vs genuine) | 1.000000 |"));
        // genuine: TP=1, FP=0, FN=1 => P=100%, R=50%, F1=66.67%
        assert!(md.contains("| `genuine` | 1 | 0 | 1 | 100.00% | 50.00% | 66.67% |"));
        // recapture: TP=1, FP=0, FN=0 => P=100%, R=100%, F1=100%
        assert!(md.contains("| `recapture` | 1 | 0 | 0 | 100.00% | 100.00% | 100.00% |"));
        // splice: TP=1, FP=1, FN=0 => P=50%, R=100%, F1=66.67%
        assert!(md.contains("| `splice` | 1 | 1 | 0 | 50.00% | 100.00% | 66.67% |"));

        let _ = fs::remove_file(dataset);
        let _ = fs::remove_file(report);
    }

    #[test]
    fn ocr_suite_computes_cer_and_exact_match() {
        let dataset = temp_path("ocr.jsonl");
        let report = temp_path("ocr_report.md");
        let content = concat!(
            r#"{"predicted":{"nik":"3171","nama":"BUDI"},"ground_truth":{"nik":"3171","nama":"BUDI"}}"#,
            "\n",
            r#"{"predicted":{"nik":"3172","nama":"ANDY"},"ground_truth":{"nik":"3171","nama":"ANDI"}}"#,
            "\n",
        );
        fs::write(&dataset, content).expect("write dataset");

        run_eval(
            EvalSuite::Ocr,
            &dataset,
            &report,
            Path::new("/nonexistent/manifest.toml"),
            false,
        )
        .expect("run ocr eval");

        let md = fs::read_to_string(&report).expect("read report");
        // Total edits = 2, total chars = 16 => CER = 12.50%
        assert!(md.contains("| Total edit distance | 2 |"));
        assert!(md.contains("| Total ground-truth characters | 16 |"));
        assert!(md.contains("| Overall CER | 12.50% |"));
        assert!(md.contains("| `nik` | 2 | 12.50% | 50.00% |"));
        assert!(md.contains("| `nama` | 2 | 12.50% | 50.00% |"));

        let _ = fs::remove_file(dataset);
        let _ = fs::remove_file(report);
    }

    #[test]
    fn e2e_suite_computes_confusion_matrix_far_and_latency() {
        let dataset = temp_path("e2e.jsonl");
        let report = temp_path("e2e_report.md");
        let content = concat!(
            r#"{"expected":"approved","actual":"approved","latency_ms":100}"#,
            "\n",
            r#"{"expected":"approved","actual":"manual_review","latency_ms":200}"#,
            "\n",
            r#"{"expected":"manual_review","actual":"manual_review","latency_ms":300}"#,
            "\n",
            r#"{"expected":"rejected","actual":"approved","latency_ms":400}"#,
            "\n",
            r#"{"expected":"rejected","actual":"rejected","latency_ms":500}"#,
            "\n",
        );
        fs::write(&dataset, content).expect("write dataset");

        run_eval(
            EvalSuite::E2e,
            &dataset,
            &report,
            Path::new("/nonexistent/manifest.toml"),
            false,
        )
        .expect("run e2e eval");

        let md = fs::read_to_string(&report).expect("read report");
        // Accuracy = 3/5 = 60.00%, FAR = 1/2 = 50.00%, p50 = 300ms, p95 = 500ms
        assert!(md.contains("| Overall accuracy | 60.00% |"));
        assert!(md.contains("| False-accept rate (expected rejected -> approved) | 50.00% |"));
        assert!(md.contains("| Latency p50 | 300 ms |"));
        assert!(md.contains("| Latency p95 | 500 ms |"));
        assert!(md.contains("| `approved` | 1 | 1 | 0 |"));
        assert!(md.contains("| `manual_review` | 0 | 1 | 0 |"));
        assert!(md.contains("| `rejected` | 1 | 0 | 1 |"));

        let _ = fs::remove_file(dataset);
        let _ = fs::remove_file(report);
    }

    #[test]
    fn loads_manifest_summary_when_present() {
        let dataset = temp_path("face_manifest.jsonl");
        let report = temp_path("face_manifest_report.md");
        let manifest = temp_path("manifest.toml");
        fs::write(
            &dataset,
            "{\"label\":\"genuine\",\"similarity\":0.9}\n{\"label\":\"impostor\",\"similarity\":0.1}\n",
        )
        .expect("write dataset");
        fs::write(
            &manifest,
            "[[model]]\nname = \"face_recognition_sface\"\nversion = \"2021dec\"\nsha256 = \"0ba9fbfa01b5270c\"\ncommercial_ok = true\n",
        )
        .expect("write manifest");

        run_eval(EvalSuite::Face, &dataset, &report, &manifest, false).expect("run eval");
        let md = fs::read_to_string(&report).expect("read report");
        assert!(md.contains("| `face_recognition_sface` | `2021dec` | `true` | `0ba9fbfa01b5` |"));

        let _ = fs::remove_file(dataset);
        let _ = fs::remove_file(report);
        let _ = fs::remove_file(manifest);
    }

    #[test]
    fn face_bias_breakdown_flags_skewed_and_passes_balanced_groups() {
        let skewed_ds = temp_path("face_bias_skewed.jsonl");
        let skewed_report = temp_path("face_bias_skewed.md");
        // Threshold lands near 0.50: group_a FMR=1/4=25%, group_b FMR=3/4=75% => 3.00x BLOCKER
        let skewed = concat!(
            r#"{"label":"genuine","similarity":0.80,"group":"group_a"}"#,
            "\n",
            r#"{"label":"genuine","similarity":0.70,"group":"group_a"}"#,
            "\n",
            r#"{"label":"genuine","similarity":0.40,"group":"group_a"}"#,
            "\n",
            r#"{"label":"genuine","similarity":0.60,"group":"group_a"}"#,
            "\n",
            r#"{"label":"impostor","similarity":0.55,"group":"group_a"}"#,
            "\n",
            r#"{"label":"impostor","similarity":0.20,"group":"group_a"}"#,
            "\n",
            r#"{"label":"impostor","similarity":0.15,"group":"group_a"}"#,
            "\n",
            r#"{"label":"impostor","similarity":0.10,"group":"group_a"}"#,
            "\n",
            r#"{"label":"genuine","similarity":0.80,"group":"group_b"}"#,
            "\n",
            r#"{"label":"genuine","similarity":0.75,"group":"group_b"}"#,
            "\n",
            r#"{"label":"genuine","similarity":0.40,"group":"group_b"}"#,
            "\n",
            r#"{"label":"genuine","similarity":0.65,"group":"group_b"}"#,
            "\n",
            r#"{"label":"impostor","similarity":0.55,"group":"group_b"}"#,
            "\n",
            r#"{"label":"impostor","similarity":0.56,"group":"group_b"}"#,
            "\n",
            r#"{"label":"impostor","similarity":0.57,"group":"group_b"}"#,
            "\n",
            r#"{"label":"impostor","similarity":0.10,"group":"group_b"}"#,
            "\n",
        );
        fs::write(&skewed_ds, skewed).expect("write skewed");
        run_eval_with_options(
            EvalSuite::Face,
            &skewed_ds,
            &skewed_report,
            Path::new("/nonexistent/manifest.toml"),
            false,
            Some("group"),
        )
        .expect("run skewed bias eval");
        let md_skewed = fs::read_to_string(&skewed_report).expect("read skewed");
        assert!(md_skewed.contains("## Demographic Bias Breakdown"));
        assert!(
            md_skewed.contains("BLOCKER (>2.0x disparity)"),
            "{md_skewed}"
        );

        let bal_ds = temp_path("face_bias_bal.jsonl");
        let bal_report = temp_path("face_bias_bal.md");
        let balanced = concat!(
            r#"{"label":"genuine","similarity":0.80,"metadata":{"cohort":"g1"}}"#,
            "\n",
            r#"{"label":"genuine","similarity":0.30,"metadata":{"cohort":"g1"}}"#,
            "\n",
            r#"{"label":"impostor","similarity":0.70,"metadata":{"cohort":"g1"}}"#,
            "\n",
            r#"{"label":"impostor","similarity":0.10,"metadata":{"cohort":"g1"}}"#,
            "\n",
            r#"{"label":"genuine","similarity":0.80,"metadata":{"cohort":"g2"}}"#,
            "\n",
            r#"{"label":"genuine","similarity":0.30,"metadata":{"cohort":"g2"}}"#,
            "\n",
            r#"{"label":"impostor","similarity":0.70,"metadata":{"cohort":"g2"}}"#,
            "\n",
            r#"{"label":"impostor","similarity":0.10,"metadata":{"cohort":"g2"}}"#,
            "\n",
        );
        fs::write(&bal_ds, balanced).expect("write balanced");
        run_eval_with_options(
            EvalSuite::Face,
            &bal_ds,
            &bal_report,
            Path::new("/nonexistent/manifest.toml"),
            false,
            Some("cohort"),
        )
        .expect("run balanced bias eval");
        let md_bal = fs::read_to_string(&bal_report).expect("read balanced");
        assert!(md_bal.contains("PASS (<=2.0x disparity)"), "{md_bal}");

        let _ = fs::remove_file(skewed_ds);
        let _ = fs::remove_file(skewed_report);
        let _ = fs::remove_file(bal_ds);
        let _ = fs::remove_file(bal_report);
    }
}
