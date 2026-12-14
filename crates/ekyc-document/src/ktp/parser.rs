//! Spatial anchor-label KTP field parser.

use std::collections::BTreeMap;

use ekyc_core::{Gender, Redacted, TextLine};
use serde::{Deserialize, Serialize};
use time::Date;

use crate::ktp::normalize::{
    clean_field_text, levenshtein, normalize_blood_type, normalize_citizenship, normalize_gender,
    normalize_marital_status, normalize_numeric, normalize_religion, parse_ktp_date,
};

/// Structured fields parsed from Indonesian e-KTP OCR text lines.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct KtpFields {
    /// 16-digit NIK (PII-redacted in logs/JSON).
    pub nik: Option<Redacted<String>>,
    /// Full name (`Nama`, PII-redacted).
    pub nama: Option<Redacted<String>>,
    /// Place of birth (`Tempat Lahir`).
    pub tempat_lahir: Option<String>,
    /// Normalized birth date string `DD-MM-YYYY` (PII-redacted).
    pub tanggal_lahir: Option<Redacted<String>>,
    /// Parsed calendar date of birth (PII-redacted).
    pub dob: Option<Redacted<Date>>,
    /// Normalized gender (`LAKI-LAKI` / `PEREMPUAN`).
    pub jenis_kelamin: Option<Gender>,
    /// Blood type (`A`, `B`, `AB`, `O`, or `-`).
    pub golongan_darah: Option<String>,
    /// Street address (`Alamat`, PII-redacted).
    pub alamat: Option<Redacted<String>>,
    /// `RT/RW` neighborhood code (PII-redacted).
    pub rt_rw: Option<Redacted<String>>,
    /// Urban village / village (`Kel/Desa`, PII-redacted).
    pub kel_desa: Option<Redacted<String>>,
    /// Sub-district (`Kecamatan`).
    pub kecamatan: Option<String>,
    /// Religion (`Agama`).
    pub agama: Option<String>,
    /// Marital status (`Status Perkawinan`).
    pub status_perkawinan: Option<String>,
    /// Occupation (`Pekerjaan`).
    pub pekerjaan: Option<String>,
    /// Citizenship (`WNI` / `WNA`).
    pub kewarganegaraan: Option<String>,
    /// Card expiry (`Berlaku Hingga`, typically `SEUMUR HIDUP`).
    pub berlaku_hingga: Option<String>,
    /// Issuing province (`Provinsi`, without `PROVINSI` prefix).
    pub provinsi: Option<String>,
    /// Issuing city or regency (`Kota ...` / `Kabupaten ...`).
    pub kabupaten_kota: Option<String>,
    /// Combined field completeness and OCR confidence score in `[0.0, 1.0]`.
    pub consistency: f32,
    /// Mean OCR confidence per populated field key.
    pub field_confidences: BTreeMap<String, f32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum LabelKind {
    Nik,
    Nama,
    TempatTglLahir,
    JenisKelamin,
    GolDarah,
    Alamat,
    RtRw,
    KelDesa,
    Kecamatan,
    Agama,
    StatusPerkawinan,
    Pekerjaan,
    Kewarganegaraan,
    BerlakuHingga,
}

#[derive(Debug, Clone)]
struct IndexedLine<'a> {
    idx: usize,
    line: &'a TextLine,
    x_min: f32,
    x_max: f32,
    cy: f32,
    h: f32,
    label: Option<(LabelKind, Option<String>)>,
}

/// Parse KTP fields from PP-OCR [`TextLine`] outputs using spatial anchor-label alignment
/// and canonical `856x540` template zone fallbacks.
#[must_use]
pub fn parse_ktp(lines: &[TextLine]) -> KtpFields {
    let mut out = KtpFields::default();
    if lines.is_empty() {
        return out;
    }

    let indexed: Vec<IndexedLine<'_>> = lines
        .iter()
        .enumerate()
        .map(|(idx, line)| {
            let x_min = line.quad.iter().map(|p| p.0).fold(f32::INFINITY, f32::min);
            let x_max = line
                .quad
                .iter()
                .map(|p| p.0)
                .fold(f32::NEG_INFINITY, f32::max);
            let y_min = line.quad.iter().map(|p| p.1).fold(f32::INFINITY, f32::min);
            let y_max = line
                .quad
                .iter()
                .map(|p| p.1)
                .fold(f32::NEG_INFINITY, f32::max);
            let cy = 0.5 * (y_min + y_max);
            let h = (y_max - y_min).max(1.0);
            let label = match_label(&line.text);
            IndexedLine {
                idx,
                line,
                x_min,
                x_max,
                cy,
                h,
                label,
            }
        })
        .collect();

    extract_header(&indexed, &mut out);

    // Track Gol. Darah label positions so Jenis Kelamin stops before Gol. Darah on the same row.
    let gol_labels: Vec<&IndexedLine<'_>> = indexed
        .iter()
        .filter(|il| matches!(il.label, Some((LabelKind::GolDarah, _))))
        .collect();

    for lbl in &indexed {
        let Some((kind, ref inline_val)) = lbl.label else {
            continue;
        };

        let x_limit = if kind == LabelKind::JenisKelamin {
            gol_labels
                .iter()
                .filter(|g| (g.cy - lbl.cy).abs() <= lbl.h.max(g.h) * 0.85 && g.x_min > lbl.x_max)
                .map(|g| g.x_min)
                .fold(f32::INFINITY, f32::min)
        } else {
            f32::INFINITY
        };

        let extracted = extract_value_for_label(lbl, inline_val.as_deref(), &indexed, x_limit);
        let Some((raw_val, conf)) = extracted else {
            continue;
        };
        assign_field(&mut out, kind, &raw_val, conf);
    }

    apply_zone_fallbacks(&indexed, &mut out);
    out.consistency = compute_consistency(&out);
    out
}

fn match_label(text: &str) -> Option<(LabelKind, Option<String>)> {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.starts_with(':') {
        return None;
    }

    let (head_raw, tail_raw) = match trimmed.split_once(':') {
        Some((h, t)) => (h, Some(t)),
        None => (trimmed, None),
    };

    let head = head_raw
        .trim()
        .trim_end_matches(['.', ':', ';'])
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_uppercase();

    if head.is_empty() {
        return None;
    }

    let kind = identify_label_kind(&head)?;
    let inline = tail_raw.and_then(|t| {
        let cleaned = if kind == LabelKind::JenisKelamin {
            split_before_gol_darah(t)
        } else {
            t.to_owned()
        };
        let c = cleaned.trim().trim_start_matches(':').trim().to_owned();
        if c.is_empty() { None } else { Some(c) }
    });

    Some((kind, inline))
}

fn split_before_gol_darah(text: &str) -> String {
    let upper = text.to_ascii_uppercase();
    if let Some(pos) = upper.find("GOL") {
        text[..pos].to_owned()
    } else if let Some(pos) = upper.find("DARAH") {
        text[..pos].to_owned()
    } else {
        text.to_owned()
    }
}

fn identify_label_kind(head: &str) -> Option<LabelKind> {
    if head == "NIK"
        || head.starts_with("NIK ")
        || ((3..=4).contains(&head.len())
            && !head.chars().all(|c| c.is_ascii_digit())
            && levenshtein(head, "NIK") <= 1)
    {
        return Some(LabelKind::Nik);
    }
    if head == "NAMA"
        || (head.len() <= 6 && levenshtein(head, "NAMA") <= 1 && head != "WNA" && head != "WNI")
    {
        return Some(LabelKind::Nama);
    }
    if head.contains("TEMPAT")
        || head.contains("TGL")
        || head.contains("LAHIR")
        || levenshtein(head, "TEMPAT/TGL LAHIR") <= 3
    {
        return Some(LabelKind::TempatTglLahir);
    }
    if head.contains("JENIS") || head.contains("KELAMIN") || levenshtein(head, "JENIS KELAMIN") <= 3
    {
        return Some(LabelKind::JenisKelamin);
    }
    if head.contains("DARAH") || head.starts_with("GOL") || levenshtein(head, "GOL. DARAH") <= 2 {
        return Some(LabelKind::GolDarah);
    }
    if head == "ALAMAT" || levenshtein(head, "ALAMAT") <= 1 {
        return Some(LabelKind::Alamat);
    }
    if head == "RT/RW"
        || head == "RT RW"
        || head == "RTRW"
        || head.starts_with("RT/")
        || levenshtein(head, "RT/RW") <= 1
    {
        return Some(LabelKind::RtRw);
    }
    if head.contains("KEL") || head.contains("DESA") || levenshtein(head, "KEL/DESA") <= 2 {
        return Some(LabelKind::KelDesa);
    }
    if head == "KECAMATAN" || levenshtein(head, "KECAMATAN") <= 2 {
        return Some(LabelKind::Kecamatan);
    }
    if head == "AGAMA" || levenshtein(head, "AGAMA") <= 1 {
        return Some(LabelKind::Agama);
    }
    if head.contains("STATUS")
        || head.contains("PERKAWINAN")
        || levenshtein(head, "STATUS PERKAWINAN") <= 3
    {
        return Some(LabelKind::StatusPerkawinan);
    }
    if head == "PEKERJAAN" || levenshtein(head, "PEKERJAAN") <= 2 {
        return Some(LabelKind::Pekerjaan);
    }
    if head.contains("KEWARGA")
        || head.contains("WARGANEGARA")
        || levenshtein(head, "KEWARGANEGARAAN") <= 3
    {
        return Some(LabelKind::Kewarganegaraan);
    }
    if head.contains("BERLAKU")
        || head.contains("HINGGA")
        || levenshtein(head, "BERLAKU HINGGA") <= 3
    {
        return Some(LabelKind::BerlakuHingga);
    }
    None
}

fn extract_value_for_label(
    lbl: &IndexedLine<'_>,
    inline_val: Option<&str>,
    indexed: &[IndexedLine<'_>],
    x_limit: f32,
) -> Option<(String, f32)> {
    if let Some(val) = inline_val {
        return Some((val.to_owned(), lbl.line.confidence));
    }

    // Search horizontally to the right on the same visual row.
    let mut right_matches: Vec<&IndexedLine<'_>> = indexed
        .iter()
        .filter(|cand| {
            cand.idx != lbl.idx
                && cand.label.is_none()
                && (cand.cy - lbl.cy).abs() <= lbl.h.max(cand.h) * 0.85
                && cand.x_min >= lbl.x_max - 12.0
                && cand.x_min < x_limit
        })
        .collect();

    if !right_matches.is_empty() {
        right_matches.sort_by(|a, b| a.x_min.total_cmp(&b.x_min));
        let joined = right_matches
            .iter()
            .map(|c| c.line.text.trim())
            .collect::<Vec<_>>()
            .join(" ");
        let cleaned = joined.trim().trim_start_matches(':').trim().to_owned();
        if !cleaned.is_empty() {
            let mean_conf = right_matches.iter().map(|c| c.line.confidence).sum::<f32>()
                / right_matches.len() as f32;
            return Some((cleaned, mean_conf));
        }
    }

    // Fallback: search immediately below if no value appeared to the right.
    let mut below_matches: Vec<&IndexedLine<'_>> = indexed
        .iter()
        .filter(|cand| {
            cand.idx != lbl.idx
                && cand.label.is_none()
                && cand.cy > lbl.cy
                && (cand.cy - lbl.cy) <= lbl.h * 1.8
                && cand.x_min >= lbl.x_max - 30.0
                && cand.x_min < x_limit
        })
        .collect();

    if !below_matches.is_empty() {
        below_matches.sort_by(|a, b| {
            a.cy.total_cmp(&b.cy)
                .then_with(|| a.x_min.total_cmp(&b.x_min))
        });
        let top = below_matches[0];
        let cleaned = top
            .line
            .text
            .trim()
            .trim_start_matches(':')
            .trim()
            .to_owned();
        if !cleaned.is_empty() {
            return Some((cleaned, top.line.confidence));
        }
    }

    None
}

fn extract_header(indexed: &[IndexedLine<'_>], out: &mut KtpFields) {
    let nik_y = indexed
        .iter()
        .find(|il| matches!(il.label, Some((LabelKind::Nik, _))))
        .map(|il| il.cy)
        .unwrap_or(95.0);

    let mut header_lines: Vec<&IndexedLine<'_>> = indexed
        .iter()
        .filter(|il| il.label.is_none() && il.cy < nik_y - 8.0)
        .collect();
    header_lines.sort_by(|a, b| a.cy.total_cmp(&b.cy));

    for il in &header_lines {
        let cleaned = clean_field_text(&il.line.text);
        if cleaned.is_empty() {
            continue;
        }
        let mut words = cleaned.split_whitespace();
        let first_word = words.next().unwrap_or("");
        if out.provinsi.is_none()
            && (first_word == "PROVINSI" || levenshtein(first_word, "PROVINSI") <= 2)
        {
            let rest = words.collect::<Vec<_>>().join(" ");
            if !rest.is_empty() {
                out.provinsi = Some(rest);
                out.field_confidences
                    .insert("provinsi".to_owned(), il.line.confidence);
                continue;
            }
        }
        if out.kabupaten_kota.is_none()
            && (first_word == "KOTA"
                || first_word == "KABUPATEN"
                || first_word.starts_with("KAB")
                || first_word == "JAKARTA"
                || levenshtein(first_word, "KABUPATEN") <= 2)
        {
            out.kabupaten_kota = Some(cleaned);
            out.field_confidences
                .insert("kabupaten_kota".to_owned(), il.line.confidence);
        }
    }

    // Positional fallback within top header lines if keywords were missing.
    if out.provinsi.is_none() && !header_lines.is_empty() {
        let text = clean_field_text(&header_lines[0].line.text);
        let stripped = text
            .strip_prefix("PROVINSI ")
            .unwrap_or(&text)
            .trim()
            .to_owned();
        if !stripped.is_empty() {
            out.provinsi = Some(stripped);
            out.field_confidences
                .insert("provinsi".to_owned(), header_lines[0].line.confidence);
        }
    }
    if out.kabupaten_kota.is_none() && header_lines.len() >= 2 {
        let text = clean_field_text(&header_lines[1].line.text);
        if !text.is_empty() {
            out.kabupaten_kota = Some(text);
            out.field_confidences
                .insert("kabupaten_kota".to_owned(), header_lines[1].line.confidence);
        }
    }
}

fn assign_field(out: &mut KtpFields, kind: LabelKind, raw_val: &str, conf: f32) {
    match kind {
        LabelKind::Nik => {
            let digits = normalize_numeric(raw_val);
            if !digits.is_empty() {
                out.nik = Some(Redacted::new(digits));
                out.field_confidences.insert("nik".to_owned(), conf);
            }
        }
        LabelKind::Nama => {
            let cleaned = clean_field_text(raw_val);
            if !cleaned.is_empty() {
                out.nama = Some(Redacted::new(cleaned));
                out.field_confidences.insert("nama".to_owned(), conf);
            }
        }
        LabelKind::TempatTglLahir => {
            let (place, date_opt) = split_tempat_tgl_lahir(raw_val);
            if let Some(p) = place {
                out.tempat_lahir = Some(p);
                out.field_confidences
                    .insert("tempat_lahir".to_owned(), conf);
            }
            if let Some((date_str, date)) = date_opt {
                out.tanggal_lahir = Some(Redacted::new(date_str));
                out.dob = Some(Redacted::new(date));
                out.field_confidences
                    .insert("tanggal_lahir".to_owned(), conf);
            }
        }
        LabelKind::JenisKelamin => {
            if let Some(g) = normalize_gender(raw_val) {
                out.jenis_kelamin = Some(g);
                out.field_confidences
                    .insert("jenis_kelamin".to_owned(), conf);
            }
        }
        LabelKind::GolDarah => {
            if let Some(bt) = normalize_blood_type(raw_val) {
                out.golongan_darah = Some(bt.to_owned());
                out.field_confidences
                    .insert("golongan_darah".to_owned(), conf);
            }
        }
        LabelKind::Alamat => {
            let cleaned = clean_field_text(raw_val);
            if !cleaned.is_empty() {
                out.alamat = Some(Redacted::new(cleaned));
                out.field_confidences.insert("alamat".to_owned(), conf);
            }
        }
        LabelKind::RtRw => {
            if let Some(rt_rw) = normalize_rt_rw(raw_val) {
                out.rt_rw = Some(Redacted::new(rt_rw));
                out.field_confidences.insert("rt_rw".to_owned(), conf);
            }
        }
        LabelKind::KelDesa => {
            let cleaned = clean_field_text(raw_val);
            if !cleaned.is_empty() {
                out.kel_desa = Some(Redacted::new(cleaned));
                out.field_confidences.insert("kel_desa".to_owned(), conf);
            }
        }
        LabelKind::Kecamatan => {
            let cleaned = clean_field_text(raw_val);
            if !cleaned.is_empty() {
                out.kecamatan = Some(cleaned);
                out.field_confidences.insert("kecamatan".to_owned(), conf);
            }
        }
        LabelKind::Agama => {
            if let Some(rel) = normalize_religion(raw_val) {
                out.agama = Some(rel.to_owned());
                out.field_confidences.insert("agama".to_owned(), conf);
            }
        }
        LabelKind::StatusPerkawinan => {
            if let Some(st) = normalize_marital_status(raw_val) {
                out.status_perkawinan = Some(st.to_owned());
                out.field_confidences
                    .insert("status_perkawinan".to_owned(), conf);
            }
        }
        LabelKind::Pekerjaan => {
            let cleaned = clean_field_text(raw_val);
            if !cleaned.is_empty() {
                out.pekerjaan = Some(cleaned);
                out.field_confidences.insert("pekerjaan".to_owned(), conf);
            }
        }
        LabelKind::Kewarganegaraan => {
            if let Some(cit) = normalize_citizenship(raw_val) {
                out.kewarganegaraan = Some(cit.to_owned());
                out.field_confidences
                    .insert("kewarganegaraan".to_owned(), conf);
            }
        }
        LabelKind::BerlakuHingga => {
            let cleaned = clean_field_text(raw_val);
            if !cleaned.is_empty() {
                let normalized = if levenshtein(&cleaned, "SEUMUR HIDUP") <= 2 {
                    "SEUMUR HIDUP".to_owned()
                } else {
                    cleaned
                };
                out.berlaku_hingga = Some(normalized);
                out.field_confidences
                    .insert("berlaku_hingga".to_owned(), conf);
            }
        }
    }
}

fn split_tempat_tgl_lahir(raw: &str) -> (Option<String>, Option<(String, Date)>) {
    let cleaned = raw.trim().trim_start_matches(':').trim();
    if let Some((left, right)) = cleaned.rsplit_once(',') {
        let place = clean_field_text(left);
        let place_opt = if place.is_empty() { None } else { Some(place) };
        let date_opt = parse_ktp_date(right);
        return (place_opt, date_opt);
    }

    // No comma: check if the last whitespace token is a date.
    let tokens: Vec<&str> = cleaned.split_whitespace().collect();
    if let Some((&last, rest)) = tokens.split_last()
        && let Some(parsed) = parse_ktp_date(last)
    {
        let place = clean_field_text(&rest.join(" "));
        let place_opt = if place.is_empty() { None } else { Some(place) };
        return (place_opt, Some(parsed));
    }

    let place = clean_field_text(cleaned);
    let place_opt = if place.is_empty() { None } else { Some(place) };
    (place_opt, None)
}

fn normalize_rt_rw(raw: &str) -> Option<String> {
    let cleaned = raw.trim().trim_start_matches(':').trim();
    if let Some((a, b)) = cleaned.split_once('/') {
        let da = normalize_numeric(a);
        let db = normalize_numeric(b);
        if !da.is_empty() && !db.is_empty() {
            return Some(format!("{da}/{db}"));
        }
    }
    let digits = normalize_numeric(cleaned);
    if digits.len() == 6 {
        return Some(format!("{}/{}", &digits[..3], &digits[3..]));
    }
    let fallback = clean_field_text(cleaned);
    if fallback.is_empty() {
        None
    } else {
        Some(fallback)
    }
}

fn apply_zone_fallbacks(indexed: &[IndexedLine<'_>], out: &mut KtpFields) {
    let nik_valid = out.nik.as_ref().is_some_and(|n| n.expose().len() == 16);
    if !nik_valid {
        // Prefer lines inside canonical 856x540 NIK zone (y in 85..150), then anywhere.
        let candidate = indexed
            .iter()
            .filter(|il| (85.0..=150.0).contains(&il.cy))
            .chain(indexed.iter())
            .find(|il| normalize_numeric(&il.line.text).len() == 16);

        if let Some(il) = candidate {
            let digits = normalize_numeric(&il.line.text);
            out.nik = Some(Redacted::new(digits));
            out.field_confidences
                .insert("nik".to_owned(), il.line.confidence);
        }
    }
}

fn compute_consistency(out: &KtpFields) -> f32 {
    if out.field_confidences.is_empty() {
        return 0.0;
    }

    let core_checks = [
        out.nik.as_ref().is_some_and(|n| n.expose().len() == 16),
        out.nama.is_some(),
        out.tempat_lahir.is_some(),
        out.dob.is_some(),
        out.jenis_kelamin.is_some(),
        out.alamat.is_some(),
        out.rt_rw.is_some(),
        out.kel_desa.is_some(),
        out.kecamatan.is_some(),
        out.agama.is_some(),
        out.status_perkawinan.is_some(),
        out.pekerjaan.is_some(),
        out.kewarganegaraan.is_some(),
    ];

    let populated = core_checks.iter().filter(|&&b| b).count();
    let completeness = populated as f32 / core_checks.len() as f32;
    let mean_conf =
        out.field_confidences.values().copied().sum::<f32>() / out.field_confidences.len() as f32;

    (0.65 * completeness + 0.35 * mean_conf).clamp(0.0, 1.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(text: &str, x0: f32, y0: f32, x1: f32, y1: f32, conf: f32) -> TextLine {
        TextLine {
            text: text.to_owned(),
            confidence: conf,
            quad: [(x0, y0), (x1, y0), (x1, y1), (x0, y1)],
        }
    }

    #[test]
    fn parses_split_label_and_value_boxes_plus_inline_gol_darah() {
        let lines = vec![
            line("PROVINSI DKI JAKARTA", 220.0, 18.0, 496.0, 41.0, 0.99),
            line("KOTA JAKARTA PUSAT", 244.0, 51.0, 465.0, 70.0, 0.99),
            line("NIK", 38.0, 101.0, 84.0, 128.0, 0.92),
            line(": 3171010101900001", 210.0, 104.0, 431.0, 126.0, 0.99),
            line("Nama", 37.0, 146.0, 86.0, 169.0, 0.99),
            line(": BUDI SANTOSO", 208.0, 147.0, 342.0, 167.0, 0.99),
            line("Tempat/Tgl Lahir", 38.0, 176.0, 163.0, 195.0, 0.98),
            line(": JAKARTA, 01-01-1990", 210.0, 177.0, 383.0, 194.0, 0.98),
            line("Jenis Kelamin", 38.0, 205.0, 143.0, 222.0, 0.98),
            line(": LAKI-LAKI", 210.0, 205.0, 296.0, 222.0, 0.99),
            line("Gol. Darah", 420.0, 205.0, 510.0, 222.0, 0.97),
            line(": O", 525.0, 205.0, 560.0, 222.0, 0.98),
        ];

        let parsed = parse_ktp(&lines);
        assert_eq!(parsed.provinsi.as_deref(), Some("DKI JAKARTA"));
        assert_eq!(parsed.kabupaten_kota.as_deref(), Some("KOTA JAKARTA PUSAT"));
        assert_eq!(
            parsed.nik.as_ref().map(|r| r.expose().as_str()),
            Some("3171010101900001")
        );
        assert_eq!(
            parsed.nama.as_ref().map(|r| r.expose().as_str()),
            Some("BUDI SANTOSO")
        );
        assert_eq!(parsed.tempat_lahir.as_deref(), Some("JAKARTA"));
        assert_eq!(
            parsed.tanggal_lahir.as_ref().map(|r| r.expose().as_str()),
            Some("01-01-1990")
        );
        assert_eq!(parsed.jenis_kelamin, Some(Gender::Male));
        assert_eq!(parsed.golongan_darah.as_deref(), Some("O"));
        assert!(parsed.consistency > 0.5);
    }

    #[test]
    fn zone_fallback_recovers_nik_when_label_missed() {
        let lines = vec![
            line("PROVINSI JAWA BARAT", 220.0, 19.0, 496.0, 41.0, 0.99),
            line("3273O14105950002", 210.0, 104.0, 433.0, 126.0, 0.95),
        ];
        let parsed = parse_ktp(&lines);
        assert_eq!(
            parsed.nik.as_ref().map(|r| r.expose().as_str()),
            Some("3273014105950002")
        );
    }
}
