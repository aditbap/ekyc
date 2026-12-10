#![allow(clippy::print_stdout)]

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::error::Error;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::PathBuf;

fn parse_csv_row(line: &str) -> Result<Vec<String>, Box<dyn Error>> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut chars = line.chars().peekable();
    let mut in_quotes = false;

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    current.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                current.push(ch);
            }
        } else if ch == '"' && current.is_empty() {
            in_quotes = true;
        } else if ch == ',' {
            fields.push(std::mem::take(&mut current));
        } else {
            current.push(ch);
        }
    }

    if in_quotes {
        return Err(format!("unterminated quoted CSV field in line: {line}").into());
    }
    fields.push(current);
    Ok(fields)
}

fn version_rank(versi: &str) -> u32 {
    if versi == "latest" {
        u32::MAX
    } else {
        versi.parse::<u32>().unwrap_or(0)
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo:rerun-if-changed=data/wilayah_regions.csv");

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?);
    let csv_path = manifest_dir.join("data/wilayah_regions.csv");
    let out_dir = PathBuf::from(env::var("OUT_DIR")?);
    let out_path = out_dir.join("wilayah_generated.rs");

    let file = File::open(&csv_path)?;
    let reader = BufReader::new(file);

    let mut regions: BTreeMap<String, (u32, String)> = BTreeMap::new();
    let mut latest_districts: BTreeSet<String> = BTreeSet::new();

    for (idx, line_res) in reader.lines().enumerate() {
        let line = line_res?;
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            continue;
        }
        let cols = parse_csv_row(trimmed)?;
        if idx == 0 {
            if cols.as_slice() != ["kode", "nama", "tingkat", "versi"] {
                return Err(format!("unexpected CSV header: {cols:?}").into());
            }
            continue;
        }
        if cols.len() != 4 {
            return Err(format!("invalid CSV row at line {}: {trimmed}", idx + 1).into());
        }

        let kode = &cols[0];
        let nama = &cols[1];
        let tingkat: u8 = cols[2].parse()?;
        let versi = &cols[3];
        let rank = version_rank(versi);

        if versi == "latest" && tingkat == 3 {
            latest_districts.insert(kode.clone());
        }

        match regions.get(kode) {
            Some((existing_rank, _)) if *existing_rank >= rank => {}
            _ => {
                regions.insert(kode.clone(), (rank, nama.clone()));
            }
        }
    }

    let total_code_count = regions.len();
    let latest_district_count = latest_districts.len();

    let mut phf_map = phf_codegen::Map::new();
    let escaped_values: Vec<(String, String)> = regions
        .into_iter()
        .map(|(kode, (_rank, nama))| (kode, format!("{nama:?}")))
        .collect();
    for (kode, escaped) in &escaped_values {
        phf_map.entry(kode.as_str(), escaped.as_str());
    }

    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut out = BufWriter::new(File::create(&out_path)?);
    writeln!(
        out,
        "/// Number of level-3 districts in the latest embedded Kepmendagri release."
    )?;
    writeln!(
        out,
        "pub const LATEST_DISTRICT_COUNT: usize = {latest_district_count};"
    )?;
    writeln!(out)?;
    writeln!(
        out,
        "/// Total unique region codes (levels 1–3) across all embedded versions."
    )?;
    writeln!(
        out,
        "pub const TOTAL_CODE_COUNT: usize = {total_code_count};"
    )?;
    writeln!(out)?;
    writeln!(
        out,
        "static WILAYAH_MAP: phf::Map<&'static str, &'static str> = {};",
        phf_map.build()
    )?;
    out.flush()?;

    Ok(())
}
