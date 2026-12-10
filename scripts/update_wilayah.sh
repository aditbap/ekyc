#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUT_DIR="${REPO_ROOT}/crates/ekyc-wilayah/data"
CSV_PATH="${OUT_DIR}/wilayah_regions.csv"
SOURCE_MD_PATH="${OUT_DIR}/SOURCE.md"
UPSTREAM_URL="https://github.com/cahyadsn/wilayah.git"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

mkdir -p "${OUT_DIR}"

echo "Cloning ${UPSTREAM_URL} (shallow)..." >&2
git clone --depth 1 --quiet "${UPSTREAM_URL}" "${TMP_DIR}/wilayah"

UPSTREAM_DIR="${TMP_DIR}/wilayah"
COMMIT_SHA="$(git -C "${UPSTREAM_DIR}" rev-parse HEAD)"
COMMIT_DATE="$(git -C "${UPSTREAM_DIR}" log -1 --format=%cI)"
TAG="$(git -C "${UPSTREAM_DIR}" describe --tags --exact-match 2>/dev/null || echo "none (master HEAD)")"
FETCH_DATE="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

python3 - "${UPSTREAM_DIR}" "${CSV_PATH}" "${SOURCE_MD_PATH}" "${COMMIT_SHA}" "${COMMIT_DATE}" "${TAG}" "${FETCH_DATE}" <<'PY'
import csv
import glob
import os
import re
import sys
from collections import defaultdict

upstream_dir, csv_path, source_md_path, commit_sha, commit_date, tag, fetch_date = sys.argv[1:8]


def parse_sql_string(sql: str, pos: int) -> tuple[str, int]:
    """Parse a single- or double-quoted SQL string starting at `pos`."""
    quote = sql[pos]
    pos += 1
    out: list[str] = []
    n = len(sql)
    while pos < n:
        ch = sql[pos]
        if ch == "\\":
            pos += 1
            if pos < n:
                esc = sql[pos]
                if esc == "n":
                    out.append("\n")
                elif esc == "r":
                    out.append("\r")
                elif esc == "t":
                    out.append("\t")
                else:
                    out.append(esc)
                pos += 1
            continue
        if ch == quote:
            if pos + 1 < n and sql[pos + 1] == quote:
                out.append(quote)
                pos += 2
                continue
            return "".join(out), pos + 1
        out.append(ch)
        pos += 1
    raise ValueError("Unterminated SQL string literal")


def extract_rows(sql_text: str) -> dict[str, tuple[str, int]]:
    """Extract level 1/2/3 (kode_no_dots -> (nama, tingkat)) from MySQL/SQL INSERT dumps."""
    rows: dict[str, tuple[str, int]] = {}
    n = len(sql_text)
    i = 0
    in_values = False

    def skip_ws_and_comments(idx: int) -> int:
        while idx < n:
            ch = sql_text[idx]
            if ch.isspace():
                idx += 1
            elif sql_text.startswith("--", idx):
                nl = sql_text.find("\n", idx)
                idx = n if nl == -1 else nl + 1
            elif ch == "#":
                nl = sql_text.find("\n", idx)
                idx = n if nl == -1 else nl + 1
            elif sql_text.startswith("/*", idx):
                end = sql_text.find("*/", idx + 2)
                idx = n if end == -1 else end + 2
            else:
                break
        return idx

    while i < n:
        i = skip_ws_and_comments(i)
        if i >= n:
            break

        if not in_values:
            if sql_text[i] in ("'", '"'):
                _, i = parse_sql_string(sql_text, i)
                continue
            if sql_text[i].isalpha() or sql_text[i] == "_":
                j = i
                while j < n and (sql_text[j].isalnum() or sql_text[j] == "_"):
                    j += 1
                word = sql_text[i:j].upper()
                if word == "VALUES":
                    in_values = True
                i = j
                continue
            i += 1
            continue

        # Inside VALUES (...) list until ';'
        ch = sql_text[i]
        if ch == ";":
            in_values = False
            i += 1
            continue
        if ch == ",":
            i += 1
            continue
        if ch == "(":
            i = skip_ws_and_comments(i + 1)
            if i < n and sql_text[i] in ("'", '"'):
                raw_kode, i = parse_sql_string(sql_text, i)
                i = skip_ws_and_comments(i)
                if i < n and sql_text[i] == ",":
                    i = skip_ws_and_comments(i + 1)
                    if i < n and sql_text[i] in ("'", '"'):
                        raw_nama, i = parse_sql_string(sql_text, i)
                        i = skip_ws_and_comments(i)
                        if i < n and sql_text[i] == ")":
                            i += 1
                            kode = raw_kode.strip().replace(".", "")
                            nama = raw_nama.strip()
                            if kode.isascii() and kode.isdigit():
                                tingkat = {2: 1, 4: 2, 6: 3}.get(len(kode))
                                if tingkat is not None and kode not in rows:
                                    rows[kode] = (nama, tingkat)
                            continue
            # Fallback: advance until matching ')'
            while i < n and sql_text[i] != ")":
                if sql_text[i] in ("'", '"'):
                    _, i = parse_sql_string(sql_text, i)
                else:
                    i += 1
            i += 1
            continue
        i += 1

    return rows


sources: list[tuple[str, str, str]] = []
latest_sql = os.path.join(upstream_dir, "db", "wilayah.sql")
if not os.path.isfile(latest_sql):
    raise FileNotFoundError(f"Missing expected SQL file: {latest_sql}")
sources.append(("latest", "db/wilayah.sql", latest_sql))

archive_files = sorted(
    glob.glob(os.path.join(upstream_dir, "db", "archive", "wilayah_*.sql")),
    reverse=True,
)
for path in archive_files:
    base = os.path.basename(path)
    m = re.fullmatch(r"wilayah_(\d{4})\.sql", base)
    if not m:
        continue
    year = m.group(1)
    rel = f"db/archive/{base}"
    sources.append((year, rel, path))

all_records: list[tuple[str, str, int, str]] = []
stats_per_version: list[tuple[str, str, int, int, int, int]] = []
unique_by_level: dict[int, set[str]] = defaultdict(set)

for versi, rel_path, full_path in sources:
    with open(full_path, "r", encoding="utf-8", errors="replace") as f:
        sql_text = f.read()
    extracted = extract_rows(sql_text)
    c1 = c2 = c3 = 0
    for kode in sorted(extracted):
        nama, tingkat = extracted[kode]
        all_records.append((kode, nama, tingkat, versi))
        unique_by_level[tingkat].add(kode)
        if tingkat == 1:
            c1 += 1
        elif tingkat == 2:
            c2 += 1
        elif tingkat == 3:
            c3 += 1
    stats_per_version.append((versi, rel_path, c1, c2, c3, c1 + c2 + c3))

with open(csv_path, "w", encoding="utf-8", newline="") as f:
    writer = csv.writer(f, lineterminator="\n")
    writer.writerow(["kode", "nama", "tingkat", "versi"])
    for kode, nama, tingkat, versi in all_records:
        writer.writerow([kode, nama, tingkat, versi])

total_unique = sum(len(s) for s in unique_by_level.values())

lines = [
    "# Wilayah Region Data Source",
    "",
    "- **Upstream Repository**: https://github.com/cahyadsn/wilayah",
    f"- **Commit SHA**: `{commit_sha}`",
    f"- **Tag**: `{tag}`",
    f"- **Upstream Commit Date**: `{commit_date}`",
    f"- **Fetched At (UTC)**: `{fetch_date}`",
    "- **License Status**: Upstream repository code is **MIT License** (`LICENSE`). Administrative region codes/names originate from Indonesian Ministry of Home Affairs decrees (*Kepmendagri* / *Permendagri*); upstream repository does not declare a separate data license — verify regulatory/data terms before commercial production deployment.",
    "",
    "## Extracted Counts (Levels 1–3)",
    "",
    "| Version | Source File | Level 1 (Province) | Level 2 (Regency/City) | Level 3 (District) | Total |",
    "|---|---|---:|---:|---:|---:|",
]
for versi, rel_path, c1, c2, c3, total in stats_per_version:
    lines.append(f"| `{versi}` | `{rel_path}` | {c1} | {c2} | {c3} | {total} |")

lines.extend(
    [
        "",
        "## Deduplicated Union Across All Versions",
        "",
        f"- **Unique Level 1 (Province) codes**: {len(unique_by_level[1])}",
        f"- **Unique Level 2 (Regency/City) codes**: {len(unique_by_level[2])}",
        f"- **Unique Level 3 (District) codes**: {len(unique_by_level[3])}",
        f"- **Total unique codes**: {total_unique}",
        "",
        "Regenerate with `./scripts/update_wilayah.sh`.",
        "",
    ]
)

with open(source_md_path, "w", encoding="utf-8", newline="\n") as f:
    f.write("\n".join(lines))

print(
    f"Wrote {len(all_records)} rows ({total_unique} unique codes) across {len(sources)} versions to {csv_path}",
    file=sys.stderr,
)
PY
