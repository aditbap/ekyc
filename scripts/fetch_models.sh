#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
MANIFEST_PATH="${REPO_ROOT}/models/manifest.toml"
MODELS_DIR="${EKYC_MODELS_DIR:-${REPO_ROOT}/models/bin}"
INCLUDE_NONCOMMERCIAL=0

usage() {
    cat <<'EOF'
Usage: fetch_models.sh [--include-noncommercial] [--manifest PATH] [--dir PATH]

Downloads ONNX models declared in models/manifest.toml into models/bin/ and
verifies SHA-256 digests. Models with commercial_ok = false are skipped unless
--include-noncommercial is supplied.
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --include-noncommercial)
            INCLUDE_NONCOMMERCIAL=1
            shift
            ;;
        --manifest)
            MANIFEST_PATH="$2"
            shift 2
            ;;
        --dir)
            MODELS_DIR="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown argument: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

mkdir -p "${MODELS_DIR}"

PYTHON_BIN=""
for cand in python3.12 python3; do
    if command -v "${cand}" >/dev/null 2>&1; then
        if "${cand}" -c "import tomllib" >/dev/null 2>&1; then
            PYTHON_BIN="${cand}"
            break
        fi
    fi
done

if [[ -z "${PYTHON_BIN}" ]]; then
    echo "Error: Python 3.11+ with stdlib 'tomllib' is required." >&2
    exit 1
fi

"${PYTHON_BIN}" - "${MANIFEST_PATH}" "${MODELS_DIR}" "${INCLUDE_NONCOMMERCIAL}" <<'PY'
import hashlib
import os
import sys
import tomllib
import urllib.request
from pathlib import Path

manifest_path = Path(sys.argv[1])
models_dir = Path(sys.argv[2])
include_noncommercial = sys.argv[3] == "1"

if not manifest_path.is_file():
    print(f"Error: manifest not found at {manifest_path}", file=sys.stderr)
    sys.exit(1)

with manifest_path.open("rb") as f:
    data = tomllib.load(f)

entries = data.get("model", [])
if not entries:
    print("Error: manifest contains no [[model]] entries", file=sys.stderr)
    sys.exit(1)

def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()

failed = False
for entry in entries:
    name = entry["name"]
    version = entry["version"]
    filename = entry["file"]
    url = entry["url"]
    expected = entry["sha256"].strip().lower()
    commercial_ok = bool(entry.get("commercial_ok", False))
    dest = models_dir / filename

    if not commercial_ok and not include_noncommercial:
        print(f"SKIP {name}@{version} (commercial_ok=false; pass --include-noncommercial to fetch)")
        continue

    if dest.exists():
        actual = sha256_file(dest)
        if actual != expected:
            print(
                f"ERROR {name}@{version}: existing {dest} sha256 mismatch "
                f"(expected {expected}, got {actual})",
                file=sys.stderr,
            )
            failed = True
            continue
        print(f"OK {name}@{version} (cached, sha256 verified)")
        continue

    tmp_dest = models_dir / f".{filename}.tmp"
    print(f"FETCH {name}@{version} <- {url}")
    req = urllib.request.Request(url, headers={"User-Agent": "ekyc-fetch-models/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=180) as resp, tmp_dest.open("wb") as out:
            while chunk := resp.read(1024 * 1024):
                out.write(chunk)
    except Exception as exc:
        if tmp_dest.exists():
            tmp_dest.unlink()
        print(f"ERROR {name}@{version}: download failed: {exc}", file=sys.stderr)
        failed = True
        continue

    size = tmp_dest.stat().st_size
    with tmp_dest.open("rb") as fh:
        head = fh.read(64)
    if size < 1024 or head.startswith(b"version https://git-lfs.github.com"):
        tmp_dest.unlink()
        print(
            f"ERROR {name}@{version}: downloaded payload ({size} bytes) is not a valid ONNX binary (possible Git LFS pointer)",
            file=sys.stderr,
        )
        failed = True
        continue

    actual = sha256_file(tmp_dest)
    if actual != expected:
        tmp_dest.unlink()
        print(
            f"ERROR {name}@{version}: sha256 mismatch (expected {expected}, got {actual})",
            file=sys.stderr,
        )
        failed = True
        continue

    os.replace(tmp_dest, dest)
    print(f"OK {name}@{version} ({size} bytes, sha256 verified)")

if failed:
    sys.exit(1)
PY
