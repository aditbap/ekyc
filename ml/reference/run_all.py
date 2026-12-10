"""Regenerate or verify all golden reference outputs under tests/golden/."""

from __future__ import annotations

import argparse
import difflib
import sys
from pathlib import Path

from _common import GOLDEN_DIR, serialize_json
import ediffiqa_ref
import minifas_ref
import ppocr_ref
import sface_ref
import yunet_ref

SUITES = [
    ("face_detection_yunet", yunet_ref.generate_case),
    ("face_recognition_sface", sface_ref.generate_case),
    ("face_quality_ediffiqa", ediffiqa_ref.generate_case),
    ("liveness_minifas", minifas_ref.generate_case),
    ("ocr_ppocr", ppocr_ref.generate_case),
]


def run(check_only: bool) -> int:
    mismatches = 0
    checked = 0

    for suite_name, generator in SUITES:
        suite_dir = GOLDEN_DIR / suite_name
        if not suite_dir.is_dir():
            print(f"ERROR: missing golden suite directory {suite_dir}", file=sys.stderr)
            return 1

        case_dirs = sorted(p for p in suite_dir.iterdir() if p.is_dir())
        if not case_dirs:
            print(f"ERROR: no cases in {suite_dir}", file=sys.stderr)
            return 1

        for case_dir in case_dirs:
            payload = generator(case_dir)
            rendered = serialize_json(payload)
            expected_path = case_dir / "expected.json"
            checked += 1

            if check_only:
                if not expected_path.is_file():
                    print(f"MISSING: {expected_path}", file=sys.stderr)
                    mismatches += 1
                    continue
                existing = expected_path.read_text(encoding="utf-8")
                if existing != rendered:
                    print(f"DIFF: {expected_path}", file=sys.stderr)
                    diff = difflib.unified_diff(
                        existing.splitlines(keepends=True),
                        rendered.splitlines(keepends=True),
                        fromfile=f"{expected_path} (committed)",
                        tofile=f"{expected_path} (generated)",
                    )
                    sys.stderr.writelines(diff)
                    mismatches += 1
                else:
                    print(f"OK {suite_name}/{case_dir.name}")
            else:
                expected_path.write_text(rendered, encoding="utf-8")
                print(f"WROTE {suite_name}/{case_dir.name}/expected.json")

    if check_only and mismatches > 0:
        print(f"FAILED: {mismatches}/{checked} golden files differ.", file=sys.stderr)
        return 1

    print(f"ALL OK ({checked} golden cases {'verified' if check_only else 'generated'}).")
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate or verify ML golden references.")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify committed expected.json files match freshly computed outputs with zero diff.",
    )
    args = parser.parse_args()
    sys.exit(run(check_only=args.check))


if __name__ == "__main__":
    main()
