# Wilayah Region Data Source

- **Upstream Repository**: https://github.com/cahyadsn/wilayah
- **Commit SHA**: `1d4becadb3264f6616475f941a4840877c8f3661`
- **Tag**: `none (master HEAD)`
- **Upstream Commit Date**: `2026-12-08T13:30:57+07:00`
- **Fetched At (UTC)**: `2026-12-10T08:26:20Z`
- **License Status**: Upstream repository code is **MIT License** (`LICENSE`). Administrative region codes/names originate from Indonesian Ministry of Home Affairs decrees (*Kepmendagri* / *Permendagri*); upstream repository does not declare a separate data license — verify regulatory/data terms before commercial production deployment.

## Extracted Counts (Levels 1–3)

| Version | Source File | Level 1 (Province) | Level 2 (Regency/City) | Level 3 (District) | Total |
|---|---|---:|---:|---:|---:|
| `latest` | `db/wilayah.sql` | 38 | 514 | 7285 | 7837 |
| `2023` | `db/archive/wilayah_2023.sql` | 37 | 514 | 7277 | 7828 |
| `2022` | `db/archive/wilayah_2022.sql` | 34 | 514 | 7266 | 7814 |
| `2020` | `db/archive/wilayah_2020.sql` | 34 | 514 | 7230 | 7778 |
| `2018` | `db/archive/wilayah_2018.sql` | 34 | 514 | 7201 | 7749 |
| `2016` | `db/archive/wilayah_2016.sql` | 34 | 514 | 7160 | 7708 |

## Deduplicated Union Across All Versions

- **Unique Level 1 (Province) codes**: 38
- **Unique Level 2 (Regency/City) codes**: 540
- **Unique Level 3 (District) codes**: 7879
- **Total unique codes**: 8457

Regenerate with `./scripts/update_wilayah.sh`.
