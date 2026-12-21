# `policies/` — Decision Policies

Versioned YAML rules evaluated by [crates/ekyc-decision/](../crates/ekyc-decision/) after all pipeline checks complete.

| File | Versioned ID | Notes |
|---|---|---|
| [default-financial.yaml](default-financial.yaml) | `default-financial@2` | Current strict default: enforces active liveness, injection detection, forgery/recapture, borderline face review, NIK validation, document reuse, and 1:N face dedup |
| [default-financial.v1.yaml](default-financial.v1.yaml) | `default-financial@1` | Archived MVP profile (useful for smoke tests where active liveness/replay checks are not enforced) |
| [default-general.yaml](default-general.yaml) | `default-general@1` | General-purpose baseline profile |
| [default-passport.yaml](default-passport.yaml) | `default-passport@2` | Passport (`passport_selfie`) profile enforcing ICAO Doc 9303 TD3 MRZ check-digit validation (`doc.mrz_valid == false` → `MRZ_INVALID`), liveness, injection, forgery/recapture, face match, and dedup |

## Evaluation Model

1. **Hard rules** run first (any matching `reject` → `rejected`; else any matching `review` → `manual_review`).
2. **Soft signals** compute a weighted risk score `0..=100`.
3. **Thresholds** map the risk score to `approved`, `manual_review`, or `rejected` when no hard rule matches.
4. Unknown YAML fields or invalid expressions are rejected at policy load time.
