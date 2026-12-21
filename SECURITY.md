# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `0.1.x` | Yes |
| `main` | Yes |

## Reporting a Vulnerability

Do not open a public GitHub issue for security vulnerabilities, credential leaks, or bypasses of anti-fraud checks.

Report vulnerabilities privately through GitHub Security Advisories (Private Vulnerability Reporting) in this repository:

1. Open the repository **Security** tab on GitHub.
2. Select **Advisories**, then **Report a vulnerability**.
3. If Private Vulnerability Reporting is not enabled on your fork or mirror, contact the repository maintainers directly through the organization profile.

We do not publish an unverified security email address in this repository.

Please include in your report:

- Affected component or endpoint (for example `services/api`, `services/worker`, `services/webhook`, `crates/ekyc-security`, or `sdk/web`)
- Version or commit SHA
- Minimal reproduction steps or proof of concept using synthetic data only
- Impact assessment and suggested remediation, if known

Never include real KTP images, NIK values, selfies, API secrets, PASETO private keys, or KEK material in a vulnerability report.

Maintainers will acknowledge receipt, reproduce and triage the report, and coordinate a fix before public disclosure.

## Built-In Security Controls

This repository implements the following technical controls in source code:

- **API credentials:** Tenant API keys are stored hashed with Argon2id (`argon2`).
- **Request signing:** API requests and outbound webhooks use HMAC-SHA256 signing (`hmac`) with timestamp validation.
- **Session tokens:** Capture session tokens use PASETO `v4.public` (`pasetors`).
- **Artifact envelope encryption:** Uploaded media is encrypted with AES-256-GCM (`aes-gcm`) using per-artifact DEKs zeroized after use (`zeroize`), wrapped via `LocalKms` (`local:<path>`) or `VaultTransitKms` (`vault:<base_url>`).
- **Webhook SSRF protection:** Outbound webhook delivery blocks loopback, private, and link-local IP targets when `EKYC_ALLOW_PRIVATE_TARGETS=false`. In production (`EKYC_ENV=prod`), startup validation requires `EKYC_ALLOW_PRIVATE_TARGETS=false`.
- **Capture integrity binding:** Client capture uploads are verified with `X-Capture-Mac` HMAC signatures.
- **Fail-closed production validation:** When `EKYC_ENV=prod`, startup checks reject default secrets, short reviewer tokens, weak signed-URL secrets, default MinIO credentials, wildcard/localhost CORS origins, non-HTTPS hosted base URLs, and private webhook targets.
- **PII log redaction:** Sensitive domain values are wrapped in `Redacted<T>`, which prints `***` in `Debug`, `Display`, and default `Serialize` implementations.
- **Tamper-evident audit log:** Audit entries form a hash chain in `audit_log` verifiable with `ekyc-cli audit verify`.

## Non-Commercial Model Production Gate

Models with `commercial_ok = false` in `models/manifest.toml` are restricted to local evaluation and development.

- Keep `EKYC_ALLOW_NONCOMMERCIAL_MODELS=false` in production.
- `services/worker` fails startup when `EKYC_ENV=prod` and `EKYC_ALLOW_NONCOMMERCIAL_MODELS=true`.
- Currently, `liveness_minifasnet` (`minifasnet_v2se_98.20_fp32.onnx`) is marked `commercial_ok = false` because its upstream weights were trained on CelebA-Spoof (non-commercial research-only dataset). Do not deploy it in production or commercial workloads.

## Adopter Responsibilities

This software is provided under the Apache License, Version 2.0, without warranties or compliance certifications. Open-source adopters deploying eKYC remain responsible for:

- Commissioning independent penetration tests and red-team exercises (presentation attacks, camera injection, and document forgery) before going live
- Regulatory and privacy compliance, including Indonesian Law No. 27/2022 on Personal Data Protection (UU PDP): lawful basis, consent notices, retention enforcement, data subject rights, and breach notification procedures
- Calibrating face-matching, liveness, and forgery thresholds on their own consented evaluation dataset (current baseline face-matching thresholds are marked `UNCALIBRATED`)
- Auditing commercial licensing for all ML model weights and third-party datasets used in production (including `wilayah` data terms)
- Managing network isolation, TLS termination, secret rotation, backups, and KMS key custody
