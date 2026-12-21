## Summary

Describe what changed and why.

## Verification

List exact commands run and their results.

## Checklist

- [ ] Relevant tests pass (Rust `just ci`, plus `test-int` / `e2e` or Web SDK / Hosted Flow / Review Console checks as applicable)
- [ ] Formatting and lints pass (`cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`)
- [ ] SQLx offline cache regenerated and committed (`cargo sqlx prepare --workspace`) if any SQLx queries changed
- [ ] OpenAPI spec regenerated (`just openapi` -> `docs/openapi.json`) if HTTP endpoints or schemas changed
- [ ] No real PII (KTP, NIK, selfies), secrets, `.env` files, or non-commercial model weights committed
- [ ] Model entries updated in `models/manifest.toml`, `docs/MODELS.md`, and `third_party/NOTICES.md` if ML models changed
- [ ] Commit messages use Conventional Commits and include a `Task:` trailer
