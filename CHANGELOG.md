# Changelog

All notable changes are listed here. Before 1.0, breaking changes bump the minor version and are listed first.

## v0.1.1 (2026-12-05)

- Entra: a GitLab flexible credential must match `project_id` as well as `sub`. Without it the result is now cannot evaluate instead of allowed.

## v0.1.0 (2026-12-04)

- First version: `saysno check` evaluates an OIDC token against an AWS IAM role trust policy or Microsoft Entra federated identity credentials (including flexible FIC expressions) and prints every check as PASS, FAIL or cannot evaluate, with a fix hint.
- `saysno reverse` describes what an AWS trust policy accepts; `saysno decode` prints a token's header and claims.
- GitHub Actions `sub` diagnosis, including the immutable form (`owner@id/repo@id`) and its name-form counterpart.
- JWKS signature verification with `--verify-jwks`.
