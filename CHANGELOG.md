# Changelog

All notable changes are listed here. Before 1.0, breaking changes bump the minor version and are listed first.

## v0.2.0 (2026-12-18)

- `check` and `decode` now say what kind of token they were given before any policy is read: inbound to AWS or Entra, an AWS outbound token, an access token, or one meant for another audience. A token that is not inbound gets its fix listed first. `--json` adds a `preflight` object; the verdict does not change ([how it decides](docs/how-it-decides.md)).
- Go 1.27.5 is required, for the net/http and encoding/json fixes.

## v0.1.1 (2026-12-05)

- Entra: a GitLab flexible credential must match `project_id` as well as `sub`. Without it the result is now cannot evaluate instead of allowed.

## v0.1.0 (2026-12-04)

- First version: `saysno check` evaluates an OIDC token against an AWS IAM role trust policy or Microsoft Entra federated identity credentials (including flexible FIC expressions) and prints every check as PASS, FAIL or cannot evaluate, with a fix hint.
- `saysno reverse` describes what an AWS trust policy accepts; `saysno decode` prints a token's header and claims.
- GitHub Actions `sub` diagnosis, including the immutable form (`owner@id/repo@id`) and its name-form counterpart.
- JWKS signature verification with `--verify-jwks`.
