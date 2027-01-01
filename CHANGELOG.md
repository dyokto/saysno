# Changelog

All notable changes are listed here, breaking changes first. [docs/stability.md](docs/stability.md) says what counts as one.

## v1.1.0 (2027-01-02)

- `saysno migrate` lists the AWS trust policy and Entra credential patterns that stop matching when GitHub repositories switch to immutable subjects, with the pattern to add.

## v1.0.1 (2026-12-29)

- AWS: a token with several `aud` values and no `azp` claim is denied. STS rejects it with `InvalidIdentityToken` before policy evaluation; saysno reported cannot evaluate, or allowed when the policy had no `:aud` condition.
- AWS: "not checked" names the `azp` value when the token has one, since STS matches it against the provider's client IDs instead of `aud`.
- AWS: `:oaud` holds only the first `aud` value, as AWS documents since 2026-12-23. A token with several audiences was allowed when a `ForAnyValue:` condition matched a later one; it is now denied, and a plain operator is evaluated instead of being cannot evaluate.
- AWS: an `:oaud` condition and a token whose `aud` is an empty array no longer crash `check`. An `aud` that is not a string or an array of strings makes `:oaud` cannot evaluate; it counted as missing, so `ForAllValues:` and `...IfExists` conditions passed.

## v1.0.0 (2026-12-24)

- `reverse --json`: empty lists are `[]`. `accepts[].audiences` and `accepts[].subjects` were `null`; `accepts[].excluded`, `accepts[].other_conditions` and `denies` were left out.
- Flags, exit codes and the three JSON schemas are now covered by a [stability policy](docs/stability.md), and a test fails when a v1 field goes away or changes type.
- `decode` prints `saysno_version`, as `check --json` and `reverse --json` do.
- `saysno version` prints the module version in a `go install` build instead of `dev`.
- AWS: the CircleCI `oidc.circleci.com/project-id` claim is mapped to its condition key.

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
