# Stability

saysno follows [Semantic Versioning](https://semver.org/). This page lists what a 1.x release keeps and what it may change.

## Kept in 1.x

- The commands `check`, `reverse`, `decode` and `version`, their flags, and the accepted token and policy inputs.
- The exit status of `check` (`0` allowed, `1` denied, `2` cannot evaluate or usage error) and of `reverse` (`0` no high or critical finding, `1` at least one, `2` error).
- The JSON of `check --json` (`saysno.result/v1`), `reverse --json` (`saysno.reverse/v1`) and `decode` (`saysno.decode/v1`): no field is removed, renamed or given another type. A list is `[]` when it is empty, never `null`. Removing or renaming a field needs a new schema version and a new major version.
- These values:

| Field | Values |
| --- | --- |
| `verdict` | `allowed`, `denied`, `cannot_evaluate` |
| `status`, `preflight.inbound` | `pass`, `fail`, `unknown` |
| `target.type` | `aws-trust-policy`, `azure-federated-credential` |
| `findings[].severity` | `critical`, `high`, `medium`, `low` |

- What it cannot evaluate is `cannot_evaluate`, never `allowed`.

## May change in a minor release

- New commands, flags, JSON fields and policy types. Ignore fields you do not know.
- New values for the `kind` fields, `preflight.code` and `target.type`. Treat an unknown value as "other".
- The text output, and the wording of `reason`, `label`, `note`, `message`, `meaning`, `detail` and `not_checked`. Scripts should read `verdict` or the exit status.
- `reverse` findings: a new check can report a policy that had none, which changes the exit status.
- The Go packages. They are all under `internal/`.

## Verdicts can change

A verdict follows what AWS and Microsoft document. When they change a rule, or saysno had it wrong, the same token and policy can get another verdict in a minor or patch release. The [changelog](../CHANGELOG.md) names each such change. Pin the version in CI if a changed verdict must not break a build.

An invalid flag or a missing `--policy` is reported on standard error with exit status `2` and prints no JSON.
