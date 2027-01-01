# Stability

saysno follows [Semantic Versioning](https://semver.org/).

## Kept in 1.x

- Commands, flags, and the accepted token and policy inputs.
- [Exit statuses](usage.md#commands-and-flags).
- The JSON fields and their types in `saysno.result/v1`, `saysno.reverse/v1`, `saysno.migrate/v1` and `saysno.decode/v1`. Empty lists are `[]`, not `null`.
- These values:

| Field | Values |
| --- | --- |
| `verdict` | `allowed`, `denied`, `cannot_evaluate` |
| `status`, `preflight.inbound` | `pass`, `fail`, `unknown` |
| `findings[].severity` | `critical`, `high`, `medium`, `low` |
| `findings[].effect` | `breaks`, `widens`, `not_listed`, `cannot_evaluate` |

## Can change in a minor release

- New commands, flags and JSON fields, and new values for fields not in the table.
- The text output and the wording of messages.
- New `reverse` findings, which can change its exit status.
- A verdict, when AWS or Microsoft change a rule or saysno had it wrong. The [changelog](../CHANGELOG.md) lists each one.
