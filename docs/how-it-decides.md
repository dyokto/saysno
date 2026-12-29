# How saysno decides

Before any policy is read, `check` and `decode` look at the token's header and claims and say what kind of token it is (`preflight` in the output, with a stable `code` in JSON). The first marker that applies wins:

| Order | Marker | `code` | Inbound? |
| --- | --- | --- | --- |
| 1 | `typ` is `wit+jwt` (WIMSE Workload Identity Token) | `wit` | no |
| 2 | `iss` host ends in `.tokens.sts.global.api.aws` (AWS `GetWebIdentityToken`), unless the target trusts that issuer | `aws_outbound` | no |
| 3 | `typ` is `at+jwt` | `access_token` | no |
| 4 | `aud` is an audience the policy or credential expects, or `sts.amazonaws.com` / `api://AzureADTokenExchange` when it names none | `inbound` | yes |
| 5 | `sub` is a `spiffe://` ID, with `aud` and `exp` (JWT-SVID for another audience) | `jwt_svid` | unclear |
| 6 | `scope` or `scp` only | `access_token` | unclear |
| 7 | `nonce`, `auth_time` or `at_hash` (ID token from a user login) | `id_token` | unclear |
| 8 | nothing above | `ambiguous` | unclear |

The explicit types come before the audience: a token can be addressed to STS and still be an access token. The AWS outbound check comes before `scope` because `GetWebIdentityToken` copies its `Scope` parameter into a top-level `scope` claim. This is classification, not validation: `inbound` means only that the audience matched. It says nothing about the issuer, the signature or whether the provider will accept the token, and the verdict is still decided by the policy. Each AWS `:aud` value is compared with its condition's operator (`StringEquals` takes `*` and `?` literally, only `IgnoreCase` folds case). A value with a policy variable, an operator other than the string ones, or a statement with more than one `:aud` condition (they must all hold) is not compared; the default audiences are not used then, and the evidence names that value. When the token does not look inbound, its fix is listed first under "likely fix".

AWS ([condition operators](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html), [multiple keys and values](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-logic-multiple-context-keys-or-values.html), [set operators](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-single-vs-multi-valued-context-keys.html), [OIDC context keys](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html#condition-keys-wif)):

- A token with several `aud` values and no `azp` claim is denied before the policy is read: STS answers `InvalidIdentityToken`. With `azp`, STS matches that claim, not `aud`, against the IAM OIDC provider's client IDs, which saysno cannot see.
- An explicit Deny that applies wins. Otherwise an Allow must apply.
- Within a statement, all operators and all keys must hold (AND). Several values for one key are OR; for negated operators (`StringNotEquals`, `StringNotLike`, ...) they are NOR.
- A key missing from the request context makes a condition false, except: negated operators and `ForAllValues:` are true, `...IfExists` is true, `Null` tests presence.
- `StringLike` wildcards: `*` any sequence, `?` one character, case-sensitive. `StringEquals` treats `*` and `?` literally.
- Context keys come from the token per AWS's mapping: `amr`, `aud` (the `azp` claim when present, else `aud`), `email`, `oaud` (`aud`, only its first value when there are several), `sub`, plus for `token.actions.githubusercontent.com`: `actor`, `actor_id`, `job_workflow_ref`, `repository`, `repository_id`, `repository_owner_id`, `workflow`, `ref`, `environment`, `enterprise_id`. For CircleCI organization issuers (`oidc.circleci.com/org/<org-id>`), AWS also maps `oidc.circleci.com/project-id` to the claim of the same name ([CircleCI mapping](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html#circleci)). A key outside that mapping is treated as missing; if a condition would pass only because of that, the result is "cannot evaluate".
- Policy variables are resolved from the token (`${*}`, `${?}`, `${$}` are literal characters). Request-side keys (`aws:*`, `sts:*`) are unknown unless given with `--context`.

Entra ([workload identity federation](https://learn.microsoft.com/en-us/entra/workload-id/workload-identity-federation), [flexible credentials](https://learn.microsoft.com/en-us/entra/workload-id/workload-identities-flexible-federated-identity-credentials)):

- Issuer, subject and audience must match exactly. With several credentials, any one matching is enough.
- Flexible expressions: `claims['NAME'] eq|matches 'VALUE'` joined by ` and `, single spaces, `languageVersion` 1. `matches` uses `*` and `?`. Per issuer, only the documented claims and operators are accepted (GitHub: `sub` and `job_workflow_ref` with `eq`/`matches`, `repository_id` and `repository_owner_id` with `eq`, and `sub` plus one of the two IDs required; GitLab: `sub` with `eq`/`matches` and `project_id` with `eq`, both required; Terraform Cloud: `sub`). Anything else is "cannot evaluate".
