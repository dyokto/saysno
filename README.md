# saysno

[![CI](https://github.com/dyokto/saysno/actions/workflows/ci.yml/badge.svg)](https://github.com/dyokto/saysno/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Tells you why the cloud said no to your federated OIDC token. Give `saysno` the token your CI job or pod sent and the trust configuration it was checked against (an AWS IAM role trust policy, or Microsoft Entra federated identity credentials), and it evaluates every check the provider makes, prints each one as PASS or FAIL with the expected and actual values, and says what to change.

AWS answers `Not authorized to perform sts:AssumeRoleWithWebIdentity` and nothing else, and the IAM policy simulator does not evaluate trust policies. Entra's `AADSTS700213` names the subject but not which part of a flexible credential expression failed. `saysno` fills that gap offline: nothing is sent to AWS or Azure.

Status: **pre-alpha (v0)**. The evaluation covers the operators and claims listed below; anything else is reported as "cannot evaluate", never as allowed. Output formats and flags may still change before v1.

## What it does

- Decodes a JWT from GitHub Actions, GitLab CI/CD (`id_tokens`), a Kubernetes projected service account token, or any OIDC provider, and shows the claims the decision depends on.
- Evaluates an AWS role trust policy the way STS does for `sts:AssumeRoleWithWebIdentity`: `Principal.Federated` against the token issuer, `Action` / `NotAction`, every condition key and operator, explicit Deny over Allow, and `sts:TagSession` when the token carries session tags.
- Evaluates Entra federated identity credentials: exact issuer, subject and audience, and flexible credentials with a `claimsMatchingExpression`.
- Explains the GitHub immutable subject change. Repositories created, renamed or transferred after 2026-07-15 send `sub` as `repo:OWNER@ID/REPO@ID:...`, so trust policies written for `repo:OWNER/REPO:...` stop matching. When that is the cause, `saysno` says so and prints the corrected pattern.
- `saysno reverse` reads an AWS trust policy without a token and lists which subjects it accepts, flagging patterns that accept more than intended.

## What it does not do

- It does not call AWS, Azure or the token issuer. It cannot see whether the IAM OIDC provider exists or which client IDs it lists, resource control policies, or Conditional Access. The output lists these under "not checked".
- It does not verify the token signature unless you pass `--verify-jwks`. Without it the output says `signature NOT VERIFIED` and the verdict assumes the signature is valid.
- It does not evaluate GCP Workload Identity Federation attribute conditions (CEL). Planned for v0.2.
- `reverse` covers AWS trust policies only.

## Install

Not released yet. From source:

```bash
go install github.com/dyokto/saysno@latest
```

After the first release, prebuilt binaries for macOS and Linux will be on the releases page with SBOMs, cosign signatures and build provenance (`gh attestation verify <file> -R dyokto/saysno`), and in the Homebrew tap (`brew install kanywst/tap/saysno`).

## Use

```bash
saysno check   --policy trust.json token.jwt        # AWS trust policy
saysno check   --policy fic.json   token.jwt        # Entra federated credential(s)
saysno reverse --policy trust.json --issuer github  # what does this policy accept?
saysno decode  token.jwt                            # claims as JSON, no evaluation
```

The token can be an argument, a file (`--token-file`, or a path as the argument), or standard input. `--policy` accepts a policy document, the output of `aws iam get-role` (including the URL-encoded form the IAM API returns), `az identity federated-credential show|list`, `az ad app federated-credential show|list`, or a Microsoft Graph `federatedIdentityCredential` (single or collection).

Flags for `check`:

```text
--policy FILE         AWS trust policy or Azure federated credential(s); type is detected
--type aws|azure      skip detection
--token-file FILE     read the token from FILE ("-" for stdin)
--verify-jwks SRC     verify the signature with a JWKS from an https URL or a file
--context KEY=VALUE   request-side AWS key such as aws:SourceIp or sts:RoleSessionName (repeatable)
--at RFC3339          check exp/nbf at this time instead of now
--json                print saysno.result/v1 JSON
--no-color            no colour (also NO_COLOR=1; colour is only used on a terminal)
```

Exit status of `check`: `0` allowed, `1` denied, `2` cannot evaluate or usage error. Exit status of `reverse`: `0` no high or critical finding, `1` at least one, `2` error.

### Getting the token in GitHub Actions

A GitHub Actions token is valid for minutes, so run `saysno` in the same job, right after the step that failed. The job needs `permissions: id-token: write`.

```yaml
- name: Why was the role refused?
  if: failure()
  run: |
    TOKEN=$(curl -sSf -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
      "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=sts.amazonaws.com" | jq -r .value)
    aws iam get-role --role-name deploy-app > role.json   # or commit the policy file
    echo "$TOKEN" | saysno check --policy role.json
```

The token is a live credential until it expires. Do not paste it into an issue or a chat; `saysno decode` shows the claims without it.

### Example: immutable subject against a name-based policy

The repository below was created after 2026-07-15, so GitHub sends the immutable `sub`. The trust policy still uses the name form. The token and policy are the fixtures in [testdata/](testdata/).

```text
$ saysno check --policy testdata/aws/trust-name-form.json testdata/tokens/github-immutable.jwt
token  github-actions  alg EdDSA  kid saysno-fixture-1
  iss  https://token.actions.githubusercontent.com
  sub  repo:octo-org@1000001/deploy-app@2000002:ref:refs/heads/main  (immutable-ID form)
  aud  sts.amazonaws.com
  ...
signature  NOT VERIFIED  pass --verify-jwks <url|file> to check it; the verdict below assumes the signature is valid
target  aws-trust-policy  testdata/aws/trust-name-form.json
  1 statement(s); evaluated for sts:AssumeRoleWithWebIdentity

token checks
  PASS     exp
           actual    "2026-12-03T09:01:00Z"
  PASS     nbf
           actual    "2026-12-03T09:01:00Z"

Statement[0] GitHubDeploy  Allow  does not apply
  PASS     Principal.Federated
           expected  "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"
           actual    "arn:aws:iam::<account>:oidc-provider/token.actions.githubusercontent.com"
  PASS     Action
           actual    "sts:AssumeRoleWithWebIdentity"
  PASS     StringEquals token.actions.githubusercontent.com:aud
           actual    "sts.amazonaws.com"
  FAIL     StringLike token.actions.githubusercontent.com:sub
           expected  "repo:octo-org/deploy-app:ref:refs/heads/main"
           actual    "repo:octo-org@1000001/deploy-app@2000002:ref:refs/heads/main"

verdict  DENIED  no Allow statement matches the token (implicit deny)

likely fix
  1. The token's sub uses GitHub's immutable-ID form
     (repo:octo-org@1000001/deploy-app@2000002:...), but the trust pattern
     "repo:octo-org/deploy-app:ref:refs/heads/main" uses the name form.
     Repositories created, renamed or transferred after 2026-07-15 (or opted in)
     send the immutable form, so name-based patterns stop matching.
     try: repo:octo-org@1000001/deploy-app@2000002:ref:refs/heads/main

not checked (outside the inputs)
  - that an IAM OIDC provider for token.actions.githubusercontent.com exists in
    the role's account and lists "sts.amazonaws.com" among its client IDs
    (audiences)
  - resource control policies (RCPs) and the role's other settings; an RCP can
    deny sts:AssumeRoleWithWebIdentity
  - the token signature (no --verify-jwks)
```

The full outputs for every fixture, including Entra flexible credentials, an explicit Deny, a GitHub environment job and an EKS service account, are in [testdata/golden/](testdata/golden/). `--json` output for the same run: [testdata/golden/aws-json.json](testdata/golden/aws-json.json).

### Example: reverse

```text
$ saysno reverse --policy testdata/aws/trust-broad.json
...
Statement[0] OrgWide accepts tokens from token.actions.githubusercontent.com
  audience  any (no aud condition)
  subject   repo:octo-org/*                                  StringLike: every repository of octo-org, any branch, tag, pull request or environment
...
findings
  CRITICAL Statement[2] Anything: sub pattern "repo:*:ref:refs/heads/main" matches repositories of every GitHub owner.
  HIGH     Statement[0] OrgWide: sub pattern "repo:octo-org/*" accepts every repository of octo-org, including repositories created later, on any branch, tag, environment or pull_request run.
  ...
```

## How it decides

AWS ([condition operators](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html), [multiple keys and values](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-logic-multiple-context-keys-or-values.html), [set operators](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-single-vs-multi-valued-context-keys.html), [OIDC context keys](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html#condition-keys-wif)):

- An explicit Deny that applies wins. Otherwise an Allow must apply.
- Within a statement, all operators and all keys must hold (AND). Several values for one key are OR; for negated operators (`StringNotEquals`, `StringNotLike`, ...) they are NOR.
- A key missing from the request context makes a condition false, except: negated operators and `ForAllValues:` are true, `...IfExists` is true, `Null` tests presence.
- `StringLike` wildcards: `*` any sequence, `?` one character, case-sensitive. `StringEquals` treats `*` and `?` literally.
- Context keys come from the token per AWS's mapping: `amr`, `aud` (the `azp` claim when present, else `aud`), `email`, `oaud` (`aud`), `sub`, plus for `token.actions.githubusercontent.com`: `actor`, `actor_id`, `job_workflow_ref`, `repository`, `repository_id`, `repository_owner_id`, `workflow`, `ref`, `environment`, `enterprise_id`. A key outside that mapping is treated as missing; if a condition would pass only because of that, the result is "cannot evaluate".
- Policy variables are resolved from the token (`${*}`, `${?}`, `${$}` are literal characters). Request-side keys (`aws:*`, `sts:*`) are unknown unless given with `--context`.

Entra ([workload identity federation](https://learn.microsoft.com/en-us/entra/workload-id/workload-identity-federation), [flexible credentials](https://learn.microsoft.com/en-us/entra/workload-id/workload-identities-flexible-federated-identity-credentials)):

- Issuer, subject and audience must match exactly. With several credentials, any one matching is enough.
- Flexible expressions: `claims['NAME'] eq|matches 'VALUE'` joined by ` and `, single spaces, `languageVersion` 1. `matches` uses `*` and `?`. Per issuer, only the documented claims and operators are accepted (GitHub: `sub` and `job_workflow_ref` with `eq`/`matches`, `repository_id` and `repository_owner_id` with `eq`, and `sub` plus one of the two IDs required; GitLab: `sub`, `project_id`; Terraform Cloud: `sub`). Anything else is "cannot evaluate".

## Deviations and not supported

- AWS operators not evaluated (reported as cannot evaluate): `Numeric*`, `Date*`, `Binary*`, `IpAddress`/`NotIpAddress`, `Arn*`, and policy variables with default values (`${key, 'default'}`).
- A single-valued operator on a multivalued key (`amr`, or `oaud` with several audiences) is reported as cannot evaluate; AWS requires a set operator there.
- A token with several audiences and no `azp` makes the AWS `:aud` key unknown: AWS does not document which audience it takes.
- AWS `StringEqualsIgnoreCase` uses Go's Unicode simple case folding; AWS does not document its folding.
- `{"AWS": "*"}` as the only principal is reported as cannot evaluate; AWS does not document whether it covers web identity callers.
- `NotPrincipal`, `Resource` and `NotResource` in a trust policy are rejected as invalid.
- Flexible credential comparisons are assumed case-sensitive, and comparands containing `'` or `\` are rejected: the documentation does not define escaping or case handling.
- Time checks (`exp`, `nbf`) allow no clock skew.
- `--verify-jwks` accepts RS256/384/512, PS256/384/512, ES256/384/512 and EdDSA/Ed25519 (RSA keys of 2048 bits or more). It does not fetch the issuer's discovery document; give the `jwks_uri` yourself.
- GCP Workload Identity Federation: not yet (v0.2).

## Specifications

- JWT: [RFC 7519](https://www.rfc-editor.org/rfc/rfc7519) (§4 claims, §7.2 validation); JWS compact serialization [RFC 7515](https://www.rfc-editor.org/rfc/rfc7515) §3.1, §7.1; algorithms [RFC 7518](https://www.rfc-editor.org/rfc/rfc7518) §3; JWK [RFC 7517](https://www.rfc-editor.org/rfc/rfc7517); Ed25519 [RFC 8037](https://www.rfc-editor.org/rfc/rfc8037), [RFC 9864](https://www.rfc-editor.org/rfc/rfc9864)
- [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html) §2 (ID token claims)
- [GitHub Actions OIDC reference](https://docs.github.com/en/actions/reference/security/oidc) and [immutable subject claims](https://github.blog/changelog/2026-04-23-immutable-subject-claims-for-github-actions-oidc-tokens/)
- [GitLab ID token authentication](https://docs.gitlab.com/ci/secrets/id_token_authentication/)
- Kubernetes bound service account tokens: [KEP-1205](https://github.com/kubernetes/enhancements/tree/master/keps/sig-auth/1205-bound-service-account-tokens)
- AWS IAM: the pages linked under "How it decides", plus [policy variables](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_variables.html) and [session tags with web identity](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_session-tags.html#id_session-tags_adding-assume-role-idp)
- Microsoft Entra: [federatedIdentityCredential resource](https://learn.microsoft.com/en-us/graph/api/resources/federatedidentitycredential) and the pages linked above

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md). `make test`, `make lint`, `make vuln`, `make fuzz`. Test tokens are synthetic and signed with a key derived from a published seed ([internal/testjwt](internal/testjwt/testjwt.go)); `make fixtures` regenerates them and the golden outputs.

## License

[Apache-2.0](LICENSE)
