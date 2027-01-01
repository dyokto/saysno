<!-- site:skip -->
<img src="https://raw.githubusercontent.com/dyokto/.github/main/assets/projects/saysno.png" alt="" width="150" align="right">
<!-- /site:skip -->

# saysno

[![CI](https://github.com/dyokto/saysno/actions/workflows/ci.yml/badge.svg)](https://github.com/dyokto/saysno/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/dyokto/saysno/badge)](https://scorecard.dev/viewer/?uri=github.com/dyokto/saysno)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

saysno shows which condition refused a federated OIDC token. Give it the token and an AWS IAM role trust policy or Microsoft Entra federated identity credentials, and it prints the expected and actual values side by side. Use it when AWS returns `Not authorized to perform sts:AssumeRoleWithWebIdentity` or Entra returns `AADSTS700213`. It runs offline unless you give `--verify-jwks` a URL.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="demo/demo-dark.gif">
  <img alt="saysno check on a GitHub Actions token whose sub is in the immutable-ID form: the name-form AWS trust policy fails on sub, saysno says DENIED and prints the pattern to use; with the fixed policy every check passes and the verdict is ALLOWED" src="demo/demo-light.gif" width="800">
</picture>

A check saysno cannot evaluate is reported as "cannot evaluate", never as allowed. Flags, exit codes and JSON output follow the [stability policy](docs/stability.md).

## Install

```bash
go install github.com/dyokto/saysno@latest
```

Binaries for Linux and macOS are on the [releases page](https://github.com/dyokto/saysno/releases). Each comes with an SBOM, a cosign signature and build provenance. Only the [latest release](SECURITY.md#supported-versions) receives fixes. To check v1.1.0, download `saysno-1.1.0-checksums.txt`, its `.sigstore.json` bundle and your archive, then:

```bash
cosign verify-blob \
  --bundle saysno-1.1.0-checksums.txt.sigstore.json \
  --certificate-identity https://github.com/dyokto/saysno/.github/workflows/release.yml@refs/tags/v1.1.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  saysno-1.1.0-checksums.txt
sha256sum --ignore-missing -c saysno-1.1.0-checksums.txt
gh attestation verify saysno-1.1.0-linux-amd64.tar.gz -R dyokto/saysno
```

## Try an AWS denial offline

From a [saysno checkout](docs/quickstart.md). The token is synthetic, and `--at` sets the time so that it has not expired. saysno does not verify the signature unless you pass `--verify-jwks`; it says so and assumes the signature is valid.

```sh
saysno check --at 2026-12-03T09:05:00Z --policy testdata/aws/trust-name-form.json testdata/tokens/github-immutable.jwt
```

This exits `1`. The policy expects repository names, but the token's `sub` also contains [immutable IDs](https://github.blog/changelog/2026-04-23-immutable-subject-claims-for-github-actions-oidc-tokens/).

```text
  FAIL     StringLike token.actions.githubusercontent.com:sub
           expected  "repo:octo-org/deploy-app:ref:refs/heads/main"
           actual    "repo:octo-org@1000001/deploy-app@2000002:ref:refs/heads/main"

verdict  DENIED  no Allow statement matches the token (implicit deny)

likely fix
  1. The token's sub uses GitHub's immutable-ID form
     ...
     try: repo:octo-org@1000001/deploy-app@2000002:ref:refs/heads/main
```

The second policy matches the immutable subject and also checks the repository ID, so this exits `0`:

```sh
saysno check --at 2026-12-03T09:05:00Z --policy testdata/aws/trust-immutable.json testdata/tokens/github-immutable.jwt
```

Before you change a policy, compare the repository and branch in the token with the deployment you meant to allow.

## Use

```bash
saysno check   --policy trust.json token.jwt        # AWS trust policy
saysno check   --policy fic.json   token.jwt        # Entra federated credential(s)
saysno reverse --policy trust.json --issuer github  # what does this policy accept?
saysno migrate --repos repos.json policies/         # what breaks with immutable subjects?
saysno decode  token.jwt                            # claims only
```

The token is a live credential until it expires. Do not paste it into an issue or a chat; `saysno decode` shows the claims without it.

`check` exits `0` if the checks it evaluated allow the token, `1` if they deny it, and `2` if it cannot evaluate one or the usage is wrong. `--json` prints [`saysno.result/v1`](testdata/golden/aws-json.json).

## What it checks

- AWS role trust policies, the way STS evaluates `sts:AssumeRoleWithWebIdentity`: `Principal.Federated` against the token issuer, `Action` / `NotAction`, the condition keys AWS maps from the token (`sub`, `aud`, `amr`, `email`, `oaud`, and the GitHub claims listed in [how it decides](docs/how-it-decides.md)), the `String*`, `Null`, `...IfExists` and set operators, explicit Deny over Allow, and `sts:TagSession` when the token carries session tags.
- Entra federated identity credentials: exact issuer, subject and audience, and flexible credentials whose `claimsMatchingExpression` uses only the claims and operators Entra documents for that issuer.
- `exp` and `nbf`, and the signature when you pass `--verify-jwks`.
- Whether the token is meant for federation at all, and not an AWS outbound token, a WIMSE workload identity token, an access token or a JWT-SVID for another service. This reads the claims only; it is not validation.

The rules are in [docs/how-it-decides.md](docs/how-it-decides.md), with the specifications and every deviation in [SPEC-MAP.md](SPEC-MAP.md).

## What it does not check

- Anything it would have to ask AWS, Azure or the issuer: whether the IAM OIDC provider exists and which client IDs it lists, resource control policies, Conditional Access. The output lists these under "not checked".
- AWS `Numeric*`, `Date*`, `IpAddress`, `Arn*` and `Binary*` conditions: reported as cannot evaluate ([deviations](SPEC-MAP.md#deviations)).
- GCP Workload Identity Federation.
- Its verdicts against live STS or Entra. The rules follow the provider documentation, and the tests run on fixtures.

## Documentation

[Docs site](https://dyokto.github.io/saysno/)

- [docs/quickstart.md](docs/quickstart.md): install, then one refused and one accepted token, offline
- [docs/usage.md](docs/usage.md): inputs, flags, running it in GitHub Actions, full example output, and what is not checked
- [docs/how-it-decides.md](docs/how-it-decides.md): the AWS and Entra evaluation rules
- [SPEC-MAP.md](SPEC-MAP.md): specifications and deviations
- [docs/stability.md](docs/stability.md): what stays the same in 1.x
- [testdata/golden/](testdata/golden/): the full output for every fixture

## Contributing

The easiest change to start with is a fixture: a policy under [testdata/aws/](testdata/aws/) or [testdata/azure/](testdata/azure/), a row for it in the golden table in `internal/cli/cli_test.go`, then `make fixtures`. See [CONTRIBUTING.md](CONTRIBUTING.md); commits need a DCO sign-off.

## Security

Report a vulnerability in saysno through [private vulnerability reporting](https://github.com/dyokto/saysno/security/advisories/new), not a public issue. [SECURITY.md](SECURITY.md) has the policy.

## License

[Apache-2.0](LICENSE)
