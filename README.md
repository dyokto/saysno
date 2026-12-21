<img src="https://raw.githubusercontent.com/dyokto/.github/main/assets/projects/saysno.png" width="96" alt="">

# saysno

[![CI](https://github.com/dyokto/saysno/actions/workflows/ci.yml/badge.svg)](https://github.com/dyokto/saysno/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/dyokto/saysno/badge)](https://scorecard.dev/viewer/?uri=github.com/dyokto/saysno)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

AWS returned `Not authorized to perform sts:AssumeRoleWithWebIdentity` or Entra returned `AADSTS700213`. Which condition failed?

saysno compares a federated OIDC token with an AWS IAM role trust policy or Microsoft Entra federated identity credentials. It shows expected and actual values side by side. The default check runs offline.

> [!IMPORTANT]
> saysno is pre-alpha. A check it cannot evaluate is reported as "cannot evaluate", never as allowed. Flags and output may change.

## Install

```bash
go install github.com/dyokto/saysno@latest
```

Binaries for Linux and macOS are on the [releases page](https://github.com/dyokto/saysno/releases). Each comes with an SBOM, a cosign signature and build provenance (`gh attestation verify <file> -R dyokto/saysno`).

## Try an AWS denial offline

From a [saysno checkout](docs/quickstart.md), run these commands separately. Both use the same synthetic token. The fixed time keeps the example reproducible. These commands assume a valid signature.

```sh
saysno check --at 2026-12-03T09:05:00Z --policy testdata/aws/trust-name-form.json testdata/tokens/github-immutable.jwt
```

The first command exits `1`. The policy expects repository names, but the token's `sub` also contains immutable IDs.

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

Compare the expected repository and branch with the intended deployment. The second fixture matches the immutable subject and also checks the repository ID.

```sh
saysno check --at 2026-12-03T09:05:00Z --policy testdata/aws/trust-immutable.json testdata/tokens/github-immutable.jwt
```

| `check` exit | Meaning | Next step |
| --- | --- | --- |
| `0` | Allowed by the evaluated checks | Review [what was not checked](docs/usage.md) before drawing conclusions about the provider. |
| `1` | Denied | Compare the failed condition with the intended identity. |
| `2` | Cannot evaluate or invalid usage | Check the inputs and diagnostics. A missing policy file, for example, yields `cannot_evaluate`. |

For CI, add `--json` and check the [`saysno.result/v1` example](testdata/golden/aws-json.json). The two examples above yield `denied` and `allowed`, respectively. Pin the CLI version and review the [changelog](CHANGELOG.md) before upgrading. Only the [latest release](SECURITY.md#supported-versions) receives fixes.

## Use

```bash
saysno check   --policy trust.json token.jwt        # AWS trust policy
saysno check   --policy fic.json   token.jwt        # Entra federated credential(s)
saysno reverse --policy trust.json --issuer github  # what does this policy accept?
saysno decode  token.jwt                            # claims only
```

## Documentation

[Docs site](https://dyokto.github.io/saysno/)

- [docs/quickstart.md](docs/quickstart.md): install, then one refused and one accepted token, offline
- [docs/usage.md](docs/usage.md): inputs, flags, running it in GitHub Actions, full example output, and what is not checked
- [docs/how-it-decides.md](docs/how-it-decides.md): the AWS and Entra evaluation rules
- [SPEC-MAP.md](SPEC-MAP.md): specifications and deviations
- [testdata/golden/](testdata/golden/): the full output for every fixture

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Commits need a DCO sign-off.

## Security

Do not open a public issue for a vulnerability. Follow [SECURITY.md](SECURITY.md).

## License

[Apache-2.0](LICENSE)
