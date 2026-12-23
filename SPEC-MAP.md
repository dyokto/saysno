# Specifications and deviations

## Specifications

- JWT: [RFC 7519](https://www.rfc-editor.org/rfc/rfc7519) (§4 claims, §7.2 validation); JWS compact serialization [RFC 7515](https://www.rfc-editor.org/rfc/rfc7515) §3.1, §7.1; algorithms [RFC 7518](https://www.rfc-editor.org/rfc/rfc7518) §3; JWK [RFC 7517](https://www.rfc-editor.org/rfc/rfc7517); Ed25519 [RFC 8037](https://www.rfc-editor.org/rfc/rfc8037), [RFC 9864](https://www.rfc-editor.org/rfc/rfc9864)
- [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html) §2 (ID token claims), §3.1.3.6 (`at_hash`)
- Preflight: JWT access tokens [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068) §2.1, §2.2.3; WIMSE Workload Identity Token [draft-ietf-wimse-workload-creds-03](https://datatracker.ietf.org/doc/html/draft-ietf-wimse-workload-creds-03) §5.1; [SPIFFE JWT-SVID](https://github.com/spiffe/spiffe/blob/main/standards/JWT-SVID.md) §3; AWS [outbound token claims](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_outbound_token_claims.html), [GetWebIdentityToken](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetWebIdentityToken.html) and [cross-partition federation](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_outbound_cross_partition.html)
- [GitHub Actions OIDC reference](https://docs.github.com/en/actions/reference/security/oidc) and [immutable subject claims](https://github.blog/changelog/2026-04-23-immutable-subject-claims-for-github-actions-oidc-tokens/)
- [GitLab ID token authentication](https://docs.gitlab.com/ci/secrets/id_token_authentication/)
- Kubernetes bound service account tokens: [KEP-1205](https://github.com/kubernetes/enhancements/tree/master/keps/sig-auth/1205-bound-service-account-tokens)
- AWS IAM: the pages linked in [docs/how-it-decides.md](docs/how-it-decides.md), plus [policy variables](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_variables.html) and [session tags with web identity](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_session-tags.html#id_session-tags_adding-assume-role-idp)
- Microsoft Entra: [federatedIdentityCredential resource](https://learn.microsoft.com/en-us/graph/api/resources/federatedidentitycredential) and the pages linked above

## Deviations

- AWS operators not evaluated (reported as cannot evaluate): `Numeric*`, `Date*`, `Binary*`, `IpAddress`/`NotIpAddress`, `Arn*`, and policy variables with default values (`${key, 'default'}`).
- A single-valued operator on a multivalued key (`amr`, or `oaud` with several audiences) is reported as cannot evaluate; AWS requires a set operator there.
- A token with several audiences and no `azp` makes the AWS `:aud` key unknown: AWS does not document which audience it takes.
- AWS `StringEqualsIgnoreCase` uses Go's Unicode simple case folding; AWS does not document its folding.
- `{"AWS": "*"}` as the only principal is reported as cannot evaluate; AWS does not document whether it covers web identity callers.
- `NotPrincipal`, `Resource` and `NotResource` in a trust policy are rejected as invalid.
- Flexible credential comparisons are assumed case-sensitive, and comparands containing `'` or `\` are rejected: the documentation does not define escaping or case handling.
- A GitLab flexible credential without `project_id`, or with `namespace_id` or `user_id`, is reported as cannot evaluate. The [flexible credential page](https://learn.microsoft.com/en-us/entra/workload-id/workload-identities-flexible-federated-identity-credentials) requires `project_id` for name-based subjects and lists only `sub` and `project_id`; the [mutable subjects page](https://learn.microsoft.com/en-us/entra/workload-id/workload-identities-federated-credential-mutable-subjects) requires one of `project_id`, `namespace_id` or `user_id` for every subject.
- Time checks (`exp`, `nbf`) allow no clock skew.
- `--verify-jwks` accepts RS256/384/512, PS256/384/512, ES256/384/512 and EdDSA/Ed25519 (RSA keys of 2048 bits or more). It does not fetch the issuer's discovery document; give the `jwks_uri` yourself.
- Preflight knows only the commercial-partition AWS outbound issuer form (`*.tokens.sts.global.api.aws`), the one AWS documents. A JWT-SVID from `GetWebIdentityToken` with `TokenType` `JWT_SVID` carries the workload identity provider's issuer and is classified by its claims like any other JWT-SVID.
- GCP Workload Identity Federation is not supported.
