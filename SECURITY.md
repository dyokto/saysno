# Security Policy

## Reporting a vulnerability

Report vulnerabilities in saysno itself through [GitHub private vulnerability reporting](https://github.com/dyokto/saysno/security/advisories/new). Please do not open a public issue for anything exploitable.

Expect an acknowledgement within 7 days. Confirmed issues are fixed in the next patch release, and the advisory is published once that release is out.

A verdict that says "allowed" when AWS or Entra would refuse, or the reverse, is a bug and can go in a public issue. A `reverse` finding about someone else's trust policy is not a saysno vulnerability; report it to the owner of that policy.

## Supported versions

Only the latest release receives fixes.

## What saysno reads and sends

- It reads the token and the policy you give it. It does not store either, and it never prints the raw token.
- The only network request it makes is `--verify-jwks https://...`, which fetches that one URL. Plain `http://` is refused.
- It does not call AWS, Azure or the token issuer. There is no telemetry.
