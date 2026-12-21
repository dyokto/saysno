// Package testjwt builds the synthetic tokens and key set used by the tests
// and the files under testdata/. It is imported by tests only.
//
// The signing key is derived from a fixed, published seed. It is not a
// secret and signs nothing but fixtures.
package testjwt

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"maps"
	"strings"
)

// KeyID is the "kid" of the fixture key.
const KeyID = "saysno-fixture-1"

// Key returns the fixture signing key.
func Key() ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("saysno fixture key; public, not a secret"))
	return ed25519.NewKeyFromSeed(seed[:])
}

// JWKS returns the public half of Key as a JWK Set (RFC 7517 §5, RFC 8037 §2).
func JWKS() []byte {
	pub := Key().Public().(ed25519.PublicKey)
	doc := map[string]any{"keys": []any{map[string]any{
		"kty": "OKP", "crv": "Ed25519", "use": "sig", "alg": "EdDSA", "kid": KeyID,
		"x": base64.RawURLEncoding.EncodeToString(pub),
	}}}
	// Marshalling maps of strings cannot fail.
	b, _ := json.MarshalIndent(doc, "", "  ")
	return append(b, '\n')
}

func b64json(v any) string {
	// Callers pass maps of strings, numbers and nested maps; Marshal cannot
	// fail on those.
	b, _ := json.Marshal(v)
	return base64.RawURLEncoding.EncodeToString(b)
}

// Sign returns a compact JWS signed with Key (alg EdDSA).
func Sign(claims map[string]any) string {
	return SignWithHeader(map[string]any{"alg": "EdDSA", "typ": "JWT", "kid": KeyID}, claims)
}

// SignWithHeader signs claims under a caller-chosen header.
func SignWithHeader(header, claims map[string]any) string {
	in := b64json(header) + "." + b64json(claims)
	sig := ed25519.Sign(Key(), []byte(in))
	return in + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// Raw joins already-encoded parts; for malformed-token tests.
func Raw(parts ...string) string { return strings.Join(parts, ".") }

// With returns a copy of base with the given claims set (nil deletes).
func With(base map[string]any, kv ...any) map[string]any {
	out := maps.Clone(base)
	for i := 0; i+1 < len(kv); i += 2 {
		k, _ := kv[i].(string)
		if kv[i+1] == nil {
			delete(out, k)
			continue
		}
		out[k] = kv[i+1]
	}
	return out
}

// Fixed times used by the fixtures: issued 2026-12-03T09:00:00Z.
const (
	IssuedAt  = 1796288400 // 2026-12-03T09:00:00Z
	FarFuture = 4102444800 // 2100-01-01T00:00:00Z, so fixtures stay valid
)

// GitHub returns the claims of a GitHub Actions token for a push to main in
// octo-org/deploy-app, a repository that uses immutable subjects. Claim set
// per https://docs.github.com/en/actions/reference/security/oidc
func GitHub() map[string]any {
	return map[string]any{
		"jti":                   "6f1c2b3a-0000-4000-8000-000000000001",
		"iss":                   "https://token.actions.githubusercontent.com",
		"sub":                   "repo:octo-org@1000001/deploy-app@2000002:ref:refs/heads/main",
		"aud":                   "sts.amazonaws.com",
		"ref":                   "refs/heads/main",
		"ref_type":              "branch",
		"ref_protected":         "true",
		"sha":                   "0123456789abcdef0123456789abcdef01234567",
		"repository":            "octo-org/deploy-app",
		"repository_id":         "2000002",
		"repository_owner":      "octo-org",
		"repository_owner_id":   "1000001",
		"repository_visibility": "private",
		"run_id":                "9000000001",
		"run_number":            "42",
		"run_attempt":           "1",
		"actor":                 "octocat",
		"actor_id":              "583231",
		"workflow":              "deploy",
		"workflow_ref":          "octo-org/deploy-app/.github/workflows/deploy.yml@refs/heads/main",
		"workflow_sha":          "0123456789abcdef0123456789abcdef01234567",
		"job_workflow_ref":      "octo-org/deploy-app/.github/workflows/deploy.yml@refs/heads/main",
		"job_workflow_sha":      "0123456789abcdef0123456789abcdef01234567",
		"event_name":            "push",
		"runner_environment":    "github-hosted",
		"iat":                   IssuedAt,
		"nbf":                   IssuedAt - 5,
		"exp":                   FarFuture,
	}
}

// GitLab returns the claims of a GitLab CI/CD ID token. Claim set per
// https://docs.gitlab.com/ci/secrets/id_token_authentication/
func GitLab() map[string]any {
	return map[string]any{
		"iss":             "https://gitlab.com",
		"sub":             "project_path:octo-group/infra:ref_type:branch:ref:main",
		"aud":             "sts.amazonaws.com",
		"namespace_id":    "3000003",
		"namespace_path":  "octo-group",
		"project_id":      "4000004",
		"project_path":    "octo-group/infra",
		"user_id":         "5000005",
		"user_login":      "octocat",
		"pipeline_id":     "6000006",
		"pipeline_source": "push",
		"job_id":          "7000007",
		"ref":             "main",
		"ref_type":        "branch",
		"ref_protected":   "true",
		"iat":             IssuedAt,
		"nbf":             IssuedAt - 5,
		"exp":             FarFuture,
	}
}

// Kubernetes returns the claims of a projected service account token from
// an EKS cluster. Claim set per KEP-1205.
func Kubernetes() map[string]any {
	return map[string]any{
		"iss": "https://oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE",
		"sub": "system:serviceaccount:payments:api",
		"aud": []any{"sts.amazonaws.com"},
		"kubernetes.io": map[string]any{
			"namespace":      "payments",
			"serviceaccount": map[string]any{"name": "api", "uid": "8f0e6c1a-0000-4000-8000-000000000002"},
			"pod":            map[string]any{"name": "api-7d9c6b5f4-abcde", "uid": "8f0e6c1a-0000-4000-8000-000000000003"},
		},
		"iat": IssuedAt,
		"nbf": IssuedAt,
		"exp": FarFuture,
	}
}

// Generic returns an OIDC ID token with two audiences and azp.
func Generic() map[string]any {
	return map[string]any{
		"iss":   "https://login.example.com",
		"sub":   "user-123",
		"aud":   []any{"client-a", "client-b"},
		"azp":   "client-a",
		"amr":   []any{"pwd", "mfa"},
		"email": "dev@example.com",
		"iat":   IssuedAt,
		"exp":   FarFuture,
	}
}

// AWSOutbound returns the claims of a token from sts:GetWebIdentityToken,
// addressed to a service outside AWS. Claim set per
// https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_outbound_token_claims.html
func AWSOutbound() map[string]any {
	return map[string]any{
		"iss": "https://abc123-def456-ghi789-jkl012.tokens.sts.global.api.aws",
		"aud": "https://api.example.com",
		"sub": "arn:aws:iam::111122223333:role/DataProcessingRole",
		"jti": "6f1c2b3a-0000-4000-8000-000000000004",
		"https://sts.amazonaws.com/": map[string]any{
			"aws_account":   "111122223333",
			"source_region": "us-east-1",
		},
		"iat": IssuedAt,
		"exp": FarFuture,
	}
}

// WITHeader and WIT are a WIMSE Workload Identity Token, per
// draft-ietf-wimse-workload-creds-03 §5.1. The cnf key is the fixture key.
func WITHeader() map[string]any {
	return map[string]any{"alg": "EdDSA", "typ": "wit+jwt", "kid": KeyID}
}

// WIT returns the claims of a Workload Identity Token.
func WIT() map[string]any {
	pub := Key().Public().(ed25519.PublicKey)
	return map[string]any{
		"iss": "https://wimse.example.com",
		"sub": "spiffe://example.com/payments/api",
		"cnf": map[string]any{"jwk": map[string]any{
			"kty": "OKP", "crv": "Ed25519", "alg": "Ed25519", "x": base64.RawURLEncoding.EncodeToString(pub),
		}},
		"jti": "6f1c2b3a-0000-4000-8000-000000000005",
		"iat": IssuedAt,
		"exp": FarFuture,
	}
}
