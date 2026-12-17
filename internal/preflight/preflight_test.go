package preflight

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/dyokto/saysno/internal/report"
	"github.com/dyokto/saysno/internal/testjwt"
	"github.com/dyokto/saysno/internal/token"
)

func decode(t *testing.T, raw string) *token.Token {
	t.Helper()
	tok, err := token.Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// svid is a JWT-SVID as SPIFFE JWT-SVID §3 describes it, and as
// sts:GetWebIdentityToken returns it with TokenType JWT_SVID.
func svid(aud string) map[string]any {
	return map[string]any{
		"iss": "https://oidc.spiffe.example.com",
		"sub": "spiffe://example.com/payments/api",
		"aud": aud,
		"iat": testjwt.IssuedAt,
		"exp": testjwt.FarFuture,
	}
}

func TestClassify(t *testing.T) {
	header := map[string]any{"alg": "EdDSA", "kid": testjwt.KeyID}
	at := map[string]any{"alg": "EdDSA", "typ": "at+jwt", "kid": testjwt.KeyID}
	accessClaims := map[string]any{
		"iss": "https://login.example.com", "sub": "user-123", "aud": "https://api.example.com",
		"client_id": "client-a", "scope": "orders:read", "iat": testjwt.IssuedAt,
		"exp": testjwt.FarFuture, "jti": "1",
	}
	idClaims := testjwt.With(testjwt.Generic(), "nonce", "n-0S6_WzA2Mj", "auth_time", testjwt.IssuedAt)
	bare := map[string]any{
		"iss": "https://login.example.com", "sub": "user-123", "aud": "client-a",
		"exp": testjwt.FarFuture,
	}
	policy := Target{Audiences: Exact("sts.amazonaws.com"),
		Issuers: []string{"token.actions.githubusercontent.com"}, Source: "the trust policy"}
	clientID := Target{Audiences: Exact("0oa1b2c3d4EXAMPLE"),
		Issuers: []string{"login.example.com"}, Source: "the trust policy"}
	crossPartition := Target{Audiences: Exact("sts.amazonaws.com"),
		Issuers: []string{"abc123-def456-ghi789-jkl012.tokens.sts.global.api.aws"},
		Source:  "the trust policy"}
	outbound := testjwt.AWSOutbound()
	cases := []struct {
		name    string
		raw     string
		target  Target
		code    string
		inbound report.Tri
	}{
		{"GitHub Actions to STS", testjwt.Sign(testjwt.GitHub()), policy, CodeInbound, report.Pass},
		{"GitHub Actions, default audiences", testjwt.Sign(testjwt.GitHub()), Target{},
			CodeInbound, report.Pass},
		{"GitHub Actions to Entra", testjwt.Sign(testjwt.With(testjwt.GitHub(),
			"aud", "api://AzureADTokenExchange")), Target{}, CodeInbound, report.Pass},
		{"AWS outbound to an external service", testjwt.Sign(outbound), policy,
			CodeAWSOutbound, report.Fail},
		{"AWS outbound with scope", testjwt.Sign(testjwt.With(outbound, "scope", "orders:read",
			"sub", "user@example.com")), Target{}, CodeAWSOutbound, report.Fail},
		{"AWS outbound addressed to STS", testjwt.Sign(testjwt.With(outbound,
			"aud", "sts.amazonaws.com")), Target{}, CodeAWSOutbound, report.Fail},
		{"AWS outbound, cross-partition trust", testjwt.Sign(testjwt.With(outbound,
			"aud", "sts.amazonaws.com")), crossPartition, CodeInbound, report.Pass},
		{"WIT", testjwt.SignWithHeader(testjwt.WITHeader(), testjwt.WIT()), policy,
			CodeWIT, report.Fail},
		{"WIT with an STS audience", testjwt.SignWithHeader(testjwt.WITHeader(),
			testjwt.With(testjwt.WIT(), "aud", "sts.amazonaws.com")), policy, CodeWIT, report.Fail},
		{"WIT, media type spelled out", testjwt.SignWithHeader(testjwt.With(testjwt.WITHeader(),
			"typ", "application/WIT+JWT"), testjwt.WIT()), Target{}, CodeWIT, report.Fail},
		{"JWT-SVID addressed to STS", testjwt.SignWithHeader(header, svid("sts.amazonaws.com")),
			policy, CodeInbound, report.Pass},
		{"JWT-SVID addressed elsewhere", testjwt.SignWithHeader(header,
			svid("spiffe://example.com/billing")), policy, CodeJWTSVID, report.Unknown},
		{"JWT access token", testjwt.SignWithHeader(at, accessClaims), policy,
			CodeAccessToken, report.Fail},
		{"JWT access token addressed to STS", testjwt.SignWithHeader(at, testjwt.With(accessClaims,
			"aud", "sts.amazonaws.com")), policy, CodeAccessToken, report.Fail},
		{"scope without at+jwt", testjwt.SignWithHeader(header, accessClaims), policy,
			CodeAccessToken, report.Unknown},
		{"scp", testjwt.SignWithHeader(header, testjwt.With(accessClaims, "scope", nil,
			"scp", []any{"orders.read"})), policy, CodeAccessToken, report.Unknown},
		{"OIDC ID token", testjwt.Sign(idClaims), policy, CodeIDToken, report.Unknown},
		{"bare claims", testjwt.Sign(bare), policy, CodeAmbiguous, report.Unknown},
		{"client-ID audience the policy expects", testjwt.Sign(testjwt.With(bare,
			"aud", "0oa1b2c3d4EXAMPLE")), clientID, CodeInbound, report.Pass},
		{"client-ID audience, no target", testjwt.Sign(testjwt.With(bare,
			"aud", "0oa1b2c3d4EXAMPLE")), Target{}, CodeAmbiguous, report.Unknown},
		{"wildcard audience in the policy", testjwt.Sign(testjwt.With(bare, "aud", "app-7")),
			Target{Audiences: []Audience{{Value: "app-*", Like: true}}, Source: "the trust policy"},
			CodeInbound, report.Pass},
		{"wildcard compared literally", testjwt.Sign(testjwt.With(bare, "aud", "app-7")),
			Target{Audiences: Exact("app-*"), Source: "the trust policy"}, CodeAmbiguous,
			report.Unknown},
		{"audience compared without case", testjwt.Sign(testjwt.With(bare, "aud", "App-7")),
			Target{Audiences: []Audience{{Value: "app-7", FoldCase: true}},
				Source: "the trust policy"}, CodeInbound, report.Pass},
		{"audience compared with case", testjwt.Sign(testjwt.With(bare, "aud", "App-7")),
			Target{Audiences: Exact("app-7"), Source: "the trust policy"}, CodeAmbiguous,
			report.Unknown},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := Classify(decode(t, c.raw), c.target)
			if p.Code != c.code || p.Inbound != c.inbound {
				t.Fatalf("got %s/%s, want %s/%s\n%+v", p.Code, p.Inbound, c.code, c.inbound, p)
			}
			if len(p.Evidence) == 0 || p.Message == "" {
				t.Fatalf("no evidence or message: %+v", p)
			}
			if p.Inbound == report.Fail && p.Fix == "" {
				t.Fatalf("a token that is not inbound needs a fix: %+v", p)
			}
			// Never echo the token, not even its signature.
			out, err := json.Marshal(p)
			if err != nil {
				t.Fatal(err)
			}
			for _, part := range strings.Split(c.raw, ".") {
				if strings.Contains(string(out), part) {
					t.Fatalf("output contains part of the token: %s", out)
				}
			}
		})
	}
}

// The AWS outbound marker comes before scope: GetWebIdentityToken copies
// Scope into a top-level claim.
func TestClassifyAWSOutboundScopeEvidence(t *testing.T) {
	tok := decode(t, testjwt.Sign(testjwt.With(testjwt.AWSOutbound(), "scope", "orders:read")))
	p := Classify(tok, Target{})
	if !strings.Contains(strings.Join(p.Evidence, "\n"), "scope is the Scope parameter") {
		t.Fatalf("evidence does not explain scope: %v", p.Evidence)
	}
}

// A target that names no audience falls back to the defaults, and the
// evidence says so instead of naming the policy.
func TestClassifyDefaultEvidence(t *testing.T) {
	p := Classify(decode(t, testjwt.Sign(testjwt.GitHub())), Target{Issuers: []string{"*"}})
	if !strings.Contains(p.Evidence[0], "STS or Entra usually expects") {
		t.Fatalf("evidence: %v", p.Evidence)
	}
}

func FuzzClassify(f *testing.F) {
	f.Add(testjwt.Sign(testjwt.GitHub()))
	f.Add(testjwt.Sign(testjwt.AWSOutbound()))
	f.Add(testjwt.Sign(svid("spiffe://example.com/billing")))
	f.Add(testjwt.SignWithHeader(testjwt.WITHeader(), testjwt.WIT()))
	f.Add(testjwt.SignWithHeader(map[string]any{"alg": "EdDSA", "typ": "at+jwt"},
		map[string]any{"scp": 1, "aud": []any{1}}))
	f.Fuzz(func(t *testing.T, raw string) {
		tok, err := token.Decode(raw)
		if err != nil {
			return
		}
		for _, target := range []Target{{}, {Audiences: []Audience{{Value: "*", Like: true}}, Issuers: []string{"*"},
			Source: "the trust policy"}, {Unresolved: []string{`StringEquals "${aws:PrincipalTag/aud}"`},
			Source: "the trust policy"}} {
			p := Classify(tok, target)
			if p.Code == "" || p.Message == "" || len(p.Evidence) == 0 {
				t.Fatalf("incomplete result: %+v", p)
			}
			switch p.Inbound {
			case report.Pass:
				if p.Code != CodeInbound {
					t.Fatalf("pass with code %s", p.Code)
				}
			case report.Fail, report.Unknown:
				if p.Code == CodeInbound {
					t.Fatalf("code inbound with %s", p.Inbound)
				}
			default:
				t.Fatalf("inbound is %q", p.Inbound)
			}
		}
	})
}

// The JWT-SVID fix names an audience that can be requested, not an AWS
// StringLike pattern.
func TestClassifySVIDFix(t *testing.T) {
	tok := decode(t, testjwt.SignWithHeader(map[string]any{"alg": "EdDSA"},
		svid("spiffe://example.com/billing")))
	cases := map[string]struct {
		audiences []Audience
		want      string
	}{
		"literal after a pattern": {[]Audience{{Value: "sts-*", Like: true},
			{Value: "sts.amazonaws.com"}}, `audience "sts.amazonaws.com"`},
		"only patterns": {[]Audience{{Value: "sts-*", Like: true}},
			`an audience that matches "sts-*"`},
		"StringEquals value with a star": {Exact("sts-*"), `audience "sts-*"`},
		"no audience to compare":         {nil, "the audience the trust configuration expects"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			p := Classify(tok, Target{Audiences: c.audiences, Source: "the trust policy"})
			if p.Code != CodeJWTSVID || !strings.Contains(p.Fix, c.want) {
				t.Fatalf("fix %q, want %q", p.Fix, c.want)
			}
			if evidence := strings.Join(p.Evidence, "; "); strings.Contains(evidence, "()") {
				t.Fatalf("evidence lists no audiences: %s", evidence)
			}
		})
	}
}
