package azurefic

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dyokto/saysno/internal/report"
	"github.com/dyokto/saysno/internal/testjwt"
	"github.com/dyokto/saysno/internal/token"
)

func TestParseExpression(t *testing.T) {
	ok := []struct {
		in   string
		want int
	}{
		{"claims['sub'] eq 'x'", 1},
		{"claims['sub'] matches 'repo:contoso/contoso-repo:ref:refs/heads/*' and claims['repository_id'] eq '456789'", 2},
		{"claims['sub'] eq 'a' and claims['repository_id'] eq '1' and claims['job_workflow_ref'] matches 'o/r/.github/workflows/*@refs/heads/main'", 3},
		{"claims['sub'] eq ''", 1},
		{"claims['sub'] eq 'has spaces and and'", 1},
	}
	for _, c := range ok {
		x, err := ParseExpression(c.in)
		if err != nil || len(x) != c.want {
			t.Errorf("%q: %v (%d clauses)", c.in, err, len(x))
			continue
		}
		if x.String() != c.in {
			t.Errorf("round trip: %q -> %q", c.in, x.String())
		}
	}
	bad := []string{
		"",
		"claims['sub'] or 'x'",
		"claims['sub'] eq 'x' or claims['sub'] eq 'y'",
		"claims['sub'] eq 'x' && claims['sub'] eq 'y'",
		"(claims['sub'] eq 'x')",
		"not claims['sub'] eq 'x'",
		"claims['sub']  eq 'x'",
		"claims['sub'] eq  'x'",
		"claims['sub'] eq 'x' ",
		" claims['sub'] eq 'x'",
		"claims['sub'] eq \"x\"",
		"claims['sub'] eq x",
		"claims['sub'] eq 'x",
		"claims['sub'] eq 'it''s'",
		"claims['sub'] eq 'a\\'b'",
		"claims[\"sub\"] eq 'x'",
		"claims.sub eq 'x'",
		"claims['su b'] eq 'x'",
		"claims[''] eq 'x'",
		"claims['sub'] ne 'x'",
		"claims['sub'] contains 'x'",
		"claims['sub'] eq 'x' and",
		"claims['sub'] eq 'x' AND claims['sub'] eq 'y'",
		"claims['sub'] eq 'x'and claims['sub'] eq 'y'",
		"claims['sub'] eq",
		"claims['sub']",
		strings.Repeat("a", MaxExpressionBytes+1),
	}
	for _, in := range bad {
		if x, err := ParseExpression(in); err == nil || !errors.Is(err, ErrExpression) {
			t.Errorf("%q parsed as %v (err %v); want ErrExpression", in, x, err)
		}
	}
}

func tok(t testing.TB, claims map[string]any) *token.Token {
	t.Helper()
	tk, err := token.Decode(testjwt.Sign(claims))
	if err != nil {
		t.Fatal(err)
	}
	return tk
}

func fic(issuer, subject, expr string) string {
	s := `{"name":"c","issuer":"` + issuer + `","audiences":["api://AzureADTokenExchange"]`
	if subject != "" {
		s += `,"subject":"` + subject + `"`
	}
	if expr != "" {
		s += `,"subject":null,"claimsMatchingExpression":{"value":"` + expr + `","languageVersion":1}`
	}
	return s + "}"
}

func TestEvaluate(t *testing.T) {
	gh := testjwt.With(testjwt.GitHub(), "aud", "api://AzureADTokenExchange")
	iss := token.GitHubIssuer
	sub := "repo:octo-org@1000001/deploy-app@2000002:ref:refs/heads/main"
	cases := []struct {
		name   string
		doc    string
		claims map[string]any
		want   report.Verdict
	}{
		{"exact subject", fic(iss, sub, ""), gh, report.Allowed},
		{"subject name form vs immutable token", fic(iss, "repo:octo-org/deploy-app:ref:refs/heads/main", ""), gh, report.Denied},
		{"subject is case-sensitive", fic(iss, strings.ToUpper(sub), ""), gh, report.Denied},
		{"subject wildcard is literal", fic(iss, "repo:octo-org@1000001/deploy-app@2000002:*", ""), gh, report.Denied},
		{"issuer trailing slash", fic(iss+"/", sub, ""), gh, report.Denied},
		{"audience mismatch", strings.Replace(fic(iss, sub, ""), "api://AzureADTokenExchange", "api://other", 1), gh, report.Denied},
		{"audience in array", fic(iss, sub, ""), testjwt.With(gh, "aud", []any{"x", "api://AzureADTokenExchange"}), report.Allowed},
		{"no aud", fic(iss, sub, ""), testjwt.With(gh, "aud", nil), report.Denied},
		{"flexible match", fic(iss, "", "claims['sub'] matches 'repo:octo-org@1000001/deploy-app@2000002:ref:refs/heads/*' and claims['repository_id'] eq '2000002'"), gh, report.Allowed},
		{"flexible ? matches one", fic(iss, "", "claims['sub'] matches 'repo:octo-org@1000001/deploy-app@2000002:ref:refs/heads/????' and claims['repository_owner_id'] eq '1000001'"), gh, report.Allowed},
		{"flexible ? needs exact count", fic(iss, "", "claims['sub'] matches 'repo:octo-org@1000001/deploy-app@2000002:ref:refs/heads/???' and claims['repository_owner_id'] eq '1000001'"), gh, report.Denied},
		{"flexible name pattern vs immutable", fic(iss, "", "claims['sub'] matches 'repo:octo-org/deploy-app:*' and claims['repository_id'] eq '2000002'"), gh, report.Denied},
		{"flexible id mismatch", fic(iss, "", "claims['sub'] matches 'repo:octo-org@1000001/*' and claims['repository_id'] eq '9'"), gh, report.Denied},
		{"flexible eq is literal", fic(iss, "", "claims['sub'] eq 'repo:octo-org@1000001/*' and claims['repository_id'] eq '2000002'"), gh, report.Denied},
		{"flexible missing claim", fic(iss, "", "claims['sub'] matches '*' and claims['job_workflow_ref'] eq 'x' and claims['repository_id'] eq '2000002'"), testjwt.With(gh, "job_workflow_ref", nil), report.Denied},
		{"flexible without immutable claim", fic(iss, "", "claims['sub'] matches 'repo:octo-org@1000001/*'"), gh, report.CannotEvaluate},
		{"flexible without immutable claim but failing", fic(iss, "", "claims['sub'] matches 'nope'"), gh, report.Denied},
		{"flexible unsupported op on id", fic(iss, "", "claims['sub'] matches '*' and claims['repository_id'] matches '2*'"), gh, report.CannotEvaluate},
		{"flexible unsupported claim", fic(iss, "", "claims['sub'] matches '*' and claims['repository_id'] eq '2000002' and claims['actor'] eq 'octocat'"), gh, report.CannotEvaluate},
		{"flexible unparseable", fic(iss, "", "claims['sub'] matches '*' or claims['repository_id'] eq '2000002'"), gh, report.CannotEvaluate},
		{"flexible unparseable but issuer wrong", fic("https://example.com", "", "claims['sub'] or"), gh, report.Denied},
		{"flexible unsupported issuer", fic("https://login.example.com", "", "claims['sub'] eq 'user-123'"), testjwt.With(testjwt.Generic(), "aud", "api://AzureADTokenExchange", "iss", "https://login.example.com"), report.CannotEvaluate},
		{"flexible non-string claim", fic(iss, "", "claims['sub'] matches '*' and claims['repository_id'] eq '2000002'"), testjwt.With(gh, "repository_id", 2000002), report.CannotEvaluate},
		{"gitlab flexible", fic("https://gitlab.com", "", "claims['sub'] matches 'project_path:octo-group/infra:*' and claims['project_id'] eq '4000004'"),
			testjwt.With(testjwt.GitLab(), "aud", "api://AzureADTokenExchange"), report.Allowed},
		{"gitlab project_id mismatch", fic("https://gitlab.com", "", "claims['sub'] matches 'project_path:octo-group/infra:*' and claims['project_id'] eq '9'"),
			testjwt.With(testjwt.GitLab(), "aud", "api://AzureADTokenExchange"), report.Denied},
		{"gitlab without project_id", fic("https://gitlab.com", "", "claims['sub'] matches 'project_path:octo-group/infra:*'"),
			testjwt.With(testjwt.GitLab(), "aud", "api://AzureADTokenExchange"), report.CannotEvaluate},
		{"gitlab without project_id but failing", fic("https://gitlab.com", "", "claims['sub'] matches 'project_path:other/*'"),
			testjwt.With(testjwt.GitLab(), "aud", "api://AzureADTokenExchange"), report.Denied},
		{"gitlab project_id subject without project_id", fic("https://gitlab.com", "", "claims['sub'] matches 'project_id:4000004:*'"),
			testjwt.With(testjwt.GitLab(), "aud", "api://AzureADTokenExchange", "sub", "project_id:4000004:ref_type:branch:ref:main"), report.CannotEvaluate},
		{"gitlab namespace_id instead of project_id", fic("https://gitlab.com", "", "claims['sub'] matches 'project_path:octo-group/infra:*' and claims['namespace_id'] eq '3000003'"),
			testjwt.With(testjwt.GitLab(), "aud", "api://AzureADTokenExchange"), report.CannotEvaluate},
		{"gitlab self-managed issuer", fic("https://gitlab.example.com", "", "claims['sub'] matches 'project_path:*' and claims['project_id'] eq '4000004'"),
			testjwt.With(testjwt.GitLab(), "aud", "api://AzureADTokenExchange", "iss", "https://gitlab.example.com"), report.Allowed},
		{"gitlab look-alike issuer", fic("https://gitlab.evil.example.com", "", "claims['sub'] matches 'project_path:*'"),
			testjwt.With(testjwt.GitLab(), "aud", "api://AzureADTokenExchange", "iss", "https://gitlab.evil.example.com"), report.CannotEvaluate},
		{"language version 2", strings.Replace(fic(iss, "", "claims['sub'] eq 'x' and claims['repository_id'] eq '2000002'"), `"languageVersion":1`, `"languageVersion":2`, 1), gh, report.CannotEvaluate},
		{"list: one matches", `{"value":[` + fic(iss, "nope", "") + `,` + fic(iss, sub, "") + `]}`, gh, report.Allowed},
		{"array: none match", `[` + fic(iss, "nope", "") + `,` + fic(iss, "nope2", "") + `]`, gh, report.Denied},
		{"ARM properties", `{"name":"c","properties":{"issuer":"` + iss + `","subject":"` + sub + `","audiences":["api://AzureADTokenExchange"]}}`, gh, report.Allowed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			creds, err := Parse([]byte(tc.doc))
			if err != nil {
				t.Fatal(err)
			}
			ev := Evaluate(creds, tok(t, tc.claims))
			if ev.Verdict != tc.want {
				t.Errorf("verdict %s (%s), want %s; groups %+v", ev.Verdict, ev.Reason, tc.want, ev.Groups)
			}
			if ev.Verdict != report.Allowed && len(ev.Hints) == 0 {
				t.Error("no hints for a refusal")
			}
		})
	}
}

func TestParseErrors(t *testing.T) {
	bad := map[string]string{
		"not JSON":             `{`,
		"string":               `"x"`,
		"empty list":           `[]`,
		"empty value":          `{"value":[]}`,
		"item not object":      `[1]`,
		"no issuer":            `{"audiences":["a"],"subject":"s"}`,
		"no audiences":         `{"issuer":"i","subject":"s"}`,
		"empty audiences":      `{"issuer":"i","audiences":[],"subject":"s"}`,
		"audience not string":  `{"issuer":"i","audiences":[1],"subject":"s"}`,
		"subject not string":   `{"issuer":"i","audiences":["a"],"subject":1}`,
		"neither":              `{"issuer":"i","audiences":["a"]}`,
		"both":                 `{"issuer":"i","audiences":["a"],"subject":"s","claimsMatchingExpression":{"value":"claims['sub'] eq 'x'","languageVersion":1}}`,
		"expression not obj":   `{"issuer":"i","audiences":["a"],"claimsMatchingExpression":"x"}`,
		"expression no value":  `{"issuer":"i","audiences":["a"],"claimsMatchingExpression":{"languageVersion":1}}`,
		"duplicate key":        `{"issuer":"i","issuer":"j","audiences":["a"],"subject":"s"}`,
		"oversized":            `{"x":"` + strings.Repeat("a", MaxBytes) + `"}`,
		"top-level number":     `1`,
		"value not array kept": `{"value":"x"}`,
	}
	for name, in := range bad {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(in)); err == nil {
				t.Fatal("parsed; want an error")
			}
		})
	}
}

func TestIgnoredFieldsAreReported(t *testing.T) {
	creds, err := Parse([]byte(`{"issuer":"i","audiences":["a"],"subject":"s","futureMatcher":"x"}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(creds[0].Ignored) != 1 || creds[0].Ignored[0] != "futureMatcher" {
		t.Fatalf("ignored = %v", creds[0].Ignored)
	}
}

func TestTestdataParse(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join("..", "..", "testdata", "azure", "*.json"))
	if len(files) == 0 {
		t.Fatal("no fixtures")
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Parse(b); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
}

func FuzzParseExpression(f *testing.F) {
	for _, s := range []string{
		"claims['sub'] matches 'repo:contoso/contoso-repo:ref:refs/heads/*' and claims['repository_id'] eq '456789'",
		"claims['sub'] eq 'x'",
		"claims['sub'] eq 'x' and claims['a'] matches '*?*'",
		"claims['",
		"' and '",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		x, err := ParseExpression(s)
		if err != nil {
			if !errors.Is(err, ErrExpression) {
				t.Fatalf("error does not wrap ErrExpression: %v", err)
			}
			return
		}
		if len(x) == 0 {
			t.Fatal("empty expression without error")
		}
		// A parsed expression renders back to the same text: the grammar has
		// exactly one spelling for each expression.
		if x.String() != s {
			t.Fatalf("round trip %q -> %q", s, x.String())
		}
		for _, c := range x {
			if c.Op != "eq" && c.Op != "matches" {
				t.Fatalf("operator %q", c.Op)
			}
			if strings.ContainsAny(c.Value, "'\\") {
				t.Fatalf("comparand %q has a quote or backslash", c.Value)
			}
		}
	})
}

func TestGitLabNotes(t *testing.T) {
	gl := testjwt.With(testjwt.GitLab(), "aud", "api://AzureADTokenExchange")
	cases := map[string]string{
		"claims['sub'] matches 'project_path:octo-group/infra:*'":                                            "must match project_id when the subject is name-based",
		"claims['sub'] matches '*' and claims['project_id'] eq '4000004' and claims['user_id'] eq '5000005'": "not documented consistently",
		"claims['sub'] matches '*' and claims['project_id'] matches '4*'":                                    "do not support matches on claim \"project_id\"",
	}
	for expr, want := range cases {
		creds, err := Parse([]byte(fic("https://gitlab.com", "", expr)))
		if err != nil {
			t.Fatal(err)
		}
		ev := Evaluate(creds, tok(t, gl))
		if ev.Verdict != report.CannotEvaluate {
			t.Errorf("%s: verdict %s, want cannot evaluate", expr, ev.Verdict)
		}
		found := false
		for _, h := range ev.Hints {
			if strings.Contains(h.Message, want) {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: no hint containing %q in %+v", expr, want, ev.Hints)
		}
	}
}
