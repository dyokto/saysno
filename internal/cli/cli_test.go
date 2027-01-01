package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dyokto/saysno/internal/report"
	"github.com/dyokto/saysno/internal/testjwt"
)

var update = flag.Bool("update", false, "rewrite testdata/tokens, testdata/jwks.json and testdata/golden")

// fixtureTokens are the synthetic tokens under testdata/tokens.
func fixtureTokens() map[string]string {
	gh := testjwt.GitHub()
	return map[string]string{
		"github-immutable.jwt": testjwt.Sign(gh),
		"github-name.jwt":      testjwt.Sign(testjwt.With(gh, "sub", "repo:octo-org/deploy-app:ref:refs/heads/main")),
		"github-environment.jwt": testjwt.Sign(testjwt.With(gh,
			"sub", "repo:octo-org@1000001/deploy-app@2000002:environment:production", "environment", "production")),
		"github-azure.jwt":     testjwt.Sign(testjwt.With(gh, "aud", "api://AzureADTokenExchange")),
		"github-expired.jwt":   testjwt.Sign(testjwt.With(gh, "exp", testjwt.IssuedAt+30)),
		"gitlab.jwt":           testjwt.Sign(testjwt.GitLab()),
		"kubernetes.jwt":       testjwt.Sign(testjwt.Kubernetes()),
		"generic.jwt":          testjwt.Sign(testjwt.Generic()),
		"multi-aud-no-azp.jwt": testjwt.Sign(testjwt.With(testjwt.Generic(), "azp", nil)),
		"aws-outbound.jwt":     testjwt.Sign(testjwt.AWSOutbound()),
		"wit.jwt":              testjwt.SignWithHeader(testjwt.WITHeader(), testjwt.WIT()),
	}
}

func repoRoot(t *testing.T) {
	t.Helper()
	t.Chdir(filepath.Join("..", ".."))
}

func checkFile(t *testing.T, path string, want []byte) {
	t.Helper()
	if *update {
		if err := os.WriteFile(path, want, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run go test ./internal/cli -update)", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s is out of date; run go test ./internal/cli -update\n--- got\n%s\n--- want\n%s", path, got, want)
	}
}

func TestFixtureFiles(t *testing.T) {
	repoRoot(t)
	for name, tok := range fixtureTokens() {
		checkFile(t, filepath.Join("testdata", "tokens", name), []byte(tok+"\n"))
	}
	checkFile(t, filepath.Join("testdata", "jwks.json"), testjwt.JWKS())
}

func testEnv(stdin string) (Env, *bytes.Buffer, *bytes.Buffer) {
	var out, errb bytes.Buffer
	return Env{
		Stdin:      strings.NewReader(stdin),
		Stdout:     &out,
		Stderr:     &errb,
		StdinIsTTY: stdin == "",
		Getenv:     func(string) string { return "" },
		Now:        func() time.Time { return time.Date(2026, 12, 3, 9, 1, 0, 0, time.UTC) },
		HTTPClient: http.DefaultClient,
		Version:    "test",
	}, &out, &errb
}

func TestGolden(t *testing.T) {
	repoRoot(t)
	cases := []struct {
		name string
		args []string
		code int
	}{
		{"aws-immutable-sub-vs-name-policy", []string{"check", "--policy", "testdata/aws/trust-name-form.json", "testdata/tokens/github-immutable.jwt"}, 1},
		{"aws-name-sub-vs-immutable-policy", []string{"check", "--policy", "testdata/aws/trust-immutable.json", "testdata/tokens/github-name.jwt"}, 1},
		{"aws-allowed", []string{"check", "--policy", "testdata/aws/trust-immutable.json", "testdata/tokens/github-immutable.jwt"}, 0},
		{"aws-get-role-encoded", []string{"check", "--policy", "testdata/aws/get-role-encoded.json", "testdata/tokens/github-immutable.jwt"}, 0},
		{"aws-explicit-deny", []string{"check", "--policy", "testdata/aws/trust-deny.json", "testdata/tokens/github-immutable.jwt"}, 1},
		{"aws-environment", []string{"check", "--policy", "testdata/aws/trust-immutable.json", "testdata/tokens/github-environment.jwt"}, 1},
		{"aws-eks", []string{"check", "--policy", "testdata/aws/trust-eks.json", "testdata/tokens/kubernetes.jwt"}, 1},
		{"aws-wrong-issuer", []string{"check", "--policy", "testdata/aws/trust-immutable.json", "testdata/tokens/gitlab.jwt"}, 1},
		{"aws-expired", []string{"check", "--policy", "testdata/aws/trust-immutable.json", "testdata/tokens/github-expired.jwt"}, 1},
		{"aws-json", []string{"check", "--json", "--policy", "testdata/aws/trust-name-form.json", "testdata/tokens/github-immutable.jwt"}, 1},
		{"aws-verified", []string{"check", "--verify-jwks", "testdata/jwks.json", "--policy", "testdata/aws/trust-immutable.json", "testdata/tokens/github-immutable.jwt"}, 0},
		{"aws-outbound", []string{"check", "--policy", "testdata/aws/trust-immutable.json", "testdata/tokens/aws-outbound.jwt"}, 1},
		{"aws-oaud-second-value", []string{"check", "--policy", "testdata/aws/trust-oaud.json", "testdata/tokens/generic.jwt"}, 1},
		{"aws-multi-aud-azp", []string{"check", "--policy", "testdata/aws/trust-sub-only.json", "testdata/tokens/generic.jwt"}, 0},
		{"aws-multi-aud-no-azp", []string{"check", "--policy", "testdata/aws/trust-sub-only.json", "testdata/tokens/multi-aud-no-azp.jwt"}, 1},
		{"azure-wit", []string{"check", "--policy", "testdata/azure/fic-subject.json", "testdata/tokens/wit.jwt"}, 1},
		{"azure-subject", []string{"check", "--policy", "testdata/azure/fic-subject.json", "testdata/tokens/github-azure.jwt"}, 1},
		{"azure-flexible", []string{"check", "--policy", "testdata/azure/fic-flexible.json", "testdata/tokens/github-azure.jwt"}, 1},
		{"azure-list", []string{"check", "--policy", "testdata/azure/fic-list.json", "testdata/tokens/github-azure.jwt"}, 0},
		{"aws-allowed-json", []string{"check", "--json", "--policy", "testdata/aws/trust-immutable.json", "testdata/tokens/github-immutable.jwt"}, 0},
		{"azure-json", []string{"check", "--json", "--policy", "testdata/azure/fic-flexible.json", "testdata/tokens/github-azure.jwt"}, 1},
		{"cannot-evaluate-json", []string{"check", "--json", "--policy", "testdata/aws/trust-immutable.json", "x.y.z"}, 2},
		{"decode-json", []string{"decode", "testdata/tokens/github-immutable.jwt"}, 0},
		{"reverse-json", []string{"reverse", "--json", "--policy", "testdata/aws/trust-broad.json"}, 1},
		{"reverse-broad", []string{"reverse", "--policy", "testdata/aws/trust-broad.json"}, 1},
		{"reverse-immutable", []string{"reverse", "--policy", "testdata/aws/trust-immutable.json", "--issuer", "github"}, 0},
		{"migrate", []string{"migrate", "--repos", "testdata/migrate/repos.json", "testdata/migrate/policies"}, 1},
		{"migrate-json", []string{"migrate", "--json", "--repos", "testdata/migrate/repos.json", "testdata/migrate/policies"}, 1},
		{"migrate-clean", []string{"migrate", "--repos", "testdata/migrate/repos.json", "testdata/aws/trust-immutable.json"}, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env, out, errb := testEnv("")
			code := Run(context.Background(), tc.args, env)
			if code != tc.code {
				t.Errorf("exit code = %d, want %d\nstderr: %s\nstdout:\n%s", code, tc.code, errb, out)
			}
			ext := ".txt"
			if strings.Contains(tc.name, "json") {
				ext = ".json"
			}
			checkFile(t, filepath.Join("testdata", "golden", tc.name+ext), out.Bytes())
		})
	}
}

func TestJSONSchema(t *testing.T) {
	repoRoot(t)
	env, out, _ := testEnv("")
	code := Run(context.Background(), []string{"check", "--json", "--policy", "testdata/aws/trust-name-form.json", "testdata/tokens/github-immutable.jwt"}, env)
	if code != 1 {
		t.Fatalf("exit %d", code)
	}
	var r report.Result
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	if r.Schema != "saysno.result/v1" || r.Verdict != report.Denied {
		t.Fatalf("schema %q verdict %q", r.Schema, r.Verdict)
	}
	found := false
	for _, h := range r.Hints {
		if h.Kind == "immutable_sub" && h.Suggestion == "repo:octo-org@1000001/deploy-app@2000002:ref:refs/heads/main" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no immutable_sub hint with the rewritten pattern: %+v", r.Hints)
	}
}

func TestTokenSources(t *testing.T) {
	repoRoot(t)
	tok := fixtureTokens()["github-immutable.jwt"]
	policy := "testdata/aws/trust-immutable.json"
	cases := []struct {
		name  string
		args  []string
		stdin string
		code  int
	}{
		{"argument", []string{"check", "--policy", policy, tok}, "", 0},
		{"flags after argument", []string{"check", tok, "--policy", policy}, "", 0},
		{"stdin implicit", []string{"check", "--policy", policy}, tok + "\n", 0},
		{"stdin dash", []string{"check", "--policy", policy, "--token-file", "-"}, tok, 0},
		{"file flag", []string{"check", "--policy", policy, "--token-file", "testdata/tokens/github-immutable.jwt"}, "", 0},
		{"no token on a terminal", []string{"check", "--policy", policy}, "", 2},
		{"two tokens", []string{"check", "--policy", policy, tok, tok}, "", 2},
		{"argument and file", []string{"check", "--policy", policy, "--token-file", "x", tok}, "", 2},
		{"no policy", []string{"check", tok}, "", 2},
		{"missing policy file", []string{"check", "--policy", "testdata/nope.json", tok}, "", 2},
		{"bad --at", []string{"check", "--at", "yesterday", "--policy", policy, tok}, "", 2},
		{"bad --type", []string{"check", "--type", "gcp", "--policy", policy, tok}, "", 2},
		{"bad --context", []string{"check", "--context", "novalue", "--policy", policy, tok}, "", 2},
		{"malformed token", []string{"check", "--policy", policy, "not.a.jwt"}, "", 2},
		{"JWE", []string{"check", "--policy", policy, "a.b.c.d.e"}, "", 2},
		{"policy is a token", []string{"check", "--policy", "testdata/tokens/github-immutable.jwt", tok}, "", 2},
		{"unknown command", []string{"explain"}, "", 2},
		{"no command", nil, "", 2},
		{"version", []string{"version"}, "", 0},
		{"decode", []string{"decode", tok}, "", 0},
		{"decode malformed", []string{"decode", "x.y"}, "", 2},
		{"reverse azure input", []string{"reverse", "--policy", "testdata/azure/fic-subject.json"}, "", 2},
		{"reverse no policy", []string{"reverse"}, "", 2},
		{"expired at a later --at", []string{"check", "--at", "2100-01-01T00:00:00Z", "--policy", policy, tok}, "", 1},
		{"context supplied", []string{"check", "--context", "aws:SourceIp=192.0.2.1", "--policy", policy, tok}, "", 0},
		{"plain http JWKS refused", []string{"check", "--verify-jwks", "http://example.com/jwks", "--policy", policy, tok}, "", 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env, out, errb := testEnv(tc.stdin)
			if code := Run(context.Background(), tc.args, env); code != tc.code {
				t.Errorf("exit %d, want %d\nstderr: %s\nstdout: %s", code, tc.code, errb, out)
			}
		})
	}
}

func TestCannotEvaluateJSON(t *testing.T) {
	repoRoot(t)
	env, out, _ := testEnv("")
	code := Run(context.Background(), []string{"check", "--json", "--policy", "testdata/aws/trust-immutable.json", "x.y.z"}, env)
	if code != 2 {
		t.Fatalf("exit %d", code)
	}
	var r report.Result
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if r.Verdict != report.CannotEvaluate || r.Reason == "" {
		t.Fatalf("verdict %q reason %q", r.Verdict, r.Reason)
	}
}

func TestVerifyJWKSOverHTTPS(t *testing.T) {
	repoRoot(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(testjwt.JWKS())
	}))
	defer srv.Close()
	tok := fixtureTokens()["github-immutable.jwt"]
	env, out, errb := testEnv("")
	env.HTTPClient = srv.Client()
	if code := Run(context.Background(), []string{"check", "--verify-jwks", srv.URL, "--policy", "testdata/aws/trust-immutable.json", tok}, env); code != 0 {
		t.Fatalf("exit %d: %s %s", code, errb, out)
	}

	// A token signed by someone else must be denied once verification is on.
	parts := strings.Split(tok, ".")
	forged := parts[0] + "." + parts[1] + "." + strings.Repeat("A", len(parts[2]))
	env, out, _ = testEnv("")
	env.HTTPClient = srv.Client()
	if code := Run(context.Background(), []string{"check", "--verify-jwks", srv.URL, "--policy", "testdata/aws/trust-immutable.json", forged}, env); code != 1 {
		t.Fatalf("forged token: exit %d\n%s", code, out)
	}
	if !strings.Contains(out.String(), "INVALID") {
		t.Fatalf("output does not flag the signature:\n%s", out)
	}
}

func TestColorOnlyOnTTY(t *testing.T) {
	repoRoot(t)
	args := []string{"check", "--policy", "testdata/aws/trust-immutable.json", "testdata/tokens/github-immutable.jwt"}
	env, out, _ := testEnv("")
	env.StdoutIsTTY = true
	Run(context.Background(), args, env)
	if !strings.Contains(out.String(), "\x1b[") {
		t.Error("no colour on a terminal")
	}
	env, out, _ = testEnv("")
	env.StdoutIsTTY = true
	env.Getenv = func(k string) string {
		if k == "NO_COLOR" {
			return "1"
		}
		return ""
	}
	Run(context.Background(), args, env)
	if strings.Contains(out.String(), "\x1b[") {
		t.Error("colour despite NO_COLOR")
	}
	env, out, _ = testEnv("")
	Run(context.Background(), args, env)
	if strings.Contains(out.String(), "\x1b[") {
		t.Error("colour when stdout is not a terminal")
	}
}

// decode and check --json both carry the preflight code, and a token that
// is not inbound puts its fix first.
func TestPreflightJSON(t *testing.T) {
	repoRoot(t)
	cases := []struct {
		name string
		args []string
		code string
	}{
		{"decode inbound", []string{"decode", "testdata/tokens/github-immutable.jwt"}, "inbound"},
		{"decode WIT", []string{"decode", "testdata/tokens/wit.jwt"}, "wit"},
		{"decode AWS outbound", []string{"decode", "testdata/tokens/aws-outbound.jwt"}, "aws_outbound"},
		{"decode bare claims", []string{"decode", "testdata/tokens/generic.jwt"}, "ambiguous"},
		{"check AWS outbound", []string{"check", "--json", "--policy", "testdata/aws/trust-immutable.json",
			"testdata/tokens/aws-outbound.jwt"}, "aws_outbound"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env, out, errb := testEnv("")
			Run(context.Background(), tc.args, env)
			var got struct {
				Preflight report.Preflight `json:"preflight"`
				Hints     []report.Hint    `json:"hints"`
			}
			if err := json.Unmarshal(out.Bytes(), &got); err != nil {
				t.Fatalf("%v\nstderr: %s", err, errb)
			}
			if got.Preflight.Code != tc.code {
				t.Fatalf("preflight code %q, want %q", got.Preflight.Code, tc.code)
			}
			if tc.args[0] == "check" && (len(got.Hints) == 0 || got.Hints[0].Kind != "preflight_"+tc.code) {
				t.Fatalf("preflight hint is not first: %+v", got.Hints)
			}
		})
	}
}

// An azp that cannot be read must not leave a matching policy allowed.
func TestSeveralAudUnreadableAzp(t *testing.T) {
	repoRoot(t)
	for _, azp := range []any{"", []any{"client-a"}} {
		env, out, _ := testEnv("")
		tok := testjwt.Sign(testjwt.With(testjwt.Generic(), "azp", azp))
		code := Run(context.Background(), []string{"check", "--policy", "testdata/aws/trust-sub-only.json", tok}, env)
		if code != ExitTrouble {
			t.Errorf("azp %v: exit %d, want %d\n%s", azp, code, ExitTrouble, out)
		}
	}
}
