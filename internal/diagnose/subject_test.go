package diagnose

import (
	"strings"
	"testing"

	"github.com/dyokto/saysno/internal/testjwt"
	"github.com/dyokto/saysno/internal/token"
)

func decode(t *testing.T, c map[string]any) *token.Token {
	t.Helper()
	tok, err := token.Decode(testjwt.Sign(c))
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestSubjectHints(t *testing.T) {
	cases := []struct {
		name    string
		claims  map[string]any
		pattern string
		match   MatchFunc
		kind    string
		text    string
	}{
		{"kubernetes namespace", testjwt.Kubernetes(), "system:serviceaccount:payment:api", Exact, "subject", "segment 3"},
		{"kubernetes case", testjwt.Kubernetes(), "system:serviceaccount:Payments:api", Exact, "subject", "letter case"},
		{"generic", testjwt.Generic(), "user-124", Exact, "subject", "segment 1"},
		{"github custom template", testjwt.With(testjwt.GitHub(), "sub", "repo:octo-org/app:job_workflow_ref:x"), "repo:octo-org/app:ref:refs/heads/main", Exact, "subject_context", "differs"},
		{"github not repo form", testjwt.With(testjwt.GitHub(), "sub", "job_workflow_ref:octo-org/app/.github/workflows/x.yml@refs/heads/main"), "repo:octo-org/app:*", Wildcard, "subject_template", "customised"},
		{"github tag vs branch", testjwt.With(testjwt.GitHub(), "sub", "repo:o/a:ref:refs/tags/v1"), "repo:o/a:ref:refs/heads/main", Exact, "subject_context", "tag"},
		{"github ids differ", testjwt.GitHub(), "repo:octo-org@9/deploy-app@2000002:*", Wildcard, "subject_id", "re-created"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hs := Subject(decode(t, tc.claims), []string{tc.pattern}, tc.match)
			for _, h := range hs {
				if h.Kind == tc.kind && strings.Contains(h.Message, tc.text) {
					return
				}
			}
			t.Errorf("no %s hint containing %q: %+v", tc.kind, tc.text, hs)
		})
	}
	if hs := Subject(decode(t, testjwt.Generic()), []string{"user-123"}, Exact); len(hs) != 0 {
		t.Errorf("hints for a matching subject: %+v", hs)
	}
}
