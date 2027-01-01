package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const oneRepo = `{"id": 2000002, "full_name": "octo-org/deploy-app", "owner": {"id": 1000001}}`

func TestMigrateInputs(t *testing.T) {
	repoRoot(t)
	fic := func(expr string) string {
		return `{"name":"f","issuer":"https://token.actions.githubusercontent.com","audiences":["a"],"claimsMatchingExpression":{"languageVersion":1,"value":"` + expr + `"}}`
	}
	const exact = `{"issuer":"https://token.actions.githubusercontent.com","audiences":["a"],"subject":"repo:octo-org/deploy-app:pull_request"}`
	const exactNew = `{"issuer":"https://token.actions.githubusercontent.com","audiences":["a"],"subject":"repo:octo-org@1000001/deploy-app@2000002:pull_request"}`
	cases := []struct {
		name, repos, policy string
		code                int
		want                string
	}{
		{"slurped pages", "[[" + oneRepo + "],[]]", exact, 1, "1 break"},
		{"one repository", oneRepo, exact, 1, "add   repo:octo-org@1000001/deploy-app@2000002:pull_request"},
		{"second credential has the new subject", oneRepo, "[" + exact + "," + exactNew + "]", 0, "0 break"},
		{"second credential for another audience", oneRepo, "[" + exact + "," + strings.Replace(exactNew, `["a"]`, `["b"]`, 1) + "]", 1, "1 break"},
		{"flexible", oneRepo, fic("claims['sub'] matches 'repo:octo-org/*' and claims['repository_owner_id'] eq '1000001'"), 1, "add   repo:octo-org@1000001/*"},
		{"flexible, another repository", oneRepo, fic("claims['sub'] matches 'repo:octo-org/*' and claims['repository_id'] eq '7'"), 0, "0 break"},
		{"flexible, rejected by Entra", oneRepo, fic("claims['sub'] matches 'repo:octo-org/*'"), 2, "UNKNOWN"},
		{"flexible, not parsed", oneRepo, fic("claims['sub'] or"), 2, "UNKNOWN"},
		{"enterprise issuer", oneRepo, strings.Replace(exact, `.com"`, `.com/octo"`, 1), 2, "UNKNOWN"},
		{"not a policy", oneRepo, `{"a":1}`, 2, "UNKNOWN"},
		{"not JSON", oneRepo, `{`, 2, "UNKNOWN"},
		{"role without a policy", oneRepo, `{"Roles":[1]}`, 2, "Roles[0]"},
		{"no IDs", `[{"full_name":"octo-org/deploy-app"}]`, exact, 2, "gh api orgs/ORG/repos"},
		{"no repositories", `[]`, exact, 2, "empty"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repos := filepath.Join(t.TempDir(), "repos.json")
			if err := os.WriteFile(repos, []byte(tc.repos), 0o600); err != nil {
				t.Fatal(err)
			}
			env, out, errb := testEnv(tc.policy)
			code := Run(context.Background(), []string{"migrate", "--repos", repos, "-"}, env)
			if all := out.String() + errb.String(); code != tc.code || !strings.Contains(all, tc.want) {
				t.Errorf("exit %d, want %d with %q\n%s", code, tc.code, tc.want, all)
			}
		})
	}
	for _, args := range [][]string{{"migrate"}, {"migrate", "--repos", "testdata/migrate/repos.json"}, {"migrate", "--repos", "testdata/migrate/repos.json", "missing"}, {"migrate", "--repos", "testdata/migrate/repos.json", t.TempDir()}} {
		env, _, errb := testEnv("")
		if code := Run(context.Background(), args, env); code != ExitTrouble || errb.Len() == 0 {
			t.Errorf("%v: exit %d, stderr %q", args, code, errb)
		}
	}
}
