package awspolicy

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/dyokto/saysno/internal/migrate"
	"github.com/dyokto/saysno/internal/report"
	"github.com/dyokto/saysno/internal/token"
)

var app = migrate.Repo{Owner: "org", OwnerID: "1", Name: "app", ID: "2"}

func rules(t *testing.T, statements ...string) []migrate.Rule {
	t.Helper()
	p, err := Parse([]byte(`{"Version":"2012-10-17","Statement":[` + strings.Join(statements, ",") + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	return MigrationRules(p)
}

// st builds a statement from "OPERATOR key value value..." conditions.
func st(effect string, conds ...string) string {
	block := map[string]map[string][]string{}
	for _, c := range conds {
		f := strings.Fields(c)
		if block[f[0]] == nil {
			block[f[0]] = map[string][]string{}
		}
		block[f[0]]["token.actions.githubusercontent.com:"+f[1]] = f[2:]
	}
	b, _ := json.Marshal(map[string]any{
		"Effect": effect, "Action": ActionAssume, "Condition": block,
		"Principal": map[string]string{"Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},
	})
	return string(b)
}

func withPrincipal(p string) string {
	return strings.Replace(st("Allow", "StringLike sub repo:org/app:*"),
		`{"Federated":"arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"}`, p, 1)
}

func TestMigration(t *testing.T) {
	const ref = ":ref:refs/heads/main"
	cases := []struct {
		name       string
		statements []string
		want       []string // "effect pattern suggestion"
	}{
		{"exact", []string{st("Allow", "StringEquals sub repo:org/app"+ref)}, []string{"breaks repo:org/app" + ref + " repo:org@1/app@2" + ref}},
		{"every repository of the owner", []string{st("Allow", "StringLike sub repo:org/*")}, []string{"breaks repo:org/* repo:org@1/*"}},
		{"wildcard over both names", []string{st("Allow", "StringLike sub repo:*"+ref)}, nil},
		{"wildcard owner", []string{st("Allow", "StringLike sub repo:org*/app*")}, nil},
		{"star in equals is literal", []string{st("Allow", "StringEquals sub repo:org/*")}, []string{"not_listed repo:org/* "}},
		{"question mark cannot be rewritten", []string{st("Allow", "StringLike sub repo:org/ap?:*")}, []string{"breaks repo:org/ap?:* "}},
		{"already immutable", []string{st("Allow", "StringEquals sub repo:org@1/app@2"+ref)}, nil},
		{"both forms in one condition", []string{st("Allow", "StringLike sub repo:org/app:* repo:org@1/app@2:*")}, nil},
		{"new form allows less", []string{st("Allow", "StringLike sub repo:org/app:* repo:org@1/app@2"+ref)}, []string{"breaks repo:org/app:* repo:org@1/app@2:*"}},
		{"both forms in two statements", []string{
			st("Allow", "StringLike sub repo:org/app:*"), st("Allow", "StringLike sub repo:org@1/app@2:*")}, nil},
		{"second statement asks for more", []string{
			st("Allow", "StringLike sub repo:org/app:*"), st("Allow", "StringLike sub repo:org@1/app@2:*", "StringEquals ref refs/heads/main")},
			[]string{"breaks repo:org/app:* repo:org@1/app@2:*"}},
		{"deny lapses", []string{st("Deny", "StringLike sub repo:org/app:pull_request")}, []string{"widens repo:org/app:pull_request repo:org@1/app@2:pull_request"}},
		{"deny everything else", []string{st("Deny", "StringNotLike sub repo:org/app:*")}, []string{"breaks repo:org/app:* repo:org@1/app@2:*"}},
		{"exclusion lapses", []string{st("Allow", "StringLike sub repo:org*", "StringNotLike sub repo:org/app:pull_request")},
			[]string{"widens repo:org/app:pull_request repo:org@1/app@2:pull_request"}},
		{"another repository's ID", []string{st("Allow", "StringLike sub repo:org/*", "StringEquals repository_id 99")}, nil},
		{"this repository's ID", []string{st("Allow", "StringLike sub repo:org/*", "StringEquals repository_id 2")}, []string{"breaks repo:org/* repo:org@1/*"}},
		{"letter case ignored", []string{st("Allow", "StringEqualsIgnoreCase sub repo:ORG/app"+ref)}, []string{"breaks repo:ORG/app" + ref + " "}},
		{"no sub condition", []string{st("Allow", "StringEquals repository_id 2")}, nil},
		{"repository not given", []string{st("Allow", "StringEquals sub repo:org/other"+ref)}, []string{"not_listed repo:org/other" + ref + " "}},
		{"customised template", []string{st("Allow", "StringLike sub repository_owner:org:*")}, []string{"cannot_evaluate repository_owner:org:* "}},
		{"policy variable", []string{st("Allow", "StringLike sub repo:${aws:username}/app:*")}, []string{"cannot_evaluate  "}},
		{"second statement in another order", []string{
			st("Allow", "StringLike sub repo:org/app:*", "StringEquals aud a b", "StringEquals ref x"),
			st("Allow", "StringEquals ref x", "StringEquals aud b a", "StringLike sub repo:org@1/app@2:*")}, nil},
		{"sub must be missing", []string{st("Allow", "Null sub true", "StringLike sub repo:org/app:*")}, nil},
		{"sub must be there", []string{st("Allow", "Null sub false", "StringLike sub repo:org/app:*")}, []string{"breaks repo:org/app:* repo:org@1/app@2:*"}},
		{"set operators and IfExists", []string{st("Allow", "ForAnyValue:StringLike sub repo:org/app:*"), st("Allow", "ForAllValues:StringLikeIfExists sub repo:org/app:*")},
			[]string{"breaks repo:org/app:* repo:org@1/app@2:*", "breaks repo:org/app:* repo:org@1/app@2:*"}},
		{"invalid Null", []string{st("Allow", "Null sub maybe")}, []string{"cannot_evaluate  "}},
		{"repository condition not evaluated", []string{st("Allow", "StringLike sub repo:org/*", "NumericEquals repository_id 99")}, []string{"breaks repo:org/* repo:org@1/*"}},
		{"unknown qualifier", []string{st("Allow", "ForSomeValues:StringLike sub repo:org/app:*")}, []string{"cannot_evaluate  "}},
		{"every AWS principal", []string{withPrincipal(`{"AWS":"*"}`)}, []string{"cannot_evaluate  "}},
		{"provider in another case", []string{withPrincipal(`{"Federated":"arn:aws:iam::111122223333:oidc-provider/Token.actions.githubusercontent.com"}`)}, []string{"cannot_evaluate  "}},
		{"enterprise issuer", []string{withPrincipal(`{"Federated":"arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com/octo"}`)}, []string{"cannot_evaluate  "}},
		{"unsupported operator", []string{st("Allow", "ArnLike sub repo:org/app:*")}, []string{"cannot_evaluate  "}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got []string
			for _, f := range migrate.Compare(rules(t, tc.statements...), []migrate.Repo{app}) {
				got = append(got, fmt.Sprintf("%s %s %s", f.Effect, f.Pattern, f.Suggestion))
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("got  %q\nwant %q", got, tc.want)
			}
		})
	}
}

func TestMigrationOtherProvider(t *testing.T) {
	s := strings.ReplaceAll(st("Allow", "StringLike sub repo:org/app:*"), "token.actions.githubusercontent.com", "gitlab.com")
	if got := rules(t, s); len(got) != 0 {
		t.Errorf("got %d rules, want none", len(got))
	}
}

// Compare must report every login that Evaluate allows before the switch and
// denies after it, and every one that only the switch lets in.
func TestMigrationAgreesWithEvaluate(t *testing.T) {
	rnd := rand.New(rand.NewPCG(3, 4))
	pick := func(list []string) string { return list[rnd.IntN(len(list))] }
	patterns := []string{
		"repo:org/app:*", "repo:org/app:ref:refs/heads/main", "repo:org/app:pull_request", "repo:org/*", "repo:org/app*",
		"repo:*", "repo:*:pull_request", "repo:org*", "repo:*/app:*", "repo:org/other:*", "repo:?rg/app:*",
		"repo:org@1/app@2:*", "repo:org@1/app@2:pull_request", "repo:org@1/*", "*",
	}
	contexts := []string{"ref:refs/heads/main", "ref:refs/heads/x", "pull_request", "environment:/app:x"}
	allowed := func(p *Policy, sub string) bool {
		tok := &token.Token{Claims: map[string]any{"iss": token.GitHubIssuer, "sub": sub, "aud": "a"}}
		return Evaluate(p, tok, NewContext(tok, nil)).Verdict == report.Allowed
	}
	breaks, widens := 0, 0
	for range 4000 {
		var sts []string
		for range 1 + rnd.IntN(3) {
			conds := []string{pick([]string{"StringLike", "StringEquals", "StringNotLike"}) + " sub " + pick(patterns) + " " + pick(patterns)}
			if rnd.IntN(3) == 0 {
				conds = append(conds, "StringNotEquals sub "+pick(patterns))
			}
			sts = append(sts, st(pick([]string{"Allow", "Allow", "Deny"}), conds...))
		}
		doc := `{"Version":"2012-10-17","Statement":[` + strings.Join(sts, ",") + `]}`
		p, err := Parse([]byte(doc))
		if err != nil {
			t.Fatal(err)
		}
		found := map[migrate.Effect]bool{}
		for _, f := range migrate.Compare(MigrationRules(p), []migrate.Repo{app}) {
			found[f.Effect] = true
		}
		for _, c := range contexts {
			before, after := allowed(p, "repo:org/app:"+c), allowed(p, "repo:org@1/app@2:"+c)
			if before && !after {
				breaks++
				if !found[migrate.Breaks] && !excludesNewForm(sts) {
					t.Fatalf("context %q stops working, not reported\n%s", c, doc)
				}
			}
			if !before && after && !strings.Contains(doc, "@") {
				widens++
				if !found[migrate.Widens] {
					t.Fatalf("context %q starts working, not reported\n%s", c, doc)
				}
			}
		}
	}
	if breaks < 200 || widens < 50 {
		t.Errorf("only %d breaks and %d widens were exercised", breaks, widens)
	}
}

// excludesNewForm reports whether a statement already shuts out immutable
// subjects by name. That is taken as intended and not reported.
func excludesNewForm(sts []string) bool {
	return slices.ContainsFunc(sts, func(s string) bool {
		return strings.Contains(s, "@") && (strings.Contains(s, `"Effect":"Deny"`) || strings.Contains(s, "StringNot"))
	})
}
