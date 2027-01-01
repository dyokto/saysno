package awspolicy

import (
	"fmt"
	"slices"
	"strings"

	"github.com/dyokto/saysno/internal/migrate"
	"github.com/dyokto/saysno/internal/report"
	"github.com/dyokto/saysno/internal/token"
)

// MigrationRules returns the statements of p that trust GitHub Actions and
// compare its sub claim.
func MigrationRules(p *Policy) []migrate.Rule {
	gh := githubEvaluator(p, migrate.Repo{})
	var out []migrate.Rule
	for _, st := range p.Statements {
		if actionCheck(st, ActionAssume).Status == report.Fail {
			continue
		}
		pc := gh.principal(st.Principal)
		if pc.Status == report.Fail {
			if slices.ContainsFunc(st.Principal.Federated, func(f string) bool {
				return strings.HasPrefix(strings.ToLower(providerOf(f)), gh.ctx.Provider+"/")
			}) {
				out = append(out, migrate.Rule{Name: statementName(st), Unknown: migrate.EnterpriseIssuer})
			}
			continue
		}
		r := migrate.Rule{Name: statementName(st), Deny: st.Effect == "Deny"}
		rest := []string{fmt.Sprintf("%q", st.Principal.Federated), fmt.Sprint(st.Principal.Wildcard)}
		var byRepo []Condition
		never := false
		for _, cd := range st.Conditions {
			key := strings.ToLower(strings.TrimPrefix(strings.ToLower(cd.Key), strings.ToLower(gh.ctx.Provider)+":"))
			if key == "sub" {
				if cd.Base == "Null" && gh.condition(cd).Status != report.Unknown {
					// sub is always there, so "true" never holds.
					never = never || strings.EqualFold(cd.Values[0], "true")
					continue
				}
				mc, why := gh.migrationCondition(cd)
				if why != "" {
					r.Unknown = cd.Operator + " " + cd.Key + ": " + why
				}
				r.Conditions = append(r.Conditions, mc)
				continue
			}
			rest = append(rest, fmt.Sprintf("%s %s %q", cd.Operator, strings.ToLower(cd.Key), slices.Sorted(slices.Values(cd.Values))))
			switch key {
			case "repository", "repository_id", "repository_owner_id":
				byRepo = append(byRepo, cd)
			}
		}
		if never || len(r.Conditions) == 0 {
			continue
		}
		if pc.Status == report.Unknown {
			r.Unknown = pc.Note
		}
		slices.Sort(rest[2:])
		r.Rest = strings.Join(rest, "\n")
		r.Applies = func(repo migrate.Repo) bool {
			e := githubEvaluator(p, repo)
			for _, cd := range byRepo {
				if e.condition(cd).Status == report.Fail {
					return false
				}
			}
			return true
		}
		out = append(out, r)
	}
	return out
}

// githubEvaluator evaluates conditions with only the claims that identify
// repo.
func githubEvaluator(p *Policy, repo migrate.Repo) *evaluator {
	claims := map[string]any{"iss": token.GitHubIssuer}
	if repo != (migrate.Repo{}) {
		claims["repository"] = repo.FullName()
		claims["repository_id"] = repo.ID
		claims["repository_owner_id"] = repo.OwnerID
	}
	tok := &token.Token{Claims: claims}
	return &evaluator{p: p, tok: tok, ctx: NewContext(tok, nil)}
}

func (e *evaluator) migrationCondition(cd Condition) (migrate.Condition, string) {
	mc := migrate.Condition{Operator: cd.Operator}
	switch cd.Base {
	case "StringEquals", "StringEqualsIgnoreCase", "StringLike":
	case "StringNotEquals", "StringNotEqualsIgnoreCase", "StringNotLike":
		mc.Negated = true
	default:
		return mc, "operator " + cd.Base + " is not compared"
	}
	if cd.Qualifier != "" && cd.Qualifier != "ForAnyValue" && cd.Qualifier != "ForAllValues" {
		return mc, "unknown set qualifier " + cd.Qualifier
	}
	mc.Wildcard = strings.HasSuffix(cd.Base, "Like")
	mc.Fold = strings.HasSuffix(cd.Base, "IgnoreCase")
	for _, v := range cd.Values {
		g, note := e.resolve(v, mc.Wildcard)
		if g == nil {
			return mc, note
		}
		mc.Patterns = append(mc.Patterns, migrate.Pattern{Text: v, Glob: g})
	}
	return mc, ""
}
