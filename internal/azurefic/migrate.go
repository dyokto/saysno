package azurefic

import (
	"fmt"
	"slices"
	"strings"

	"github.com/dyokto/saysno/internal/glob"
	"github.com/dyokto/saysno/internal/migrate"
	"github.com/dyokto/saysno/internal/report"
	"github.com/dyokto/saysno/internal/token"
)

// MigrationRules returns the credentials that trust GitHub Actions.
func MigrationRules(creds []Credential) []migrate.Rule {
	var out []migrate.Rule
	for i, c := range creds {
		if strings.HasPrefix(c.Issuer, token.GitHubIssuer+"/") {
			out = append(out, migrate.Rule{Name: groupName(i, c), Unknown: migrate.EnterpriseIssuer})
			continue
		}
		if c.Issuer != token.GitHubIssuer {
			continue
		}
		r := migrate.Rule{Name: groupName(i, c)}
		auds := slices.Sorted(slices.Values(c.Audiences))
		rest := []string{fmt.Sprintf("%q", auds)}
		switch {
		case c.Subject != "":
			r.Conditions = []migrate.Condition{{Operator: "subject", Patterns: []migrate.Pattern{{Text: c.Subject, Glob: glob.Literal(c.Subject)}}}}
		case c.ExprErr != nil:
			r.Unknown = c.ExprErr.Error()
		default:
			for _, ch := range exprChecks(c, repoToken(migrate.Repo{})) {
				if ch.Status == report.Unknown {
					r.Unknown = ch.Note
				}
			}
			for _, cl := range c.Expr {
				if cl.Claim != "sub" {
					rest = append(rest, Expression{cl}.String())
					continue
				}
				cd := migrate.Condition{Operator: cl.Op, Wildcard: cl.Op == "matches"}
				g := glob.Literal(cl.Value)
				if cd.Wildcard {
					g = glob.Compile(cl.Value)
				}
				cd.Patterns = []migrate.Pattern{{Text: cl.Value, Glob: g}}
				r.Conditions = append(r.Conditions, cd)
			}
			r.Applies = func(repo migrate.Repo) bool {
				for _, ch := range exprChecks(c, repoToken(repo)) {
					if ch.Status == report.Fail && (ch.Key == "repository_id" || ch.Key == "repository_owner_id") {
						return false
					}
				}
				return true
			}
		}
		slices.Sort(rest[1:])
		r.Rest = strings.Join(rest, "\n")
		out = append(out, r)
	}
	return out
}

func repoToken(repo migrate.Repo) *token.Token {
	return &token.Token{Claims: map[string]any{
		"iss": token.GitHubIssuer, "repository_id": repo.ID, "repository_owner_id": repo.OwnerID,
	}}
}
