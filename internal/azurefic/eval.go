package azurefic

import (
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/dyokto/saysno/internal/diagnose"
	"github.com/dyokto/saysno/internal/glob"
	"github.com/dyokto/saysno/internal/report"
	"github.com/dyokto/saysno/internal/token"
)

// DefaultAudience is the audience Entra expects unless configured otherwise.
const DefaultAudience = "api://AzureADTokenExchange"

// Evaluation is the outcome for one token against a set of credentials.
type Evaluation struct {
	Verdict    report.Verdict
	Reason     string
	Groups     []report.Group
	Hints      []report.Hint
	NotChecked []string
}

// platform is a flexible FIC issuer family and the claims and operators it
// allows, per the "Issuer URLs, supported claims, and operators by
// platform" section of the flexible FIC documentation.
type platform struct {
	name     string
	ops      map[string][]string // claim -> allowed operators
	required [][]string          // each inner list: at least one of these claims must appear
	// unclear explains claims outside ops whose support the documentation
	// contradicts; they are still "cannot evaluate".
	unclear map[string]string
	// requiredNote replaces the generic note for a missing entry of
	// required, keyed by the entry's first claim.
	requiredNote map[string]string
}

func platformFor(iss string) (platform, bool) {
	switch {
	case iss == token.GitHubIssuer:
		return platform{
			name: "GitHub",
			ops: map[string][]string{
				"sub": {"eq", "matches"}, "job_workflow_ref": {"eq", "matches"},
				"repository_id": {"eq"}, "repository_owner_id": {"eq"},
			},
			required: [][]string{{"sub"}, {"repository_id", "repository_owner_id"}},
		}, true
	case iss == "https://app.terraform.io" || iss == "https://app.eu.terraform.io":
		return platform{name: "Terraform Cloud", ops: map[string][]string{"sub": {"eq", "matches"}}, required: [][]string{{"sub"}}}, true
	case isGitLabIssuer(iss):
		// The flexible FIC page requires sub and project_id when the subject
		// is name-based (project_path:...) and lists only those two claims.
		// The mutable subjects page
		// (https://learn.microsoft.com/en-us/entra/workload-id/workload-identities-federated-credential-mutable-subjects)
		// instead requires sub plus one of project_id, namespace_id or
		// user_id for any subject. sub with project_id satisfies both.
		const mutablePage = "the flexible credential page lists only sub and project_id for GitLab, the mutable subjects page also allows "
		return platform{
			name:     "GitLab",
			ops:      map[string][]string{"sub": {"eq", "matches"}, "project_id": {"eq"}},
			required: [][]string{{"sub"}, {"project_id"}},
			unclear: map[string]string{
				"namespace_id": mutablePage + "namespace_id; whether Entra accepts it is not documented consistently",
				"user_id":      mutablePage + "user_id; whether Entra accepts it is not documented consistently",
			},
			requiredNote: map[string]string{
				"project_id": "GitLab flexible credentials must match project_id when the subject is name-based (project_path:...), " +
					"and the documentation disagrees on whether a project_id: subject needs it; Entra may reject this expression",
			},
		}, true
	}
	return platform{}, false
}

// isGitLabIssuer accepts https://gitlab.com and https://gitlab.<x>.com|.ca.
func isGitLabIssuer(iss string) bool {
	u, err := url.Parse(iss)
	if err != nil || u.Scheme != "https" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Port() != "" {
		return false
	}
	h := u.Hostname()
	if h == "gitlab.com" {
		return true
	}
	mid, ok := strings.CutPrefix(h, "gitlab.")
	if !ok {
		return false
	}
	for _, tld := range []string{".com", ".ca"} {
		if name, ok := strings.CutSuffix(mid, tld); ok && name != "" && !strings.Contains(name, ".") {
			return true
		}
	}
	return false
}

// Evaluate decides whether Entra would accept tok under any of creds.
// Issuer, subject and audience comparisons are exact and case-sensitive.
func Evaluate(creds []Credential, tok *token.Token) Evaluation {
	var ev Evaluation
	statuses := make([]report.Tri, 0, len(creds))
	for i, c := range creds {
		g := evalOne(i, c, tok)
		ev.Groups = append(ev.Groups, g)
		statuses = append(statuses, g.Status)
	}
	switch report.Or(statuses...) {
	case report.Pass:
		ev.Verdict, ev.Reason = report.Allowed, "a federated identity credential matches the token"
	case report.Fail:
		ev.Verdict, ev.Reason = report.Denied, "no federated identity credential matches the token"
	default:
		ev.Verdict, ev.Reason = report.CannotEvaluate, "no credential matches outright, and at least one cannot be evaluated"
	}
	if ev.Verdict != report.Allowed {
		ev.Hints = hints(creds, ev.Groups, tok)
	}
	ev.NotChecked = []string{
		"that the application or user-assigned managed identity the client asked for is the one these credentials belong to",
		"Conditional Access for workload identities and other tenant policies",
	}
	return ev
}

func groupName(i int, c Credential) string {
	n := fmt.Sprintf("Credential[%d]", i)
	if c.Name != "" {
		n += " " + c.Name
	}
	if c.Expr != nil || c.ExprErr != nil {
		n += " (flexible)"
	}
	return n
}

func evalOne(i int, c Credential, tok *token.Token) report.Group {
	g := report.Group{Name: groupName(i, c)}
	iss := report.Check{Kind: "issuer", Label: "issuer", Expected: []string{c.Issuer}, Actual: []string{tok.Issuer()}}
	iss.Status = report.FromBool(c.Issuer == tok.Issuer())
	g.Checks = append(g.Checks, iss)

	aud, ok := tok.Audience()
	ac := report.Check{Kind: "audience", Label: "audiences", Expected: c.Audiences, Actual: aud}
	switch {
	case !ok:
		ac.Status, ac.Note = report.Fail, "token has no usable aud claim"
	default:
		ac.Status = report.Fail
		for _, want := range c.Audiences {
			if slices.Contains(aud, want) {
				ac.Status = report.Pass
			}
		}
	}
	g.Checks = append(g.Checks, ac)

	switch {
	case c.Subject != "":
		sc := report.Check{Kind: "subject", Label: "subject", Operator: "eq", Expected: []string{c.Subject}, Actual: []string{tok.Subject()}}
		sc.Status = report.FromBool(c.Subject == tok.Subject())
		g.Checks = append(g.Checks, sc)
	case c.ExprErr != nil:
		g.Checks = append(g.Checks, report.Check{Kind: "expression", Label: "claimsMatchingExpression", Expected: []string{c.ExprRaw},
			Status: report.Unknown, Note: c.ExprErr.Error()})
	default:
		g.Checks = append(g.Checks, exprChecks(c, tok)...)
	}
	ts := make([]report.Tri, len(g.Checks))
	for j, ch := range g.Checks {
		ts[j] = ch.Status
	}
	g.Status = report.And(ts...)
	return g
}

func exprChecks(c Credential, tok *token.Token) []report.Check {
	plat, ok := platformFor(c.Issuer)
	if !ok {
		return []report.Check{{Kind: "expression", Label: "claimsMatchingExpression", Expected: []string{c.ExprRaw}, Status: report.Unknown,
			Note: "flexible credentials are documented for GitHub, GitLab and Terraform Cloud issuers only; " + c.Issuer + " is none of them"}}
	}
	var out []report.Check
	seen := map[string]bool{}
	for _, cl := range c.Expr {
		seen[cl.Claim] = true
		ch := report.Check{Kind: "expression", Label: fmt.Sprintf("claims['%s'] %s", cl.Claim, cl.Op), Operator: cl.Op, Key: cl.Claim, Expected: []string{cl.Value}}
		allowed, known := plat.ops[cl.Claim]
		if !known || !slices.Contains(allowed, cl.Op) {
			ch.Status = report.Unknown
			ch.Note = fmt.Sprintf("%s flexible credentials do not support %s on claim %q; Entra would reject this expression", plat.name, cl.Op, cl.Claim)
			if why, ok := plat.unclear[cl.Claim]; ok && !known {
				ch.Note = fmt.Sprintf("%s on claim %q: %s", cl.Op, cl.Claim, why)
			}
			out = append(out, ch)
			continue
		}
		raw, has := tok.Claims[cl.Claim]
		if !has {
			ch.Status, ch.Note = report.Fail, "token has no "+cl.Claim+" claim"
			out = append(out, ch)
			continue
		}
		v, isStr := raw.(string)
		if !isStr {
			ch.Status, ch.Note = report.Unknown, "claim "+cl.Claim+" is not a string; how Entra compares it is not documented"
			out = append(out, ch)
			continue
		}
		ch.Actual = []string{v}
		if cl.Op == "eq" {
			ch.Status = report.FromBool(v == cl.Value)
		} else {
			ch.Status = report.FromBool(glob.Match(cl.Value, v))
		}
		out = append(out, ch)
	}
	for _, req := range plat.required {
		found := false
		for _, r := range req {
			if seen[r] {
				found = true
			}
		}
		if !found {
			note := fmt.Sprintf("%s flexible credentials must match %s; Entra would reject this expression", plat.name, strings.Join(req, " or "))
			if n, ok := plat.requiredNote[req[0]]; ok {
				note = n
			}
			out = append(out, report.Check{Kind: "expression", Label: "required claims", Expected: req, Status: report.Unknown, Note: note})
		}
	}
	return out
}

func hints(creds []Credential, groups []report.Group, tok *token.Token) []report.Hint {
	var hs []report.Hint
	issOK, audOK := false, false
	for i, g := range groups {
		if g.Checks[0].Status == report.Pass {
			issOK = true
		}
		if g.Checks[0].Status == report.Pass && g.Checks[1].Status == report.Pass {
			audOK = true
		}
		if g.Checks[0].Status != report.Pass || g.Checks[1].Status != report.Pass {
			continue
		}
		c := creds[i]
		for _, ch := range g.Checks[2:] {
			switch {
			case ch.Status == report.Unknown:
				hs = append(hs, report.Hint{Kind: "cannot_evaluate", Message: g.Name + ": " + ch.Note})
			case ch.Status == report.Fail && ch.Kind == "subject":
				hs = append(hs, report.Hint{Kind: "subject", Message: g.Name + ": subject does not match; Entra reports AADSTS700213 (no matching federated identity record for the assertion subject)."})
				hs = append(hs, diagnose.Subject(tok, []string{c.Subject}, diagnose.Exact)...)
			case ch.Status == report.Fail && ch.Key == "sub":
				m := diagnose.Exact
				if ch.Operator == "matches" {
					m = diagnose.Wildcard
				}
				hs = append(hs, report.Hint{Kind: "expression", Message: fmt.Sprintf("%s: %s %q fails for sub %q; Entra reports AADSTS700213.", g.Name, ch.Label, ch.Expected[0], tok.Subject())})
				hs = append(hs, diagnose.Subject(tok, ch.Expected, m)...)
			case ch.Status == report.Fail:
				msg := fmt.Sprintf("%s: %s %q fails", g.Name, ch.Label, ch.Expected[0])
				if len(ch.Actual) > 0 {
					msg += fmt.Sprintf("; the token has %q", ch.Actual[0])
				} else if ch.Note != "" {
					msg += "; " + ch.Note
				}
				hs = append(hs, report.Hint{Kind: "expression", Message: msg + "."})
			}
		}
	}
	if !issOK {
		var have []string
		for _, c := range creds {
			have = append(have, c.Issuer)
		}
		h := report.Hint{Kind: "issuer", Message: fmt.Sprintf("No credential has issuer %q (configured: %s). Entra reports AADSTS700211. The comparison is exact, including a trailing slash.",
			tok.Issuer(), strings.Join(have, ", "))}
		for _, c := range creds {
			if strings.TrimSuffix(c.Issuer, "/") == strings.TrimSuffix(tok.Issuer(), "/") {
				h.Suggestion = `"issuer": "` + tok.Issuer() + `"`
			}
		}
		hs = append(hs, h)
	} else if !audOK {
		aud, _ := tok.Audience()
		hs = append(hs, report.Hint{Kind: "audience", Message: fmt.Sprintf("The credentials for this issuer expect audience %s, the token has %q. Entra reports AADSTS700212. azure/login requests %s by default (`audience` input).",
			audList(creds, tok.Issuer()), aud, DefaultAudience)})
	}
	return hs
}

func audList(creds []Credential, iss string) string {
	var out []string
	for _, c := range creds {
		if c.Issuer == iss {
			out = append(out, c.Audiences...)
		}
	}
	return fmt.Sprintf("%q", out)
}
