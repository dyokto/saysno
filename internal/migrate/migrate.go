// Package migrate compares what trust policies accept before and after
// GitHub repositories switch to immutable OIDC subjects.
//
//	repo:octo-org/octo-repo:ref:refs/heads/main               (before)
//	repo:octo-org@123456/octo-repo@456789:ref:refs/heads/main (after)
//
// https://github.blog/changelog/2026-04-23-immutable-subject-claims-for-github-actions-oidc-tokens/
//
// Only the repository part of sub changes, so the comparison needs no token:
// for each repository it asks which contexts (the part after
// "repo:OWNER/REPO:") a pattern accepts in either form.
package migrate

import (
	"slices"
	"strings"

	"github.com/dyokto/saysno/internal/ghsub"
	"github.com/dyokto/saysno/internal/glob"
)

// EnterpriseIssuer is the Unknown reason for a rule that trusts an issuer
// under GitHub's (https://token.actions.githubusercontent.com/ENTERPRISE).
const EnterpriseIssuer = "trusts an enterprise issuer of GitHub Actions; only https://token.actions.githubusercontent.com is compared"

// Repo is a repository that will send immutable subjects.
type Repo struct {
	Owner, OwnerID string
	Name, ID       string
}

// FullName is OWNER/REPO.
func (r Repo) FullName() string { return r.Owner + "/" + r.Name }

func (r Repo) before() string { return "repo:" + r.Owner + "/" + r.Name + ":" }

func (r Repo) after() string {
	return "repo:" + r.Owner + "@" + r.OwnerID + "/" + r.Name + "@" + r.ID + ":"
}

// Pattern is one configured subject value.
type Pattern struct {
	Text string // as written in the policy
	Glob glob.Pattern
}

// Condition is one comparison with sub. Its patterns are alternatives.
type Condition struct {
	Operator string
	Negated  bool
	Wildcard bool // * and ? are wildcards
	Fold     bool // ignores letter case
	Patterns []Pattern
}

// Rule is a statement or credential that trusts GitHub Actions and compares
// sub.
type Rule struct {
	Name       string
	Deny       bool
	Conditions []Condition // all must hold
	// Rest identifies everything else the rule requires. Two rules with the
	// same Rest differ only in the subjects they accept.
	Rest string
	// Applies is false when another condition of the rule already excludes
	// the repository. nil means it never does.
	Applies func(Repo) bool
	// Unknown says why the rule cannot be compared.
	Unknown string
}

// Effect is what the switch does to a rule.
type Effect string

// Effects.
const (
	Breaks         Effect = "breaks"          // a login that works stops working
	Widens         Effect = "widens"          // an exclusion or a Deny stops applying
	NotListed      Effect = "not_listed"      // names a repository that was not given
	CannotEvaluate Effect = "cannot_evaluate" // not compared
)

// Finding is one pattern that the switch affects.
type Finding struct {
	Source       string   `json:"source"`
	Rule         string   `json:"rule"`
	Effect       Effect   `json:"effect"`
	Operator     string   `json:"operator,omitempty"`
	Pattern      string   `json:"pattern,omitempty"`
	Suggestion   string   `json:"suggestion,omitempty"`
	Repositories []string `json:"repositories"`
	Note         string   `json:"note,omitempty"`
}

// Compare reports what changes for the rules of one policy when every
// repository in repos switches.
func Compare(rules []Rule, repos []Repo) []Finding {
	c := comparison{index: map[string]int{}}
	for _, r := range rules {
		if r.Unknown != "" {
			c.add(Finding{Rule: r.Name, Effect: CannotEvaluate, Note: r.Unknown}, "")
			continue
		}
		for _, repo := range repos {
			c.repository(rules, r, repo)
		}
		c.unmatched(r, repos)
	}
	return c.out
}

type comparison struct {
	out   []Finding
	index map[string]int
}

// add merges findings that differ only in the repository.
func (c *comparison) add(f Finding, repo string) {
	key := strings.Join([]string{f.Rule, string(f.Effect), f.Operator, f.Pattern, f.Suggestion, f.Note}, "\x00")
	i, ok := c.index[key]
	if !ok {
		f.Repositories = []string{}
		i = len(c.out)
		c.index[key] = i
		c.out = append(c.out, f)
	}
	if repo != "" && !slices.Contains(c.out[i].Repositories, repo) {
		c.out[i].Repositories = append(c.out[i].Repositories, repo)
	}
}

func (c *comparison) repository(rules []Rule, r Rule, repo Repo) {
	if r.Applies != nil && !r.Applies(repo) {
		return
	}
	// A rule that accepts no subject of the repository today has nothing to
	// lose, and one that will accept none tomorrow cannot get wider.
	today, tomorrow := true, true
	for _, cd := range r.Conditions {
		if !cd.Negated {
			today = today && len(cd.accepts(repo.before())) > 0
			tomorrow = tomorrow && len(alternatives(rules, r, cd, repo)) > 0
		}
	}
	if !today {
		return
	}
	for _, cd := range r.Conditions {
		effect := Breaks
		if cd.Negated != r.Deny {
			effect = Widens
		}
		if cd.Negated && !tomorrow {
			continue
		}
		after := alternatives(rules, r, cd, repo)
		for _, p := range cd.Patterns {
			had := contexts(cd.fold(p.Glob), cd.foldText(repo.before()))
			if covered(had, after) {
				continue
			}
			f := Finding{Rule: r.Name, Effect: effect, Operator: cd.Operator, Pattern: p.Text}
			f.Suggestion = cd.suggest(p, repo, had)
			c.add(f, repo.FullName())
		}
	}
}

// alternatives returns the contexts accepted from repo after the switch by
// cd, or by the same kind of condition in a rule that is otherwise equal.
func alternatives(rules []Rule, r Rule, cd Condition, repo Repo) []glob.Pattern {
	out := cd.accepts(repo.after())
	if cd.Negated || len(r.Conditions) != 1 {
		return out
	}
	for _, o := range rules {
		if o.Name != r.Name && o.Unknown == "" && o.Deny == r.Deny && o.Rest == r.Rest &&
			len(o.Conditions) == 1 && !o.Conditions[0].Negated {
			out = append(out, o.Conditions[0].accepts(repo.after())...)
		}
	}
	return out
}

// unmatched reports patterns that no given repository accounts for, so that
// a repository missing from the list does not pass for an unaffected one.
func (c *comparison) unmatched(r Rule, repos []Repo) {
	for _, cd := range r.Conditions {
		for _, p := range cd.Patterns {
			if p.Glob.OnlyWildcards() {
				continue
			}
			sub, ok := ghsub.Parse(p.Text)
			if slices.ContainsFunc(repos, func(repo Repo) bool {
				return len(contexts(cd.fold(p.Glob), cd.foldText(repo.before()))) > 0 ||
					len(contexts(cd.fold(p.Glob), cd.foldText(repo.after()))) > 0 ||
					ok && cd.fold(cd.compile(sub.Owner)).Match(cd.foldText(repo.Owner)) &&
						cd.fold(cd.compile(sub.Repo)).Match(cd.foldText(repo.Name))
			}) {
				continue
			}
			switch {
			case !ok:
				c.add(Finding{Rule: r.Name, Effect: CannotEvaluate, Operator: cd.Operator, Pattern: p.Text,
					Note: "not a repo:OWNER/REPO:... pattern; a customised subject template is not compared"}, "")
			case sub.Form == ghsub.FormName:
				c.add(Finding{Rule: r.Name, Effect: NotListed, Operator: cd.Operator, Pattern: p.Text,
					Note: "no repository in --repos matches"}, "")
			}
		}
	}
}

func (cd Condition) compile(s string) glob.Pattern {
	if cd.Wildcard {
		return glob.Compile(s)
	}
	return glob.Literal(s)
}

func (cd Condition) foldText(s string) string {
	if cd.Fold {
		return strings.ToLower(s)
	}
	return s
}

func (cd Condition) fold(p glob.Pattern) glob.Pattern {
	if cd.Fold {
		return cd.compile(strings.ToLower(p.String()))
	}
	return p
}

func (cd Condition) accepts(prefix string) []glob.Pattern {
	var out []glob.Pattern
	for _, p := range cd.Patterns {
		out = append(out, contexts(cd.fold(p.Glob), cd.foldText(prefix))...)
	}
	return out
}

// suggest rewrites p for repo. It returns "" when the rewritten pattern would
// not accept everything p accepted.
func (cd Condition) suggest(p Pattern, repo Repo, had []glob.Pattern) string {
	if strings.Contains(p.Text, "${") {
		return ""
	}
	s, ok := ghsub.ToImmutable(p.Text, ghsub.Subject{
		Owner: repo.Owner, OwnerID: repo.OwnerID, Repo: repo.Name, RepoID: repo.ID, Form: ghsub.FormImmutable,
	})
	if !ok || !covered(had, contexts(cd.fold(cd.compile(s)), cd.foldText(repo.after()))) {
		return ""
	}
	return s
}

// contexts is what p accepts after prefix. GitHub always sends a context, so
// the empty one does not count.
func contexts(p glob.Pattern, prefix string) []glob.Pattern {
	return slices.DeleteFunc(p.After(prefix), func(q glob.Pattern) bool { return len(q) == 0 })
}

func covered(had, have []glob.Pattern) bool {
	for _, h := range had {
		if !slices.ContainsFunc(have, func(p glob.Pattern) bool { return p.Covers(h) }) {
			return false
		}
	}
	return true
}
