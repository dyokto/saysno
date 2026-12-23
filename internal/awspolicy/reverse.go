package awspolicy

import (
	"fmt"
	"slices"
	"strings"

	"github.com/dyokto/saysno/internal/ghsub"
	"github.com/dyokto/saysno/internal/glob"
)

// ReverseSchema identifies the JSON output of `saysno reverse`.
const ReverseSchema = "saysno.reverse/v1"

// Severity of a reverse finding.
type Severity string

// Severities, most severe first.
const (
	Critical Severity = "critical"
	High     Severity = "high"
	Medium   Severity = "medium"
	Low      Severity = "low"
)

// Finding is one problem in what a policy accepts.
type Finding struct {
	Severity  Severity `json:"severity"`
	Statement string   `json:"statement"`
	Key       string   `json:"key,omitempty"`
	Message   string   `json:"message"`
}

// SubjectRule is one accepted (or excluded) subject pattern.
type SubjectRule struct {
	Operator string `json:"operator"`
	Pattern  string `json:"pattern"`
	Meaning  string `json:"meaning"`
}

// Acceptance describes what one Allow statement accepts.
type Acceptance struct {
	Statement  string        `json:"statement"`
	Providers  []string      `json:"providers"`
	Audiences  []string      `json:"audiences"`
	Subjects   []SubjectRule `json:"subjects"`
	Excluded   []SubjectRule `json:"excluded"`
	Other      []string      `json:"other_conditions"`
	AnySubject bool          `json:"any_subject"`

	// AudienceConditions are the conditions Audiences came from, so a
	// caller can compare with each one's operator.
	AudienceConditions []Condition `json:"-"`
}

// Reverse is the output of `saysno reverse`.
type Reverse struct {
	Schema   string       `json:"schema"`
	Version  string       `json:"saysno_version"`
	Source   string       `json:"source"`
	Issuer   string       `json:"issuer_filter,omitempty"`
	Accepts  []Acceptance `json:"accepts"`
	Denies   []string     `json:"denies"`
	Findings []Finding    `json:"findings"`
}

// Worst returns the most severe finding level, or "".
func (r *Reverse) Worst() Severity {
	order := []Severity{Critical, High, Medium, Low}
	for _, s := range order {
		for _, f := range r.Findings {
			if f.Severity == s {
				return s
			}
		}
	}
	return ""
}

// ProviderAlias expands the --issuer shorthands.
func ProviderAlias(s string) string {
	switch strings.ToLower(s) {
	case "github":
		return "token.actions.githubusercontent.com"
	case "gitlab":
		return "gitlab.com"
	}
	return strings.TrimSuffix(strings.TrimPrefix(s, "https://"), "/")
}

// Describe summarises which web identity tokens p accepts and flags
// patterns that accept more than intended. provider, if not empty, limits
// the report to statements that trust that provider.
func Describe(p *Policy, provider string) *Reverse {
	r := &Reverse{Schema: ReverseSchema, Issuer: provider, Denies: []string{}}
	for _, st := range p.Statements {
		name := statementName(st)
		if !webIdentityAction(st) {
			continue
		}
		provs := statementProviders(st)
		if provider != "" && !st.Principal.Wildcard && !slices.Contains(provs, provider) {
			continue
		}
		if st.Effect == "Deny" {
			r.Denies = append(r.Denies, name+": "+conditionSummary(st))
			continue
		}
		r.Accepts = append(r.Accepts, describeStatement(st, provs, r))
	}
	slices.SortStableFunc(r.Findings, func(a, b Finding) int {
		return rank(a.Severity) - rank(b.Severity)
	})
	return r
}

func rank(s Severity) int {
	return slices.Index([]Severity{Critical, High, Medium, Low}, s)
}

func webIdentityAction(st Statement) bool {
	return actionCheck(st, ActionAssume).Status == "pass"
}

func statementProviders(st Statement) []string {
	if st.Principal.Wildcard {
		return []string{"*"}
	}
	out := make([]string, 0, len(st.Principal.Federated))
	for _, f := range st.Principal.Federated {
		out = append(out, providerOf(f))
	}
	return out
}

func isSubjectKey(key string) bool { return strings.HasSuffix(strings.ToLower(key), ":sub") }
func isAudKey(key string) bool     { return strings.HasSuffix(strings.ToLower(key), ":aud") }

func describeStatement(st Statement, provs []string, r *Reverse) Acceptance {
	name := statementName(st)
	// Lists are never nil, so the JSON has [] and not null: no aud condition is
	// an empty audiences list, and any_subject says whether sub is unrestricted.
	a := Acceptance{Statement: name, Providers: provs, Audiences: []string{}, Subjects: []SubjectRule{}, Excluded: []SubjectRule{}, Other: []string{}}
	find := func(sev Severity, key, format string, args ...any) {
		r.Findings = append(r.Findings, Finding{Severity: sev, Statement: name, Key: key, Message: fmt.Sprintf(format, args...)})
	}
	github := slices.Contains(provs, "token.actions.githubusercontent.com")

	if st.Principal.Wildcard {
		find(Critical, "", "Principal is \"*\": any caller, including a token from any identity provider, can assume this role if the conditions hold.")
	}

	positiveSub, hasAud, pinsID := false, false, false
	var nameFormSubs []string
	for _, c := range st.Conditions {
		lk := strings.ToLower(c.Key)
		_, negated := supported(c.Base)
		if strings.HasSuffix(lk, ":repository_id") || strings.HasSuffix(lk, ":repository_owner_id") {
			pinsID = true
		}
		if c.IfExists && (isSubjectKey(c.Key) || isAudKey(c.Key)) {
			find(Medium, c.Key, "%s uses %s: if the key were missing the condition would pass. sub and aud are always present, so drop IfExists to state the intent.", c.Key, c.Operator)
		}
		if c.Qualifier == "ForAllValues" && !strings.HasSuffix(lk, ":amr") {
			find(High, c.Key, "%s on the single-valued key %s: ForAllValues is true when the key is missing, and AWS advises against set operators on single-valued keys. Use %s.", c.Operator, c.Key, strings.TrimPrefix(c.Operator, "ForAllValues:"))
		}
		if c.Qualifier == "ForAnyValue" && !strings.HasSuffix(lk, ":amr") {
			find(Low, c.Key, "%s on the single-valued key %s: AWS advises against set operators on single-valued keys. Use %s.", c.Operator, c.Key, strings.TrimPrefix(c.Operator, "ForAnyValue:"))
		}
		if strings.HasPrefix(c.Base, "StringEquals") {
			for _, v := range c.Values {
				if glob.Compile(v).HasWildcard() {
					find(Medium, c.Key, "%s %q: StringEquals compares * and ? literally, so this value only matches a subject that contains those characters. Use StringLike.", c.Operator, v)
				}
			}
		}
		if c.Base == "StringLike" {
			for _, v := range c.Values {
				if !glob.Compile(v).HasWildcard() {
					find(Low, c.Key, "StringLike %q has no wildcard; StringEquals says the same thing more plainly.", v)
				}
			}
		}
		if strings.Contains(c.Base, "IgnoreCase") && isSubjectKey(c.Key) {
			find(Low, c.Key, "%s on sub: subjects are case-sensitive at the issuer; matching them case-insensitively widens the set for no benefit.", c.Operator)
		}
		switch {
		case isAudKey(c.Key):
			if !negated {
				hasAud = true
				a.Audiences = append(a.Audiences, c.Values...)
				a.AudienceConditions = append(a.AudienceConditions, c)
			}
		case isSubjectKey(c.Key):
			for _, v := range c.Values {
				rule := SubjectRule{Operator: c.Operator, Pattern: v, Meaning: subjectMeaning(c, v, github)}
				if negated {
					a.Excluded = append(a.Excluded, rule)
					continue
				}
				positiveSub = true
				a.Subjects = append(a.Subjects, rule)
				subjectFindings(c, v, github, find)
				if github && ghsub.FormOf(v) == ghsub.FormName {
					nameFormSubs = append(nameFormSubs, v)
				}
			}
		default:
			a.Other = append(a.Other, fmt.Sprintf("%s %s %s", c.Operator, c.Key, quoteList(c.Values)))
			if provKeyUnmapped(c.Key, provs) {
				find(Medium, c.Key, "%s is not a key AWS populates for this provider, so %s can never be true (or, if negated, is always true).", c.Key, c.Operator)
			}
		}
	}
	if !positiveSub {
		a.AnySubject = true
		sev, who := High, "any subject the trusted provider issues"
		if github || st.Principal.Wildcard {
			sev, who = Critical, "a workflow in ANY repository on GitHub"
		}
		if len(a.Excluded) > 0 {
			find(sev, "sub", "No positive condition on sub; only exclusions. The role accepts %s except the excluded patterns.", who)
		} else {
			find(sev, "sub", "No condition on sub: the role accepts %s.", who)
		}
	}
	if !hasAud {
		find(Medium, "aud", "No condition on aud: any audience the IAM OIDC provider lists as a client ID is accepted.")
	}
	if len(nameFormSubs) > 0 && !pinsID {
		find(Medium, "sub", "Name-based GitHub subjects (%s) without a repository_id or repository_owner_id condition. A deleted or renamed owner name can be registered by someone else, and repositories created, renamed or transferred after 2026-07-15 send the immutable form repo:OWNER@ID/REPO@ID:..., which these patterns do not match.",
			strings.Join(nameFormSubs, ", "))
	}
	return a
}

func provKeyUnmapped(key string, provs []string) bool {
	lk := strings.ToLower(key)
	for _, p := range provs {
		suffix, ok := strings.CutPrefix(lk, strings.ToLower(p)+":")
		if ok {
			return !mappedKey(suffix, p)
		}
	}
	return false
}

func subjectMeaning(c Condition, v string, github bool) string {
	if c.Base != "StringLike" && c.Base != "StringNotLike" {
		if github && !glob.Compile(v).HasWildcard() {
			if _, ok := ghsub.Parse(v); ok {
				return "exactly " + ghsub.Describe(v)
			}
		}
		return "exactly this text; * and ? are not wildcards under " + c.Base
	}
	if github {
		return ghsub.Describe(v)
	}
	if glob.Compile(v).OnlyWildcards() {
		return "any subject at all"
	}
	return "subjects matching the pattern"
}

func subjectFindings(c Condition, v string, github bool, find func(Severity, string, string, ...any)) {
	if c.Base != "StringLike" {
		return
	}
	g := glob.Compile(v)
	if g.OnlyWildcards() {
		find(Critical, c.Key, "sub pattern %q matches every subject.", v)
		return
	}
	if !github {
		return
	}
	p, ok := ghsub.Parse(v)
	if !ok {
		if strings.HasPrefix(v, "repo:") || strings.HasPrefix("repo:", strings.TrimRight(v, "*?")) {
			find(Critical, c.Key, "sub pattern %q matches repositories of every GitHub owner.", v)
		}
		return
	}
	switch {
	case glob.Compile(p.Owner).HasWildcard():
		find(Critical, c.Key, "sub pattern %q has a wildcard in the owner: any GitHub user or organization whose name matches can assume the role.", v)
	case glob.Compile(p.Repo).OnlyWildcards():
		find(High, c.Key, "sub pattern %q accepts every repository of %s, including repositories created later, on any branch, tag, environment or pull_request run.", v, p.Owner)
	case glob.Compile(p.Repo).HasWildcard():
		find(Medium, c.Key, "sub pattern %q accepts every repository of %s whose name matches, including ones created later.", v, p.Owner)
	case glob.Compile(p.Context).OnlyWildcards():
		find(Medium, c.Key, "sub pattern %q accepts any branch, tag, environment and pull_request run of %s/%s. Pin the branch or environment the role is for.", v, p.Owner, p.Repo)
	}
}

func conditionSummary(st Statement) string {
	if len(st.Conditions) == 0 {
		return "unconditional"
	}
	parts := make([]string, 0, len(st.Conditions))
	for _, c := range st.Conditions {
		parts = append(parts, fmt.Sprintf("%s %s %s", c.Operator, c.Key, quoteList(c.Values)))
	}
	return strings.Join(parts, " AND ")
}
