package awspolicy

import (
	"fmt"
	"strings"

	"github.com/dyokto/saysno/internal/glob"
	"github.com/dyokto/saysno/internal/report"
	"github.com/dyokto/saysno/internal/token"
)

// Actions evaluated.
const (
	ActionAssume     = "sts:AssumeRoleWithWebIdentity"
	ActionTagSession = "sts:TagSession"
)

// SessionTagsClaim carries session tags in a web identity token. When it is
// present, the trust policy must also allow sts:TagSession.
// https://docs.aws.amazon.com/IAM/latest/UserGuide/id_session-tags.html#id_session-tags_adding-assume-role-idp
const SessionTagsClaim = "https://aws.amazon.com/tags"

// Evaluation is the outcome for one token against one policy.
type Evaluation struct {
	Verdict    report.Verdict
	Reason     string
	Groups     []report.Group
	Hints      []report.Hint
	NotChecked []string
}

type evaluator struct {
	p   *Policy
	tok *token.Token
	ctx *Context
}

// Evaluate decides whether STS would let tok assume a role with policy p.
//
// Policy evaluation logic for one statement list: an explicit Deny that
// applies wins; otherwise the request is allowed only if an Allow applies.
// https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html
// Within a statement every condition operator, and every key under it, must
// be true (AND); several values for one key are OR, or NOR for negated
// operators.
func Evaluate(p *Policy, tok *token.Token, ctx *Context) Evaluation {
	e := &evaluator{p: p, tok: tok, ctx: ctx}
	var ev Evaluation

	groups, verdict, reason := e.decide(ActionAssume)
	ev.Groups = groups
	ev.Verdict, ev.Reason = verdict, reason

	if _, ok := tok.Claims[SessionTagsClaim]; ok && verdict != report.Denied {
		tgGroups, tgVerdict, tgReason := e.decide(ActionTagSession)
		switch tgVerdict {
		case report.Denied:
			ev.Verdict = report.Denied
			ev.Reason = "the token carries session tags (" + SessionTagsClaim + "), and the policy does not allow " + ActionTagSession + ": " + tgReason
			ev.Groups = append(ev.Groups, relabel(tgGroups, ActionTagSession)...)
		case report.CannotEvaluate:
			if ev.Verdict == report.Allowed {
				ev.Verdict = report.CannotEvaluate
				ev.Reason = ActionTagSession + " (required because the token carries session tags): " + tgReason
			}
			ev.Groups = append(ev.Groups, relabel(tgGroups, ActionTagSession)...)
		}
	}
	ev.Hints = e.hints(ev)
	ev.NotChecked = e.notChecked()
	return ev
}

func relabel(gs []report.Group, action string) []report.Group {
	out := make([]report.Group, len(gs))
	for i, g := range gs {
		g.Name += " [" + action + "]"
		out[i] = g
	}
	return out
}

func (e *evaluator) decide(action string) ([]report.Group, report.Verdict, string) {
	var groups []report.Group
	var allows, denies []report.Tri
	firstDeny := ""
	for _, st := range e.p.Statements {
		g := e.statement(st, action)
		groups = append(groups, g)
		if st.Effect == "Deny" {
			denies = append(denies, g.Status)
			if g.Status == report.Pass && firstDeny == "" {
				firstDeny = g.Name
			}
		} else {
			allows = append(allows, g.Status)
		}
	}
	deny, allow := report.Or(denies...), report.Or(allows...)
	switch {
	case deny == report.Pass:
		return groups, report.Denied, "explicit Deny in " + firstDeny + " applies (an explicit Deny always wins)"
	case allow == report.Fail:
		if len(allows) == 0 {
			return groups, report.Denied, "the policy has no Allow statement"
		}
		return groups, report.Denied, "no Allow statement matches the token (implicit deny)"
	case deny == report.Fail && allow == report.Pass:
		return groups, report.Allowed, "an Allow statement matches and no Deny statement does"
	case deny == report.Unknown:
		return groups, report.CannotEvaluate, "a Deny statement may apply, but one of its checks cannot be evaluated from the inputs"
	default:
		return groups, report.CannotEvaluate, "an Allow statement may apply, but one of its checks cannot be evaluated from the inputs"
	}
}

func statementName(st Statement) string {
	n := fmt.Sprintf("Statement[%d]", st.Index)
	if st.Sid != "" {
		n += " " + st.Sid
	}
	return n
}

func (e *evaluator) statement(st Statement, action string) report.Group {
	g := report.Group{Name: statementName(st), Effect: st.Effect}
	g.Checks = append(g.Checks, e.principal(st.Principal), actionCheck(st, action))
	for _, c := range st.Conditions {
		g.Checks = append(g.Checks, e.condition(c))
	}
	ts := make([]report.Tri, len(g.Checks))
	for i, c := range g.Checks {
		ts[i] = c.Status
	}
	g.Status = report.And(ts...)
	return g
}

// providerOf extracts the provider name from an IAM OIDC provider ARN, or
// returns a bare value unchanged (the built-in providers such as
// accounts.google.com and cognito-identity.amazonaws.com are named without
// an ARN).
func providerOf(federated string) string {
	parts := strings.SplitN(federated, ":", 6)
	if len(parts) != 6 || parts[0] != "arn" || !strings.HasPrefix(parts[1], "aws") ||
		parts[2] != "iam" || parts[3] != "" || !isAccountID(parts[4]) {
		return federated
	}
	name, ok := strings.CutPrefix(parts[5], "oidc-provider/")
	if !ok || name == "" {
		return federated
	}
	return name
}

func isAccountID(s string) bool {
	if len(s) != 12 {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func (e *evaluator) principal(p Principal) report.Check {
	want := "arn:aws:iam::<account>:oidc-provider/" + e.ctx.Provider
	c := report.Check{Kind: "principal", Label: "Principal", Actual: []string{want}}
	switch {
	case p.Wildcard:
		c.Expected = []string{"*"}
		c.Status = report.Pass
		c.Note = "\"Principal\": \"*\" trusts every caller, including any web identity token"
		return c
	case len(p.Federated) == 0:
		for k, v := range p.Other {
			c.Expected = append(c.Expected, k+": "+strings.Join(v, ", "))
			if k == "AWS" && contains(v, "*") {
				c.Status = report.Unknown
				c.Note = "{\"AWS\": \"*\"} is not documented to cover web identity callers"
				return c
			}
		}
		c.Status = report.Fail
		c.Note = "statement trusts AWS or service principals, not a federated (OIDC) provider"
		return c
	}
	c.Label = "Principal.Federated"
	c.Expected = p.Federated
	c.Status = report.Fail
	for _, f := range p.Federated {
		got := providerOf(f)
		if got == e.ctx.Provider {
			c.Status = report.Pass
			return c
		}
		if strings.EqualFold(got, e.ctx.Provider) {
			c.Status = report.Unknown
			c.Note = "provider name differs from the token issuer only in letter case"
		}
	}
	if c.Status == report.Fail {
		c.Note = "no Federated value names the provider for iss " + e.tok.Issuer()
	}
	return c
}

func actionCheck(st Statement, action string) report.Check {
	c := report.Check{Kind: "action", Label: "Action", Expected: st.Actions, Actual: []string{action}}
	if st.NotAction {
		c.Label = "NotAction"
	}
	matched := false
	for _, a := range st.Actions {
		// Action names are case-insensitive and allow * and ? wildcards.
		if glob.Match(strings.ToLower(a), strings.ToLower(action)) {
			matched = true
			break
		}
	}
	c.Status = report.FromBool(matched != st.NotAction)
	return c
}

// supported reports whether the base operator is evaluated here, and
// whether it is a negated matching operator.
func supported(base string) (ok, negated bool) {
	switch base {
	case "StringEquals", "StringEqualsIgnoreCase", "StringLike", "Bool", "Null":
		return true, false
	case "StringNotEquals", "StringNotEqualsIgnoreCase", "StringNotLike":
		return true, true
	}
	return false, false
}

func (e *evaluator) condition(cd Condition) report.Check {
	c := report.Check{Kind: "condition", Label: cd.Operator + " " + cd.Key, Operator: cd.Operator, Key: cd.Key, Expected: cd.Values}
	info := e.ctx.Lookup(cd.Key)
	c.Actual = info.Values
	unknown := func(note string) report.Check {
		c.Status, c.Note = report.Unknown, note
		return c
	}
	ok, negated := supported(cd.Base)
	if !ok {
		return unknown("operator " + cd.Base + " is not supported by saysno v0; cannot evaluate")
	}
	if cd.Qualifier != "" && cd.Qualifier != "ForAnyValue" && cd.Qualifier != "ForAllValues" {
		return unknown("unknown set qualifier " + cd.Qualifier)
	}
	if info.State == Unknown {
		return unknown(info.Note)
	}
	present := info.State == Present
	finish := func(res bool, note string) report.Check {
		c.Status, c.Note = report.FromBool(res), note
		if info.State == Unmapped {
			c.Note = info.Note
			if res {
				c.Status = report.Unknown
				c.Note += "; this check only passes because the key is missing, so it is not trusted"
			}
		} else if !present && info.Note != "" && note == "" {
			c.Note = info.Note
		}
		return c
	}

	if cd.Base == "Null" {
		if cd.Qualifier != "" || cd.IfExists || len(cd.Values) != 1 {
			return unknown("Null takes one \"true\" or \"false\" value and no qualifier or IfExists")
		}
		want := strings.ToLower(cd.Values[0])
		if want != "true" && want != "false" {
			return unknown("Null value must be \"true\" or \"false\"")
		}
		return finish((want == "true") == !present, "")
	}

	if !present {
		switch {
		case cd.IfExists:
			return finish(true, "key not in request context; ...IfExists treats a missing key as a match")
		case cd.Qualifier == "ForAllValues":
			return finish(true, "key not in request context; ForAllValues is true for a missing key")
		case cd.Qualifier == "ForAnyValue":
			return finish(false, "")
		case negated:
			return finish(true, "key not in request context; a negated operator is true for a missing key")
		default:
			return finish(false, "")
		}
	}
	if cd.Qualifier == "" && info.Multi {
		return unknown("key is multivalued in the request context; use ForAnyValue: or ForAllValues:")
	}

	match, note := e.matcher(cd)
	if match == nil {
		return unknown(note)
	}
	one := func(v string) bool {
		m := match(v)
		if negated {
			return !m
		}
		return m
	}
	var res bool
	switch cd.Qualifier {
	case "ForAnyValue":
		for _, v := range info.Values {
			if one(v) {
				res = true
				break
			}
		}
	case "ForAllValues":
		res = true
		for _, v := range info.Values {
			if !one(v) {
				res = false
				break
			}
		}
	default:
		res = one(info.Values[0])
	}
	return finish(res, "")
}

// matcher returns a function reporting whether a context value matches any
// of the condition's values (before negation), or nil and a reason when a
// value cannot be resolved.
func (e *evaluator) matcher(cd Condition) (func(string) bool, string) {
	switch cd.Base {
	case "Bool":
		vals := cd.Values
		return func(v string) bool {
			for _, w := range vals {
				if strings.EqualFold(v, w) {
					return true
				}
			}
			return false
		}, ""
	case "StringLike", "StringNotLike":
		pats := make([]glob.Pattern, 0, len(cd.Values))
		for _, w := range cd.Values {
			p, note := e.resolve(w, true)
			if p == nil {
				return nil, note
			}
			pats = append(pats, p)
		}
		return func(v string) bool {
			for _, p := range pats {
				if p.Match(v) {
					return true
				}
			}
			return false
		}, ""
	}
	fold := strings.HasSuffix(cd.Base, "IgnoreCase")
	strs := make([]string, 0, len(cd.Values))
	for _, w := range cd.Values {
		p, note := e.resolve(w, false)
		if p == nil {
			return nil, note
		}
		strs = append(strs, p.String())
	}
	return func(v string) bool {
		for _, s := range strs {
			if v == s || (fold && strings.EqualFold(v, s)) {
				return true
			}
		}
		return false
	}, ""
}

// resolve expands policy variables in a condition value. With policy
// Version 2012-10-17, "${key}" is replaced by the key's value and "${*}",
// "${?}", "${$}" stand for literal characters; with 2008-10-17 or no
// Version, "${" is plain text.
// https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_variables.html
// When like is true, `*` and `?` in the policy text are wildcards and
// substituted text is literal.
func (e *evaluator) resolve(v string, like bool) (glob.Pattern, string) {
	compile := glob.Literal
	if like {
		compile = glob.Compile
	}
	if e.p.Version != "2012-10-17" || !strings.Contains(v, "${") {
		return compile(v), ""
	}
	out := glob.Pattern{}
	rest := v
	for {
		i := strings.Index(rest, "${")
		if i < 0 {
			return append(out, compile(rest)...), ""
		}
		out = append(out, compile(rest[:i])...)
		j := strings.Index(rest[i:], "}")
		if j < 0 {
			return nil, "unterminated policy variable in " + v
		}
		name := rest[i+2 : i+j]
		rest = rest[i+j+1:]
		switch name {
		case "*", "?", "$":
			out = append(out, glob.Literal(name)...)
			continue
		}
		if strings.Contains(name, ",") {
			return nil, "policy variable default values (${key, 'default'}) are not supported"
		}
		info := e.ctx.Lookup(name)
		if info.State != Present || info.Multi || len(info.Values) != 1 {
			return nil, "policy variable ${" + name + "} cannot be resolved from the token"
		}
		out = append(out, glob.Literal(info.Values[0])...)
	}
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
