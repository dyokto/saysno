package awspolicy

import (
	"fmt"
	"strings"

	"github.com/dyokto/saysno/internal/diagnose"
	"github.com/dyokto/saysno/internal/glob"
	"github.com/dyokto/saysno/internal/report"
	"github.com/dyokto/saysno/internal/token"
)

// hints derives likely fixes from the evaluated groups.
func (e *evaluator) hints(ev Evaluation) []report.Hint {
	var hs []report.Hint
	add := func(h ...report.Hint) {
		for _, x := range h {
			dup := false
			for _, y := range hs {
				if y.Message == x.Message {
					dup = true
				}
			}
			if !dup {
				hs = append(hs, x)
			}
		}
	}
	if ev.Verdict == report.Allowed {
		return nil
	}

	principalOK, actionOK := false, false
	for i, g := range ev.Groups {
		if i >= len(e.p.Statements) {
			break // TagSession groups repeat the statements
		}
		st := e.p.Statements[i]
		if st.Effect == "Deny" {
			if g.Status == report.Pass {
				var why []string
				for _, c := range g.Checks[2:] {
					why = append(why, fmt.Sprintf("%s %s is true for %s", c.Label, quoteList(c.Expected), quoteList(c.Actual)))
				}
				msg := fmt.Sprintf("%s is an explicit Deny that matches this token", g.Name)
				if len(why) > 0 {
					msg += " (" + strings.Join(why, "; ") + ")"
				}
				add(report.Hint{Kind: "explicit_deny", Message: msg + ". An explicit Deny overrides every Allow; narrow its conditions or remove it."})
			}
			continue
		}
		if g.Checks[0].Status != report.Pass {
			continue
		}
		principalOK = true
		if g.Checks[1].Status != report.Pass {
			continue
		}
		actionOK = true
		for _, c := range g.Checks[2:] {
			if c.Status == report.Fail {
				add(e.conditionHints(st, c)...)
			}
		}
	}

	switch {
	case !principalOK:
		add(e.principalHint())
	case !actionOK:
		add(report.Hint{Kind: "action", Message: "The statements that trust this provider do not allow " + ActionAssume +
			". Web identity federation needs that action; sts:AssumeRole is for IAM principals.", Suggestion: `"Action": "` + ActionAssume + `"`})
	}
	for _, g := range ev.Groups {
		if strings.HasSuffix(g.Name, "["+ActionTagSession+"]") && g.Effect == "Allow" && g.Checks[0].Status == report.Pass && g.Checks[1].Status == report.Fail {
			add(report.Hint{Kind: "tag_session", Message: "The token carries session tags (" + SessionTagsClaim + "), so STS also requires " + ActionTagSession + " in the trust policy.",
				Suggestion: `"Action": ["` + ActionAssume + `", "` + ActionTagSession + `"]`})
			break
		}
	}
	if ev.Verdict == report.CannotEvaluate {
		for _, g := range ev.Groups {
			for _, c := range g.Checks {
				if c.Status == report.Unknown {
					add(report.Hint{Kind: "cannot_evaluate", Message: g.Name + ": " + c.Label + ": " + c.Note})
				}
			}
		}
	}
	return hs
}

func (e *evaluator) principalHint() report.Hint {
	want := "arn:aws:iam::<ACCOUNT_ID>:oidc-provider/" + e.ctx.Provider
	msg := fmt.Sprintf("No Allow statement trusts the identity provider for this token (iss %q). ", e.tok.Issuer())
	var near []string
	for _, st := range e.p.Statements {
		for _, f := range st.Principal.Federated {
			p := providerOf(f)
			if strings.TrimSuffix(p, "/") == strings.TrimSuffix(e.ctx.Provider, "/") {
				near = append(near, f)
			}
		}
	}
	if len(near) > 0 {
		msg += fmt.Sprintf("%s differs from the issuer only by a trailing slash; the provider URL must equal iss exactly. ", strings.Join(near, ", "))
	}
	msg += "The role needs a statement whose Principal.Federated is the IAM OIDC provider created for this issuer, and that provider must exist in the role's account."
	return report.Hint{Kind: "principal", Message: msg, Suggestion: `"Principal": {"Federated": "` + want + `"}`}
}

func (e *evaluator) conditionHints(st Statement, c report.Check) []report.Hint {
	var cd Condition
	for _, x := range st.Conditions {
		if x.Operator == c.Operator && x.Key == c.Key {
			cd = x
		}
	}
	info := e.ctx.Lookup(cd.Key)
	suffix := strings.ToLower(cd.Key)
	if s, ok := strings.CutPrefix(suffix, strings.ToLower(e.ctx.Provider)+":"); ok {
		suffix = s
	}
	where := fmt.Sprintf("%s %s %s", c.Operator, cd.Key, quoteList(cd.Values))
	var hs []report.Hint

	switch info.State {
	case Unmapped:
		h := report.Hint{Kind: "unmapped_key", Message: where + ": " + info.Note + ", so this condition can never be true."}
		if alt := mappedAlternative(suffix); alt != "" && e.tok.Kind() == token.KindGitHub {
			h.Suggestion = e.ctx.Provider + ":" + alt
		}
		return append(hs, h)
	case Absent:
		msg := where + ": " + info.Note + ", so the key is missing from the request context."
		if suffix == "environment" {
			msg += " The workflow job does not declare `environment:`."
		}
		return append(hs, report.Hint{Kind: "missing_claim", Message: msg})
	}

	negated := strings.Contains(cd.Base, "Not")
	if negated {
		return append(hs, report.Hint{Kind: "negated_condition", Message: fmt.Sprintf("%s excludes this token's value %s.", where, quoteList(info.Values))})
	}
	if cd.Qualifier == "ForAnyValue" || cd.Qualifier == "ForAllValues" {
		if !info.Multi {
			hs = append(hs, report.Hint{Kind: "set_operator", Message: where + ": " + cd.Qualifier + " is for multivalued keys; AWS advises against it on a single-valued key like this one."})
		}
	}
	if strings.HasPrefix(cd.Base, "StringEquals") {
		for _, v := range cd.Values {
			if glob.Compile(v).HasWildcard() && glob.Match(v, first(info.Values)) {
				hs = append(hs, report.Hint{Kind: "wildcard_in_equals", Message: fmt.Sprintf(
					"%s: StringEquals treats %q literally; * and ? are only wildcards in StringLike.", where, v),
					Suggestion: `"StringLike": {"` + cd.Key + `": "` + v + `"}`})
			}
		}
	}
	if cd.Base == "StringEquals" || cd.Base == "StringLike" {
		for _, v := range cd.Values {
			if strings.EqualFold(v, first(info.Values)) && v != first(info.Values) {
				hs = append(hs, report.Hint{Kind: "case", Message: fmt.Sprintf("%s: %q and the token's %q differ only in letter case; %s is case-sensitive.", where, v, first(info.Values), cd.Base)})
			}
		}
	}

	match := diagnose.Exact
	if cd.Base == "StringLike" {
		match = diagnose.Wildcard
	}
	switch suffix {
	case "sub":
		hs = append(hs, diagnose.Subject(e.tok, cd.Values, match)...)
	case "aud":
		msg := fmt.Sprintf("%s: the token's audience is %s.", where, quoteList(info.Values))
		if strings.HasPrefix(info.Source, "claim azp") {
			msg += " AWS compares :aud with the azp claim when the token has one."
		}
		if e.tok.Kind() == token.KindGitHub {
			msg += " aws-actions/configure-aws-credentials requests the audience sts.amazonaws.com unless its `audience` input is set; the value must also be a client ID of the IAM OIDC provider."
		}
		hs = append(hs, report.Hint{Kind: "audience", Message: msg})
	case "oaud":
		msg := fmt.Sprintf("%s: the token has %s.", where, quoteList(info.Values))
		if aud, _ := e.tok.Audience(); len(aud) > 1 {
			msg = fmt.Sprintf("%s: the token's aud is %s, and :oaud holds only the first value, %s. The order of aud values is not guaranteed; AWS says to use :oaud only when aud has one value.",
				where, quoteList(aud), quoteList(info.Values))
		}
		hs = append(hs, report.Hint{Kind: "audience", Message: msg})
	case "repository_id", "repository_owner_id", "actor_id", "enterprise_id":
		hs = append(hs, report.Hint{Kind: "github_id", Message: fmt.Sprintf(
			"%s: the token has %s. IDs change when a repository is deleted and re-created or a name is taken over by another account; they do not change on rename.", where, quoteList(info.Values))})
	default:
		if len(hs) == 0 {
			hs = append(hs, report.Hint{Kind: "condition", Message: fmt.Sprintf("%s: the token has %s.", where, quoteList(info.Values))})
		}
	}
	return hs
}

// mappedAlternative suggests the mapped GitHub key for a common unmapped one.
func mappedAlternative(suffix string) string {
	switch suffix {
	case "repository_owner":
		return "repository_owner_id"
	case "workflow_ref":
		return "job_workflow_ref"
	case "ref_type", "event_name", "sha", "head_ref", "base_ref", "run_id":
		return "sub"
	}
	return ""
}

func (e *evaluator) notChecked() []string {
	out := []string{
		e.providerNotChecked(),
		"resource control policies (RCPs) and the role's other settings; an RCP can deny " + ActionAssume,
	}
	return out
}

// providerNotChecked names the claim STS matches against the provider's
// client IDs: azp when the token has one, else its single aud. "If the azp
// claim doesn't match a registered client ID, the request fails with
// InvalidIdentityToken, even if the aud claim matches."
// https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html#condition-keys-wif
func (e *evaluator) providerNotChecked() string {
	msg := fmt.Sprintf("that an IAM OIDC provider for %s exists in the role's account", e.ctx.Provider)
	if azp, has := e.tok.Claims["azp"]; has {
		s, ok := token.ScalarString(azp)
		if !ok || s == "" {
			return msg + " and lists the token's azp among its client IDs"
		}
		return msg + fmt.Sprintf(" and lists the azp claim %q among its client IDs; STS does not match aud when azp is set", s)
	}
	aud, _ := e.tok.Audience()
	if len(aud) != 1 {
		return msg
	}
	return msg + fmt.Sprintf(" and lists %q among its client IDs (audiences)", aud[0])
}

func first(v []string) string {
	if len(v) == 0 {
		return ""
	}
	return v[0]
}

func quoteList(v []string) string {
	q := make([]string, len(v))
	for i, s := range v {
		q[i] = fmt.Sprintf("%q", s)
	}
	if len(q) == 1 {
		return q[0]
	}
	return "[" + strings.Join(q, ", ") + "]"
}
