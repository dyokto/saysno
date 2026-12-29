package cli

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/dyokto/saysno/internal/awspolicy"
	"github.com/dyokto/saysno/internal/azurefic"
	"github.com/dyokto/saysno/internal/ghsub"
	"github.com/dyokto/saysno/internal/report"
	"github.com/dyokto/saysno/internal/token"
)

type checkOpts struct {
	policy, typ, tokenFile, jwks, at string
	json, noColor                    bool
	extra                            multiFlag
}

func runCheck(ctx context.Context, args []string, env Env) int {
	o := checkOpts{extra: multiFlag{}}
	fs := newFlagSet("check", env)
	fs.StringVar(&o.policy, "policy", "", "")
	fs.StringVar(&o.typ, "type", "", "")
	fs.StringVar(&o.tokenFile, "token-file", "", "")
	fs.StringVar(&o.jwks, "verify-jwks", "", "")
	fs.StringVar(&o.at, "at", "", "")
	fs.BoolVar(&o.json, "json", false, "")
	fs.BoolVar(&o.noColor, "no-color", false, "")
	fs.Var(o.extra, "context", "")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return ExitTrouble
	}

	res := &report.Result{Schema: report.Schema, Version: env.Version}
	fail := func(err error) int {
		if errors.Is(err, errUsage) {
			fmt.Fprintf(env.Stderr, "saysno: %v\n", err)
			return ExitTrouble
		}
		res.Verdict = report.CannotEvaluate
		res.Reason = err.Error()
		if o.json {
			res.Normalize()
			if werr := report.WriteJSON(env.Stdout, res); werr != nil {
				fmt.Fprintf(env.Stderr, "saysno: %v\n", werr)
			}
		} else {
			fmt.Fprintf(env.Stderr, "saysno: cannot evaluate: %v\n", err)
		}
		return ExitTrouble
	}

	if o.policy == "" {
		return fail(fmt.Errorf("%w: --policy is required", errUsage))
	}
	now := env.Now()
	if o.at != "" {
		t, err := time.Parse(time.RFC3339, o.at)
		if err != nil {
			return fail(fmt.Errorf("%w: --at: %w", errUsage, err))
		}
		now = t
	}
	raw, err := readToken(pos, o.tokenFile, env)
	if err != nil {
		return fail(err)
	}
	tok, err := token.Decode(raw)
	if err != nil {
		return fail(err)
	}
	res.Token = tokenInfo(tok)
	res.Target.Source = o.policy

	pb, err := readFile(o.policy, awspolicy.MaxBytes, "policy")
	if err != nil {
		return fail(err)
	}
	kind, err := detectPolicy(pb, o.typ)
	if err != nil {
		return fail(err)
	}

	res.Preconditions = timeChecks(tok, now)
	res.Signature = report.SignatureInfo{Note: "pass --verify-jwks <url|file> to check it; the verdict below assumes the signature is valid"}
	if o.jwks != "" {
		keys, err := token.LoadJWKS(ctx, env.HTTPClient, o.jwks)
		if err != nil {
			return fail(err)
		}
		res.Signature = report.SignatureInfo{Checked: true, Source: o.jwks}
		sc := report.Check{Kind: "signature", Label: "signature (" + tok.Alg() + ")", Expected: []string{"valid signature from " + o.jwks}}
		if kid, err := tok.Verify(keys); err != nil {
			res.Signature.Note = err.Error()
			sc.Status, sc.Note = report.Fail, err.Error()
		} else {
			res.Signature.Verified = true
			res.Signature.Note = "kid " + kid
			sc.Status = report.Pass
			sc.Actual = []string{"kid " + kid}
		}
		res.Preconditions = append(res.Preconditions, sc)
	}

	var tv report.Verdict
	var reason string
	switch kind {
	case kindAWS:
		p, err := awspolicy.Parse(pb)
		if err != nil {
			return fail(err)
		}
		res.Target.Type = "aws-trust-policy"
		res.Target.Detail = fmt.Sprintf("%d statement(s); evaluated for %s", len(p.Statements), awspolicy.ActionAssume)
		res.Preflight = classify(tok, awsTarget(p))
		if c, ok := awspolicy.CheckAudience(tok); ok {
			res.Preconditions = append(res.Preconditions, c)
		}
		ev := awspolicy.Evaluate(p, tok, awspolicy.NewContext(tok, o.extra))
		tv, reason = ev.Verdict, ev.Reason
		res.Groups, res.Hints, res.NotChecked = ev.Groups, ev.Hints, ev.NotChecked
	case kindAzure:
		creds, err := azurefic.Parse(pb)
		if err != nil {
			return fail(err)
		}
		res.Target.Type = "azure-federated-credential"
		res.Target.Detail = fmt.Sprintf("%d credential(s); any one matching is enough", len(creds))
		res.Preflight = classify(tok, azureTarget(creds))
		for _, c := range creds {
			if len(c.Ignored) > 0 {
				res.Target.Detail += fmt.Sprintf("; ignored fields %v", c.Ignored)
			}
		}
		ev := azurefic.Evaluate(creds, tok)
		tv, reason = ev.Verdict, ev.Reason
		res.Groups, res.Hints, res.NotChecked = ev.Groups, ev.Hints, ev.NotChecked
	}
	combine(res, tv, reason)
	if hint, ok := preflightHint(res.Preflight); ok {
		res.Hints = append([]report.Hint{hint}, res.Hints...)
	}
	if !res.Signature.Checked {
		res.NotChecked = append(res.NotChecked, "the token signature (no --verify-jwks)")
	}

	res.Normalize()
	if o.json {
		if err := report.WriteJSON(env.Stdout, res); err != nil {
			fmt.Fprintf(env.Stderr, "saysno: %v\n", err)
			return ExitTrouble
		}
	} else {
		report.WriteText(env.Stdout, res, report.Style{Color: useColor(env, o.noColor)})
	}
	return res.Verdict.ExitCode()
}

// combine merges the token checks (time, signature) with the target's
// verdict. A failed token check denies; an undecidable one can only make an
// otherwise allowed result undecidable.
func combine(res *report.Result, tv report.Verdict, reason string) {
	pre := report.Pass
	for _, c := range res.Preconditions {
		pre = report.And(pre, c.Status)
		if c.Status == report.Fail {
			res.Verdict = report.Denied
			res.Reason = c.Label + ": " + c.Note
			res.Hints = append([]report.Hint{{Kind: c.Kind, Message: c.Note}}, res.Hints...)
			return
		}
	}
	res.Verdict, res.Reason = tv, reason
	if tv == report.Allowed && pre == report.Unknown {
		res.Verdict = report.CannotEvaluate
		res.Reason = "the policy matches, but a token check cannot be decided"
	}
}

func timeChecks(tok *token.Token, now time.Time) []report.Check {
	var out []report.Check
	at := now.UTC().Format(time.RFC3339)
	exp, has, err := tok.NumericDate("exp")
	c := report.Check{Kind: "time", Label: "exp", Actual: []string{at}}
	switch {
	case err != nil:
		c.Status, c.Note = report.Unknown, err.Error()
	case !has:
		c.Status, c.Note = report.Unknown, "token has no exp claim; OpenID Connect Core 1.0 §2 requires one, and providers reject tokens without it"
	default:
		c.Expected = []string{"before " + exp.Format(time.RFC3339)}
		// RFC 7519 §4.1.4: reject on or after exp.
		if !now.Before(exp) {
			c.Status = report.Fail
			c.Note = fmt.Sprintf("token expired at %s (%s ago); STS and Entra reject expired tokens before looking at the policy",
				exp.Format(time.RFC3339), now.Sub(exp).Round(time.Second))
		} else {
			c.Status = report.Pass
		}
	}
	out = append(out, c)
	if nbf, has, err := tok.NumericDate("nbf"); has {
		n := report.Check{Kind: "time", Label: "nbf", Actual: []string{at}}
		switch {
		case err != nil:
			n.Status, n.Note = report.Unknown, err.Error()
		case now.Before(nbf): // RFC 7519 §4.1.5
			n.Expected = []string{"on or after " + nbf.Format(time.RFC3339)}
			n.Status, n.Note = report.Fail, "token is not valid yet (nbf in the future); check the clock"
		default:
			n.Expected = []string{"on or after " + nbf.Format(time.RFC3339)}
			n.Status = report.Pass
		}
		out = append(out, n)
	}
	return out
}

func tokenInfo(tok *token.Token) report.TokenInfo {
	info := report.TokenInfo{
		Kind:      string(tok.Kind()),
		Issuer:    tok.Issuer(),
		Subject:   tok.Subject(),
		Algorithm: tok.Alg(),
	}
	info.KeyID, _ = tok.Header["kid"].(string)
	info.Audience, _ = tok.Audience()
	if exp, has, err := tok.NumericDate("exp"); has && err == nil {
		info.Expires = exp.Format(time.RFC3339)
	}
	if tok.Kind() == token.KindGitHub {
		info.SubjectForm = string(ghsub.FormOf(info.Subject))
		if info.SubjectForm == "" {
			info.SubjectForm = "custom"
		}
	}
	hl := map[string]string{}
	for _, name := range tok.Kind().Highlights() {
		if s, ok := token.ScalarString(tok.Claims[name]); ok {
			hl[name] = s
		}
	}
	if k, ok := tok.Kubernetes(); ok {
		hl["kubernetes.io/namespace"] = k.Namespace
		hl["kubernetes.io/serviceaccount"] = k.ServiceAccount
		if k.Pod != "" {
			hl["kubernetes.io/pod"] = k.Pod
		}
	}
	if len(hl) > 0 {
		info.Highlights = hl
	}
	return info
}
