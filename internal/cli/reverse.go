package cli

import (
	"fmt"
	"io"
	"strings"

	"github.com/dyokto/saysno/internal/awspolicy"
	"github.com/dyokto/saysno/internal/preflight"
	"github.com/dyokto/saysno/internal/report"
	"github.com/dyokto/saysno/internal/token"
)

// decodeSchema identifies the JSON output of `saysno decode`.
const decodeSchema = "saysno.decode/v1"

func runReverse(args []string, env Env) int {
	var policy, issuer string
	var asJSON, noColor bool
	fs := newFlagSet("reverse", env)
	fs.StringVar(&policy, "policy", "", "")
	fs.StringVar(&issuer, "issuer", "", "")
	fs.BoolVar(&asJSON, "json", false, "")
	fs.BoolVar(&noColor, "no-color", false, "")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return ExitTrouble
	}
	if len(pos) > 0 || policy == "" {
		fmt.Fprintln(env.Stderr, "saysno: reverse takes --policy FILE and no arguments")
		return ExitTrouble
	}
	b, err := readFile(policy, awspolicy.MaxBytes, "policy")
	if err != nil {
		fmt.Fprintf(env.Stderr, "saysno: %v\n", err)
		return ExitTrouble
	}
	p, err := awspolicy.Parse(b)
	if err != nil {
		fmt.Fprintf(env.Stderr, "saysno: %v (reverse supports AWS trust policies only)\n", err)
		return ExitTrouble
	}
	prov := ""
	if issuer != "" {
		prov = awspolicy.ProviderAlias(issuer)
	}
	r := awspolicy.Describe(p, prov)
	r.Version, r.Source = env.Version, policy
	if r.Accepts == nil {
		r.Accepts = []awspolicy.Acceptance{}
	}
	if r.Findings == nil {
		r.Findings = []awspolicy.Finding{}
	}
	if asJSON {
		if err := report.WriteJSON(env.Stdout, r); err != nil {
			fmt.Fprintf(env.Stderr, "saysno: %v\n", err)
			return ExitTrouble
		}
	} else {
		writeReverse(env.Stdout, r, report.Style{Color: useColor(env, noColor)})
	}
	if w := r.Worst(); w == awspolicy.Critical || w == awspolicy.High {
		return ExitDenied
	}
	return ExitOK
}

func writeReverse(w io.Writer, r *awspolicy.Reverse, s report.Style) {
	fmt.Fprintf(w, "%s  %s\n", s.Bold("policy"), r.Source)
	if r.Issuer != "" {
		fmt.Fprintf(w, "%s  %s\n", s.Bold("issuer"), r.Issuer)
	}
	if len(r.Accepts) == 0 {
		fmt.Fprintf(w, "\nNo Allow statement grants %s", awspolicy.ActionAssume)
		if r.Issuer != "" {
			fmt.Fprintf(w, " to %s", r.Issuer)
		}
		fmt.Fprintln(w, ": no web identity token is accepted.")
	}
	for _, a := range r.Accepts {
		fmt.Fprintf(w, "\n%s accepts tokens from %s\n", s.Bold(a.Statement), strings.Join(a.Providers, ", "))
		if len(a.Audiences) > 0 {
			fmt.Fprintf(w, "  audience  %s\n", strings.Join(a.Audiences, ", "))
		} else {
			fmt.Fprintf(w, "  audience  %s\n", s.Yellow("any (no aud condition)"))
		}
		if a.AnySubject {
			fmt.Fprintf(w, "  subject   %s\n", s.Red("ANY"))
		}
		for _, sr := range a.Subjects {
			fmt.Fprintf(w, "  subject   %-48s %s\n", sr.Pattern, s.Dim(sr.Operator+": "+sr.Meaning))
		}
		for _, sr := range a.Excluded {
			fmt.Fprintf(w, "  except    %-48s %s\n", sr.Pattern, s.Dim(sr.Operator))
		}
		for _, o := range a.Other {
			fmt.Fprintf(w, "  and       %s\n", o)
		}
	}
	for _, d := range r.Denies {
		fmt.Fprintf(w, "\n%s %s\n", s.Bold("deny"), d)
	}
	fmt.Fprintf(w, "\n%s\n", s.Bold("findings"))
	if len(r.Findings) == 0 {
		fmt.Fprintln(w, "  none")
	}
	for _, f := range r.Findings {
		sev := strings.ToUpper(string(f.Severity))
		switch f.Severity {
		case awspolicy.Critical, awspolicy.High:
			sev = s.Red(fmt.Sprintf("%-8s", sev))
		case awspolicy.Medium:
			sev = s.Yellow(fmt.Sprintf("%-8s", sev))
		default:
			sev = fmt.Sprintf("%-8s", sev)
		}
		fmt.Fprintf(w, "  %s %s: %s\n", sev, f.Statement, f.Message)
	}
}

func runDecode(args []string, env Env) int {
	var tokenFile string
	fs := newFlagSet("decode", env)
	fs.StringVar(&tokenFile, "token-file", "", "")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return ExitTrouble
	}
	raw, err := readToken(pos, tokenFile, env)
	if err != nil {
		fmt.Fprintf(env.Stderr, "saysno: %v\n", err)
		return ExitTrouble
	}
	tok, err := token.Decode(raw)
	if err != nil {
		fmt.Fprintf(env.Stderr, "saysno: %v\n", err)
		return ExitTrouble
	}
	info, pre := tokenInfo(tok), preflight.Classify(tok, preflight.Target{})
	if info.Audience == nil {
		info.Audience = []string{}
	}
	if pre.Evidence == nil {
		pre.Evidence = []string{}
	}
	out := map[string]any{
		"schema":         decodeSchema,
		"saysno_version": env.Version,
		"verified":       false,
		"kind":           tok.Kind(),
		"header":         tok.Header,
		"claims":         tok.Claims,
		"token":          info,
		"preflight":      pre,
		"signature":      "not verified; decode never checks it",
	}
	if err := report.WriteJSON(env.Stdout, out); err != nil {
		fmt.Fprintf(env.Stderr, "saysno: %v\n", err)
		return ExitTrouble
	}
	return ExitOK
}
