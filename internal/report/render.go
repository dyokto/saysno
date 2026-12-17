package report

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
)

// Style switches ANSI colour on or off.
type Style struct{ Color bool }

func (s Style) wrap(code, text string) string {
	if !s.Color {
		return text
	}
	return "\x1b[" + code + "m" + text + "\x1b[0m"
}

// Bold, Red, Green, Yellow and Dim colour text when colour is on.
func (s Style) Bold(t string) string   { return s.wrap("1", t) }
func (s Style) Red(t string) string    { return s.wrap("31", t) }
func (s Style) Green(t string) string  { return s.wrap("32", t) }
func (s Style) Yellow(t string) string { return s.wrap("33", t) }
func (s Style) Dim(t string) string    { return s.wrap("2", t) }

func (s Style) status(t Tri) string {
	switch t {
	case Pass:
		return s.Green("PASS   ")
	case Fail:
		return s.Red("FAIL   ")
	}
	return s.Yellow("UNKNOWN")
}

func (s Style) verdict(v Verdict) string {
	switch v {
	case Allowed:
		return s.Bold(s.Green("ALLOWED"))
	case Denied:
		return s.Bold(s.Red("DENIED"))
	}
	return s.Bold(s.Yellow("CANNOT EVALUATE"))
}

// WriteJSON writes r as indented JSON.
func WriteJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return fmt.Errorf("encode result: %w", err)
	}
	return nil
}

// Normalize replaces nil slices with empty ones so the JSON has [] rather
// than null for every list field.
func (r *Result) Normalize() {
	if r.Preconditions == nil {
		r.Preconditions = []Check{}
	}
	if r.Groups == nil {
		r.Groups = []Group{}
	}
	if r.Hints == nil {
		r.Hints = []Hint{}
	}
	if r.NotChecked == nil {
		r.NotChecked = []string{}
	}
	if r.Token.Audience == nil {
		r.Token.Audience = []string{}
	}
	if r.Preflight != nil && r.Preflight.Evidence == nil {
		r.Preflight.Evidence = []string{}
	}
	fix := func(cs []Check) {
		for i := range cs {
			if cs[i].Expected == nil {
				cs[i].Expected = []string{}
			}
			if cs[i].Actual == nil {
				cs[i].Actual = []string{}
			}
		}
	}
	fix(r.Preconditions)
	for i := range r.Groups {
		if r.Groups[i].Checks == nil {
			r.Groups[i].Checks = []Check{}
		}
		fix(r.Groups[i].Checks)
	}
}

// WriteText renders r for a person.
func WriteText(w io.Writer, r *Result, s Style) {
	t := r.Token
	fmt.Fprintf(w, "%s  %s", s.Bold("token"), t.Kind)
	fmt.Fprintf(w, "  alg %s", t.Algorithm)
	if t.KeyID != "" {
		fmt.Fprintf(w, "  kid %s", t.KeyID)
	}
	fmt.Fprintln(w)
	fmt.Fprintf(w, "  iss  %s\n", t.Issuer)
	sub := t.Subject
	switch t.SubjectForm {
	case "immutable":
		sub += s.Dim("  (immutable-ID form)")
	case "name":
		sub += s.Dim("  (name form)")
	}
	fmt.Fprintf(w, "  sub  %s\n", sub)
	fmt.Fprintf(w, "  aud  %s\n", strings.Join(t.Audience, ", "))
	if len(t.Highlights) > 0 {
		keys := make([]string, 0, len(t.Highlights))
		for k := range t.Highlights {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		width := 0
		for _, k := range keys {
			width = max(width, len(k))
		}
		for _, k := range keys {
			fmt.Fprintf(w, "  %s  %s\n", s.Dim(fmt.Sprintf("%-*s", width, k)), t.Highlights[k])
		}
	}
	if r.Preflight != nil {
		writePreflight(w, *r.Preflight, s)
	}
	sig := r.Signature
	switch {
	case !sig.Checked:
		fmt.Fprintf(w, "%s  %s  %s\n", s.Bold("signature"), s.Yellow("NOT VERIFIED"), s.Dim(sig.Note))
	case sig.Verified:
		fmt.Fprintf(w, "%s  %s  %s\n", s.Bold("signature"), s.Green("verified"), s.Dim(sig.Note))
	default:
		fmt.Fprintf(w, "%s  %s  %s\n", s.Bold("signature"), s.Red("INVALID"), sig.Note)
	}
	fmt.Fprintf(w, "%s  %s  %s\n", s.Bold("target"), r.Target.Type, r.Target.Source)
	if r.Target.Detail != "" {
		fmt.Fprintf(w, "  %s\n", s.Dim(r.Target.Detail))
	}

	if len(r.Preconditions) > 0 {
		fmt.Fprintf(w, "\n%s\n", s.Bold("token checks"))
		for _, c := range r.Preconditions {
			writeCheck(w, c, s)
		}
	}
	for _, g := range r.Groups {
		head := g.Name
		if g.Effect != "" {
			head += "  " + g.Effect
		}
		applies := map[Tri]string{Pass: s.Green("applies"), Fail: s.Red("does not apply"), Unknown: s.Yellow("may apply")}[g.Status]
		fmt.Fprintf(w, "\n%s  %s\n", s.Bold(head), applies)
		for _, c := range g.Checks {
			writeCheck(w, c, s)
		}
	}

	fmt.Fprintf(w, "\n%s  %s  %s\n", s.Bold("verdict"), s.verdict(r.Verdict), r.Reason)
	if len(r.Hints) > 0 {
		fmt.Fprintf(w, "\n%s\n", s.Bold("likely fix"))
		for i, h := range r.Hints {
			fmt.Fprintf(w, "  %d. %s\n", i+1, wrapText(h.Message, 76, "     "))
			if h.Suggestion != "" {
				fmt.Fprintf(w, "     %s %s\n", s.Dim("try:"), s.Bold(h.Suggestion))
			}
		}
	}
	if len(r.NotChecked) > 0 {
		fmt.Fprintf(w, "\n%s\n", s.Bold("not checked (outside the inputs)"))
		for _, n := range r.NotChecked {
			fmt.Fprintf(w, "  - %s\n", wrapText(n, 76, "    "))
		}
	}
}

func writeCheck(w io.Writer, c Check, s Style) {
	fmt.Fprintf(w, "  %s  %s\n", s.status(c.Status), c.Label)
	if c.Status == Pass && len(c.Actual) > 0 && c.Kind != "principal" {
		fmt.Fprintf(w, "           %s  %s\n", s.Dim("actual  "), quoteAll(c.Actual))
	} else {
		fmt.Fprintf(w, "           %s  %s\n", s.Dim("expected"), quoteAll(c.Expected))
		actual := quoteAll(c.Actual)
		if len(c.Actual) == 0 {
			actual = s.Dim("(none)")
		}
		fmt.Fprintf(w, "           %s  %s\n", s.Dim("actual  "), actual)
	}
	if c.Note != "" {
		fmt.Fprintf(w, "           %s  %s\n", s.Dim("note    "), wrapText(c.Note, 64, "                     "))
	}
}

func quoteAll(v []string) string {
	q := make([]string, len(v))
	for i, s := range v {
		q[i] = fmt.Sprintf("%q", s)
	}
	return strings.Join(q, ", ")
}

// wrapText breaks s at spaces so lines stay under width, indenting
// continuation lines.
func wrapText(s string, width int, indent string) string {
	words := strings.Fields(s)
	var b strings.Builder
	line := 0
	for i, w := range words {
		if i > 0 {
			if line+1+len(w) > width {
				b.WriteString("\n" + indent)
				line = 0
			} else {
				b.WriteByte(' ')
				line++
			}
		}
		b.WriteString(w)
		line += len(w)
	}
	return b.String()
}

// writePreflight prints the token's kind and the evidence. What to do about
// it is printed under "likely fix", so the message is repeated here only
// when there is no fix to give.
func writePreflight(w io.Writer, p Preflight, s Style) {
	var label string
	switch p.Inbound {
	case Pass:
		label = s.Green("inbound") + "  " + s.Dim("from the claims only; not a signature or policy check")
	case Fail:
		label = s.Red("NOT INBOUND") + "  " + p.Code
	default:
		label = s.Yellow("UNCLEAR") + "  " + p.Code
	}
	fmt.Fprintf(w, "%s  %s\n", s.Bold("preflight"), label)
	for _, e := range p.Evidence {
		fmt.Fprintf(w, "  %s\n", s.Dim(wrapText(e, 76, "  ")))
	}
	if p.Inbound != Pass && p.Fix == "" {
		fmt.Fprintf(w, "  %s\n", wrapText(p.Message, 76, "  "))
	}
}
