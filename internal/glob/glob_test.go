package glob

import (
	"math/rand/v2"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestMatch(t *testing.T) {
	cases := []struct {
		p, s string
		want bool
	}{
		{"", "", true},
		{"", "a", false},
		{"*", "", true},
		{"*", "anything", true},
		{"?", "", false},
		{"?", "a", true},
		{"?", "ab", false},
		{"a*", "a", true},
		{"a*b", "ab", true},
		{"a*b", "axxb", true},
		{"a*b", "axxbc", false},
		{"*b", "abab", true},
		{"a?c", "abc", true},
		{"a?c", "ac", false},
		{"repo:octo-org/*", "repo:octo-org/app:ref:refs/heads/main", true},
		{"repo:octo-org/*", "repo:octo-org@1/app@2:ref:refs/heads/main", false},
		{"repo:octo-org*", "repo:octo-org@1/app@2:ref:refs/heads/main", true},
		{"repo:octo-org/app:*", "repo:octo-org/app-evil:ref:refs/heads/main", false},
		{"repo:octo-org/app*", "repo:octo-org/app-evil:ref:refs/heads/main", true},
		{"Repo:*", "repo:x", false},
		{"*:pull_request", "repo:a/b:pull_request", true},
		{"**", "x", true},
		{"*?*", "", false},
		{"*?*", "x", true},
		{"é?", "éa", true},
		{"?", "é", true},
		{"a*a*a*a*a*b", strings.Repeat("a", 64), false},
	}
	for _, c := range cases {
		if got := Match(c.p, c.s); got != c.want {
			t.Errorf("Match(%q, %q) = %v, want %v", c.p, c.s, got, c.want)
		}
	}
}

func TestLiteral(t *testing.T) {
	if !Literal("a*").Match("a*") || Literal("a*").Match("ab") || Literal("a?").HasWildcard() {
		t.Fatal("literal pattern treats * or ? as wildcards")
	}
	if Compile("a*").String() != "a*" || !Compile("*?").OnlyWildcards() || Compile("").OnlyWildcards() || Compile("a*").OnlyWildcards() {
		t.Fatal("pattern helpers")
	}
}

// FuzzMatch checks Match against a regular expression built from the same
// pattern.
func FuzzMatch(f *testing.F) {
	f.Add("repo:*/app:*", "repo:o/app:ref")
	f.Add("a?b*", "axbyy")
	f.Fuzz(func(t *testing.T, p, s string) {
		if len(p) > 64 || len(s) > 256 {
			return
		}
		var re strings.Builder
		re.WriteString("^(?s:")
		for _, r := range p {
			switch r {
			case '*':
				re.WriteString(".*")
			case '?':
				re.WriteString(".")
			default:
				re.WriteString(regexp.QuoteMeta(string(r)))
			}
		}
		re.WriteString(")$")
		rx, err := regexp.Compile(re.String())
		if err != nil {
			return
		}
		if got, want := Match(p, s), rx.MatchString(s); got != want {
			t.Fatalf("Match(%q, %q) = %v, regexp says %v", p, s, got, want)
		}
	})
}

func TestAfterAndCovers(t *testing.T) {
	rnd := rand.New(rand.NewPCG(1, 2))
	word := func(alphabet string, n int) string {
		b := make([]byte, rnd.IntN(n+1))
		for i := range b {
			b[i] = alphabet[rnd.IntN(len(alphabet))]
		}
		return string(b)
	}
	for range 50000 {
		p, prefix, s := Compile(word("ab*?", 6)), word("ab", 3), word("ab", 4)
		got := slices.ContainsFunc(p.After(prefix), func(q Pattern) bool { return q.Match(s) })
		if want := p.Match(prefix + s); got != want {
			t.Fatalf("%q after %q matches %q: %v, want %v", p, prefix, s, got, want)
		}
		if q := Compile(word("ab*?", 4)); p.Covers(q) && q.Match(s) && !p.Match(s) {
			t.Fatalf("%q covers %q, but only the second matches %q", p, q, s)
		}
	}
	for _, tc := range []struct {
		p, q string
		want bool
	}{{"*", "a*b", true}, {"*b", "a*b", true}, {"a*", "a", true}, {"?", "a", true}, {"?", "*", false}, {"a", "a*", false}, {"*b", "*", false}} {
		if got := Compile(tc.p).Covers(Compile(tc.q)); got != tc.want {
			t.Errorf("%q covers %q: %v, want %v", tc.p, tc.q, got, tc.want)
		}
	}
}
