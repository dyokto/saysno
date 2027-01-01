// Package glob implements the wildcard matching shared by AWS IAM string
// conditions and the Microsoft Entra flexible federated identity credential
// `matches` operator: `*` matches any sequence of characters (including
// none) and `?` matches exactly one character. There is no escape syntax and
// no character class; every other character matches itself, case-sensitively.
//
// AWS: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html#Conditions_String
// Entra: https://learn.microsoft.com/en-us/entra/workload-id/workload-identities-flexible-federated-identity-credentials
package glob

import "unicode/utf8"

// Kind is the type of one pattern element.
type Kind uint8

// Pattern element kinds.
const (
	Lit  Kind = iota // a literal character
	Star             // `*`
	One              // `?`
)

// Elem is one element of a compiled pattern.
type Elem struct {
	Kind Kind
	Rune rune
}

// Pattern is a compiled wildcard pattern.
type Pattern []Elem

// Compile turns s into a pattern in which `*` and `?` are wildcards.
func Compile(s string) Pattern {
	p := make(Pattern, 0, len(s))
	for _, r := range s {
		switch r {
		case '*':
			p = append(p, Elem{Kind: Star})
		case '?':
			p = append(p, Elem{Kind: One})
		default:
			p = append(p, Elem{Kind: Lit, Rune: r})
		}
	}
	return p
}

// Literal turns s into a pattern that matches s only.
func Literal(s string) Pattern {
	p := make(Pattern, 0, len(s))
	for _, r := range s {
		p = append(p, Elem{Kind: Lit, Rune: r})
	}
	return p
}

// HasWildcard reports whether p contains `*` or `?`.
func (p Pattern) HasWildcard() bool {
	for _, e := range p {
		if e.Kind != Lit {
			return true
		}
	}
	return false
}

// OnlyWildcards reports whether p is non-empty and has no literal characters.
func (p Pattern) OnlyWildcards() bool {
	if len(p) == 0 {
		return false
	}
	for _, e := range p {
		if e.Kind == Lit {
			return false
		}
	}
	return true
}

// String renders p back to its source form.
func (p Pattern) String() string {
	b := make([]byte, 0, len(p))
	for _, e := range p {
		switch e.Kind {
		case Star:
			b = append(b, '*')
		case One:
			b = append(b, '?')
		default:
			b = utf8.AppendRune(b, e.Rune)
		}
	}
	return string(b)
}

// Match reports whether s matches p in full. It runs in O(len(p)*len(s))
// time without recursion: on a mismatch it backtracks to the most recent
// `*` only.
func (p Pattern) Match(s string) bool {
	rs := []rune(s)
	pi, si := 0, 0
	starP, starS := -1, 0
	for si < len(rs) {
		if pi < len(p) {
			switch p[pi].Kind {
			case Star:
				starP, starS = pi, si
				pi++
				continue
			case One:
				pi++
				si++
				continue
			default:
				if p[pi].Rune == rs[si] {
					pi++
					si++
					continue
				}
			}
		}
		if starP < 0 {
			return false
		}
		starS++
		pi, si = starP+1, starS
	}
	for pi < len(p) && p[pi].Kind == Star {
		pi++
	}
	return pi == len(p)
}

// Match is Compile(pattern).Match(s).
func Match(pattern, s string) bool {
	return Compile(pattern).Match(s)
}

// After returns what is left of p once it has consumed prefix: s matches one
// of the returned patterns exactly when prefix+s matches p. It is empty when
// no string that starts with prefix matches.
func (p Pattern) After(prefix string) []Pattern {
	at := make([]bool, len(p)+1)
	at[0] = true
	skipStars := func(at []bool) {
		for i, e := range p {
			if at[i] && e.Kind == Star {
				at[i+1] = true
			}
		}
	}
	skipStars(at)
	for _, r := range prefix {
		next := make([]bool, len(p)+1)
		for i, e := range p {
			switch {
			case !at[i]:
			case e.Kind == Star:
				next[i] = true
			case e.Kind == One || e.Rune == r:
				next[i+1] = true
			}
		}
		skipStars(next)
		at = next
	}
	var out []Pattern
	for i, ok := range at {
		if ok {
			out = append(out, p[i:])
		}
	}
	return out
}

// Covers reports whether p matches every string q matches. It can miss a
// case where it does, and never claims one where it does not.
func (p Pattern) Covers(q Pattern) bool {
	pi, qi := 0, 0
	starP, starQ := -1, 0
	for qi < len(q) {
		if pi < len(p) {
			switch {
			case p[pi].Kind == Star:
				starP, starQ = pi, qi
				pi++
				continue
			case p[pi] == q[qi], p[pi].Kind == One && q[qi].Kind == Lit:
				pi++
				qi++
				continue
			}
		}
		if starP < 0 {
			return false
		}
		starQ++
		pi, qi = starP+1, starQ
	}
	for pi < len(p) && p[pi].Kind == Star {
		pi++
	}
	return pi == len(p)
}
