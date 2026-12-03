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
