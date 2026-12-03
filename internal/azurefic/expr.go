package azurefic

import (
	"errors"
	"fmt"
	"strings"
)

// MaxExpressionBytes bounds a claimsMatchingExpression.
const MaxExpressionBytes = 4096

// ErrExpression is wrapped by every expression parse error. An expression
// that does not parse is never treated as matching.
var ErrExpression = errors.New("cannot evaluate claimsMatchingExpression")

// Clause is one `claims['NAME'] OP 'VALUE'` comparison.
type Clause struct {
	Claim string
	Op    string // "eq" or "matches"
	Value string
}

// Expression is a conjunction of clauses (the language has `and` only).
type Expression []Clause

// String renders the expression in its canonical form.
func (x Expression) String() string {
	parts := make([]string, len(x))
	for i, c := range x {
		parts[i] = fmt.Sprintf("claims['%s'] %s '%s'", c.Claim, c.Op, c.Value)
	}
	return strings.Join(parts, " and ")
}

// ParseExpression parses the flexible federated identity credential
// expression language, languageVersion 1:
//
//	expression = clause *( " and " clause )
//	clause     = "claims['" name "']" " " op " " "'" comparand "'"
//	op         = "eq" / "matches"
//
// Parts are separated by exactly one space. The documentation says single
// quotes act as escape characters but does not define the escape, so a
// comparand containing a quote or a backslash is rejected rather than
// guessed at. `or`, `not`, parentheses and any other operator are rejected.
// https://learn.microsoft.com/en-us/entra/workload-id/workload-identities-flexible-federated-identity-credentials#flexible-federated-identity-credential-language-structure
func ParseExpression(s string) (Expression, error) {
	if len(s) > MaxExpressionBytes {
		return nil, fmt.Errorf("%w: longer than %d bytes", ErrExpression, MaxExpressionBytes)
	}
	if s == "" {
		return nil, fmt.Errorf("%w: empty expression", ErrExpression)
	}
	var out Expression
	rest := s
	for {
		c, r, err := parseClause(rest)
		if err != nil {
			return nil, fmt.Errorf("%w: at offset %d: %w", ErrExpression, len(s)-len(rest), err)
		}
		out = append(out, c)
		if r == "" {
			return out, nil
		}
		next, ok := strings.CutPrefix(r, " and ")
		if !ok {
			return nil, fmt.Errorf("%w: at offset %d: expected \" and \" or end of expression, got %q", ErrExpression, len(s)-len(r), clip(r))
		}
		rest = next
	}
}

func parseClause(s string) (Clause, string, error) {
	var c Clause
	r, ok := strings.CutPrefix(s, "claims['")
	if !ok {
		return c, s, fmt.Errorf("expected claims['<name>'], got %q", clip(s))
	}
	end := strings.Index(r, "']")
	if end <= 0 {
		return c, s, errors.New("claim lookup is not closed with ']")
	}
	c.Claim = r[:end]
	for _, ch := range c.Claim {
		if !nameChar(ch) {
			return c, s, fmt.Errorf("claim name %q has a character outside [A-Za-z0-9_]", c.Claim)
		}
	}
	r = r[end+2:]
	r, ok = strings.CutPrefix(r, " ")
	if !ok {
		return c, s, errors.New("expected one space after the claim lookup")
	}
	op, r, ok := strings.Cut(r, " ")
	if !ok {
		return c, s, errors.New("expected an operator followed by one space")
	}
	switch op {
	case "eq", "matches":
		c.Op = op
	default:
		return c, s, fmt.Errorf("unsupported operator %q (only eq and matches are documented)", op)
	}
	r, ok = strings.CutPrefix(r, "'")
	if !ok {
		return c, s, errors.New("comparand must be in single quotes")
	}
	end = strings.Index(r, "'")
	if end < 0 {
		return c, s, errors.New("comparand is not closed with a single quote")
	}
	c.Value = r[:end]
	if strings.Contains(c.Value, "\\") {
		return c, s, errors.New("comparand contains a backslash; escape handling is not documented")
	}
	r = r[end+1:]
	if strings.HasPrefix(r, "'") {
		return c, s, errors.New("comparand contains a quote; escape handling is not documented")
	}
	return c, r, nil
}

func clip(s string) string {
	if len(s) > 24 {
		return s[:24] + "..."
	}
	return s
}

func nameChar(ch rune) bool {
	return ch == '_' || ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9'
}
