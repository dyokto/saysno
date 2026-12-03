// Package awspolicy parses an AWS IAM role trust policy and evaluates it
// against a web identity token the way AWS STS does for
// sts:AssumeRoleWithWebIdentity.
//
// Grammar and elements: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_grammar.html
// Condition operators: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html
// Multiple keys and values: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-logic-multiple-context-keys-or-values.html
// Set operators: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-single-vs-multi-valued-context-keys.html
// OIDC context keys: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html#condition-keys-wif
package awspolicy

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/dyokto/saysno/internal/strictjson"
	"github.com/dyokto/saysno/internal/token"
)

// MaxBytes bounds a policy document. IAM caps role trust policies at
// 2048 characters by default (4096 with a quota increase); this leaves room
// for the get-role wrapper and pretty-printing.
const MaxBytes = 1 << 20

// ErrPolicy is wrapped by every parse error.
var ErrPolicy = errors.New("invalid trust policy")

// Policy is a parsed trust policy.
type Policy struct {
	Version    string
	Statements []Statement
}

// Statement is one entry of the Statement array.
type Statement struct {
	Index      int
	Sid        string
	Effect     string // Allow or Deny
	Principal  Principal
	Actions    []string
	NotAction  bool
	Conditions []Condition
}

// Principal is the Principal element. Trust policies name who may assume the
// role; web identity callers appear as "Federated".
type Principal struct {
	Wildcard  bool                // "Principal": "*"
	Federated []string            // "Federated": ...
	Other     map[string][]string // AWS, Service, CanonicalUser
}

// Condition is one key under one operator in a Condition block.
type Condition struct {
	Operator  string // as written, e.g. "ForAnyValue:StringLikeIfExists"
	Qualifier string // "", "ForAnyValue" or "ForAllValues"
	Base      string // operator without qualifier and IfExists, e.g. "StringLike"
	IfExists  bool
	Key       string
	Values    []string
}

// Parse reads a trust policy. It accepts the policy document itself, the
// output of `aws iam get-role` ({"Role": {"AssumeRolePolicyDocument": ...}}),
// and a document that is URL-encoded inside a string, as the IAM API
// returns it. Unknown elements are errors rather than being ignored.
func Parse(b []byte) (*Policy, error) {
	if len(b) > MaxBytes {
		return nil, fmt.Errorf("%w: larger than %d bytes", ErrPolicy, MaxBytes)
	}
	doc, err := strictjson.DecodeObject(b)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrPolicy, err)
	}
	doc, err = unwrap(doc)
	if err != nil {
		return nil, err
	}
	return parseDocument(doc)
}

// LooksLike reports whether a decoded JSON document has the shape of a trust
// policy or a get-role response.
func LooksLike(doc map[string]any) bool {
	for _, k := range []string{"Statement", "Role", "AssumeRolePolicyDocument"} {
		if _, ok := doc[k]; ok {
			return true
		}
	}
	return false
}

func unwrap(doc map[string]any) (map[string]any, error) {
	if role, ok := doc["Role"]; ok {
		r, ok := role.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%w: \"Role\" is not an object", ErrPolicy)
		}
		doc = r
	}
	inner, ok := doc["AssumeRolePolicyDocument"]
	if !ok {
		return doc, nil
	}
	switch v := inner.(type) {
	case map[string]any:
		return v, nil
	case string:
		s, err := url.QueryUnescape(v)
		if err != nil {
			return nil, fmt.Errorf("%w: AssumeRolePolicyDocument is not URL-encoded JSON: %w", ErrPolicy, err)
		}
		m, err := strictjson.DecodeObject([]byte(s))
		if err != nil {
			return nil, fmt.Errorf("%w: AssumeRolePolicyDocument: %w", ErrPolicy, err)
		}
		return m, nil
	default:
		return nil, fmt.Errorf("%w: AssumeRolePolicyDocument is neither an object nor a string", ErrPolicy)
	}
}

func parseDocument(doc map[string]any) (*Policy, error) {
	for k := range doc {
		switch k {
		case "Version", "Id", "Statement":
		default:
			return nil, fmt.Errorf("%w: unknown top-level element %q", ErrPolicy, k)
		}
	}
	p := &Policy{}
	if v, ok := doc["Version"]; ok {
		s, ok := v.(string)
		if !ok || (s != "2012-10-17" && s != "2008-10-17") {
			return nil, fmt.Errorf("%w: Version must be \"2012-10-17\" or \"2008-10-17\"", ErrPolicy)
		}
		p.Version = s
	}
	var raw []any
	switch v := doc["Statement"].(type) {
	case []any:
		raw = v
	case map[string]any:
		raw = []any{v}
	case nil:
		return nil, fmt.Errorf("%w: no Statement", ErrPolicy)
	default:
		return nil, fmt.Errorf("%w: Statement is neither an object nor an array", ErrPolicy)
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("%w: Statement is empty", ErrPolicy)
	}
	for i, r := range raw {
		m, ok := r.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%w: Statement[%d] is not an object", ErrPolicy, i)
		}
		st, err := parseStatement(i, m)
		if err != nil {
			return nil, err
		}
		p.Statements = append(p.Statements, st)
	}
	return p, nil
}

func parseStatement(i int, m map[string]any) (Statement, error) {
	st := Statement{Index: i}
	errf := func(format string, a ...any) error {
		return fmt.Errorf("%w: Statement[%d]: %s", ErrPolicy, i, fmt.Sprintf(format, a...))
	}
	for k := range m {
		switch k {
		case "Sid", "Effect", "Principal", "Action", "NotAction", "Condition":
		case "NotPrincipal":
			return st, errf("NotPrincipal is not supported in role trust policies")
		case "Resource", "NotResource":
			return st, errf("%s is not valid in a role trust policy", k)
		default:
			return st, errf("unknown element %q", k)
		}
	}
	if v, ok := m["Sid"]; ok {
		s, ok := v.(string)
		if !ok {
			return st, errf("Sid is not a string")
		}
		st.Sid = s
	}
	eff, _ := m["Effect"].(string)
	if eff != "Allow" && eff != "Deny" {
		return st, errf("Effect must be \"Allow\" or \"Deny\" (case-sensitive), got %v", m["Effect"])
	}
	st.Effect = eff

	pr, ok := m["Principal"]
	if !ok {
		return st, errf("no Principal; a role trust policy statement must name one")
	}
	p, err := parsePrincipal(pr)
	if err != nil {
		return st, errf("Principal: %v", err)
	}
	st.Principal = p

	_, hasA := m["Action"]
	_, hasNA := m["NotAction"]
	switch {
	case hasA && hasNA:
		return st, errf("both Action and NotAction")
	case !hasA && !hasNA:
		return st, errf("no Action")
	}
	key := "Action"
	if hasNA {
		key, st.NotAction = "NotAction", true
	}
	acts, err := stringList(m[key])
	if err != nil {
		return st, errf("%s: %v", key, err)
	}
	st.Actions = acts

	if c, ok := m["Condition"]; ok {
		conds, err := parseConditions(c)
		if err != nil {
			return st, errf("Condition: %v", err)
		}
		st.Conditions = conds
	}
	return st, nil
}

func parsePrincipal(v any) (Principal, error) {
	var p Principal
	switch x := v.(type) {
	case string:
		if x != "*" {
			return p, errors.New("a string Principal must be \"*\"")
		}
		p.Wildcard = true
		return p, nil
	case map[string]any:
		if len(x) == 0 {
			return p, errors.New("empty")
		}
		for k, val := range x {
			list, err := stringList(val)
			if err != nil {
				return p, fmt.Errorf("%s: %w", k, err)
			}
			switch k {
			case "Federated":
				p.Federated = list
			case "AWS", "Service", "CanonicalUser":
				if p.Other == nil {
					p.Other = map[string][]string{}
				}
				p.Other[k] = list
			default:
				return p, fmt.Errorf("unknown principal type %q", k)
			}
		}
		return p, nil
	default:
		return p, errors.New("neither \"*\" nor an object")
	}
}

// stringList reads a string or a non-empty array of strings.
func stringList(v any) ([]string, error) {
	switch x := v.(type) {
	case string:
		return []string{x}, nil
	case []any:
		if len(x) == 0 {
			return nil, errors.New("empty array")
		}
		out := make([]string, 0, len(x))
		for _, e := range x {
			s, ok := e.(string)
			if !ok {
				return nil, errors.New("array element is not a string")
			}
			out = append(out, s)
		}
		return out, nil
	default:
		return nil, errors.New("neither a string nor an array of strings")
	}
}

// conditionValues reads a condition value: a string, number or boolean, or a
// non-empty array of those. IAM compares them as strings.
func conditionValues(v any) ([]string, error) {
	if arr, ok := v.([]any); ok {
		if len(arr) == 0 {
			return nil, errors.New("empty value array")
		}
		out := make([]string, 0, len(arr))
		for _, e := range arr {
			s, ok := scalar(e)
			if !ok {
				return nil, errors.New("value array element is not a string, number or boolean")
			}
			out = append(out, s)
		}
		return out, nil
	}
	s, ok := scalar(v)
	if !ok {
		return nil, errors.New("value is not a string, number, boolean or array of those")
	}
	return []string{s}, nil
}

func scalar(v any) (string, bool) {
	switch v.(type) {
	case string, json.Number, bool:
		return token.ScalarString(v)
	}
	return "", false
}

func parseConditions(v any) ([]Condition, error) {
	block, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("not an object")
	}
	var out []Condition
	ops := make([]string, 0, len(block))
	for op := range block {
		ops = append(ops, op)
	}
	slices.Sort(ops)
	for _, op := range ops {
		keys, ok := block[op].(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%s: not an object of key/value pairs", op)
		}
		if len(keys) == 0 {
			return nil, fmt.Errorf("%s: no keys", op)
		}
		qual, base, ifExists := splitOperator(op)
		names := make([]string, 0, len(keys))
		for k := range keys {
			names = append(names, k)
		}
		slices.Sort(names)
		seen := map[string]bool{}
		for _, k := range names {
			if seen[strings.ToLower(k)] {
				return nil, fmt.Errorf("%s: key %q appears twice (keys are case-insensitive)", op, k)
			}
			seen[strings.ToLower(k)] = true
			vals, err := conditionValues(keys[k])
			if err != nil {
				return nil, fmt.Errorf("%s: %s: %w", op, k, err)
			}
			out = append(out, Condition{Operator: op, Qualifier: qual, Base: base, IfExists: ifExists, Key: k, Values: vals})
		}
	}
	return out, nil
}

func splitOperator(op string) (qual, base string, ifExists bool) {
	base = op
	if q, rest, ok := strings.Cut(op, ":"); ok {
		qual, base = q, rest
	}
	if b, ok := strings.CutSuffix(base, "IfExists"); ok && b != "" {
		base, ifExists = b, true
	}
	return qual, base, ifExists
}
