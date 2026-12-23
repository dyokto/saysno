package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// The v1 fields that docs/stability.md promises. Unlike the golden files this
// list is not rewritten by -update: removing or renaming a field fails here
// and needs a new schema version.
var contract = map[string]struct {
	args   []string
	fields []string
}{
	"saysno.result/v1": {
		[]string{"check", "--json", "--policy", "testdata/aws/trust-name-form.json", "testdata/tokens/github-immutable.jwt"},
		[]string{
			"schema", "saysno_version", "verdict", "reason",
			"token.kind", "token.issuer", "token.subject", "token.subject_form", "token.audience", "token.expires", "token.alg", "token.kid", "token.highlights",
			"preflight.code", "preflight.inbound", "preflight.evidence", "preflight.message",
			"signature.verified", "signature.checked", "signature.note",
			"target.type", "target.source", "target.detail",
			"preconditions.kind", "preconditions.label", "preconditions.expected", "preconditions.actual", "preconditions.status",
			"groups.name", "groups.effect", "groups.status",
			"groups.checks.kind", "groups.checks.label", "groups.checks.operator", "groups.checks.key", "groups.checks.expected", "groups.checks.actual", "groups.checks.status",
			"hints.kind", "hints.message", "hints.suggestion", "not_checked",
		},
	},
	"saysno.reverse/v1": {
		[]string{"reverse", "--json", "--issuer", "github", "--policy", "testdata/aws/trust-broad.json"},
		[]string{
			"schema", "saysno_version", "source", "issuer_filter",
			"accepts.statement", "accepts.providers", "accepts.audiences", "accepts.any_subject", "accepts.other_conditions",
			"accepts.subjects.operator", "accepts.subjects.pattern", "accepts.subjects.meaning",
			"findings.severity", "findings.statement", "findings.key", "findings.message",
		},
	},
	"saysno.decode/v1": {
		[]string{"decode", "testdata/tokens/github-immutable.jwt"},
		[]string{
			"schema", "saysno_version", "verified", "kind", "header", "claims", "signature",
			"token.kind", "token.issuer", "token.subject", "token.audience", "token.alg",
			"preflight.code", "preflight.inbound", "preflight.evidence", "preflight.message",
		},
	},
}

func TestContractFields(t *testing.T) {
	repoRoot(t)
	for schema, tc := range contract {
		t.Run(schema, func(t *testing.T) {
			env, out, errb := testEnv("")
			Run(context.Background(), tc.args, env)
			var doc map[string]any
			if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
				t.Fatalf("%v\nstderr: %s", err, errb)
			}
			if doc["schema"] != schema {
				t.Fatalf("schema %q, want %q", doc["schema"], schema)
			}
			for _, f := range tc.fields {
				if !hasField(doc, strings.Split(f, ".")) {
					t.Errorf("%s: field %s is missing", schema, f)
				}
			}
		})
	}
}

// hasField looks path up in v. In a list, one element that has it is enough.
func hasField(v any, path []string) bool {
	if len(path) == 0 {
		return true
	}
	switch v := v.(type) {
	case map[string]any:
		child, ok := v[path[0]]
		return ok && hasField(child, path[1:])
	case []any:
		for _, e := range v {
			if hasField(e, path) {
				return true
			}
		}
	}
	return false
}

// A list field is [] when it is empty, never null.
func TestJSONHasNoNull(t *testing.T) {
	repoRoot(t)
	for _, args := range [][]string{
		{"check", "--json", "--policy", "testdata/aws/trust-immutable.json", "x.y.z"},
		{"check", "--json", "--policy", "testdata/azure/fic-flexible.json", "testdata/tokens/gitlab.jwt"},
		{"reverse", "--json", "--policy", "testdata/aws/trust-broad.json"},
		{"reverse", "--json", "--issuer", "gitlab", "--policy", "testdata/aws/trust-immutable.json"},
		{"decode", "testdata/tokens/wit.jwt"},
	} {
		env, out, _ := testEnv("")
		Run(context.Background(), args, env)
		if !json.Valid(out.Bytes()) {
			t.Fatalf("%v: not JSON: %s", args, out)
		}
		if bytes.Contains(out.Bytes(), []byte(": null")) {
			t.Errorf("%v prints null:\n%s", args, out)
		}
	}
}
