package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// The v1 fields that docs/stability.md promises, with the JSON type of those
// that are not strings. Unlike the golden files this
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
			"token.kind", "token.issuer", "token.subject", "token.subject_form", "token.audience:list", "token.expires", "token.alg", "token.kid", "token.highlights:object",
			"preflight.code", "preflight.inbound", "preflight.evidence:list", "preflight.message",
			"signature.verified:bool", "signature.checked:bool", "signature.note",
			"target.type", "target.source", "target.detail",
			"preconditions:list", "preconditions.kind", "preconditions.label", "preconditions.expected:list", "preconditions.actual:list", "preconditions.status",
			"groups:list", "groups.name", "groups.effect", "groups.status",
			"groups.checks:list", "groups.checks.kind", "groups.checks.label", "groups.checks.operator", "groups.checks.key", "groups.checks.expected:list", "groups.checks.actual:list", "groups.checks.status",
			"hints:list", "hints.kind", "hints.message", "hints.suggestion", "not_checked:list",
		},
	},
	"saysno.reverse/v1": {
		[]string{"reverse", "--json", "--issuer", "github", "--policy", "testdata/aws/trust-broad.json"},
		[]string{
			"schema", "saysno_version", "source", "issuer_filter",
			"accepts:list", "accepts.statement", "accepts.providers:list", "accepts.audiences:list", "accepts.any_subject:bool",
			"accepts.subjects:list", "accepts.excluded:list", "accepts.other_conditions:list", "denies:list",
			"accepts.subjects.operator", "accepts.subjects.pattern", "accepts.subjects.meaning",
			"findings:list", "findings.severity", "findings.statement", "findings.key", "findings.message",
		},
	},
	"saysno.migrate/v1": {
		[]string{"migrate", "--json", "--repos", "testdata/migrate/repos.json", "testdata/migrate/policies"},
		[]string{
			"schema", "saysno_version", "repositories:number", "policies:number", "github_policies:number", "findings:list",
			"findings.source", "findings.rule", "findings.effect", "findings.operator", "findings.pattern", "findings.suggestion",
			"findings.repositories:list", "findings.note",
		},
	},
	"saysno.decode/v1": {
		[]string{"decode", "testdata/tokens/github-immutable.jwt"},
		[]string{
			"schema", "saysno_version", "verified:bool", "kind", "header:object", "claims:object", "signature",
			"token.kind", "token.issuer", "token.subject", "token.audience:list", "token.alg",
			"preflight.code", "preflight.inbound", "preflight.evidence:list", "preflight.message",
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
				path, want, typed := strings.Cut(f, ":")
				if !typed {
					want = "string"
				}
				got := types(doc, strings.Split(path, "."))
				if len(got) == 0 {
					t.Errorf("%s: field %s is missing", schema, path)
				}
				for _, g := range got {
					if g != want {
						t.Errorf("%s: field %s is a %s, want %s", schema, path, g, want)
					}
				}
			}
		})
	}
}

// types returns the JSON type of path wherever it is present in v, looking
// into every element of a list.
func types(v any, path []string) []string {
	if len(path) == 0 {
		return []string{jsonType(v)}
	}
	switch v := v.(type) {
	case map[string]any:
		if child, ok := v[path[0]]; ok {
			return types(child, path[1:])
		}
	case []any:
		var out []string
		for _, e := range v {
			out = append(out, types(e, path)...)
		}
		return out
	}
	return nil
}

func jsonType(v any) string {
	switch v.(type) {
	case string:
		return "string"
	case bool:
		return "bool"
	case float64:
		return "number"
	case []any:
		return "list"
	case map[string]any:
		return "object"
	}
	return "null"
}

// A list field is [] when it is empty, never null.
func TestJSONHasNoNull(t *testing.T) {
	repoRoot(t)
	for _, args := range [][]string{
		{"check", "--json", "--policy", "testdata/aws/trust-immutable.json", "x.y.z"},
		{"check", "--json", "--policy", "testdata/azure/fic-flexible.json", "testdata/tokens/gitlab.jwt"},
		{"reverse", "--json", "--policy", "testdata/aws/trust-broad.json"},
		{"reverse", "--json", "--issuer", "gitlab", "--policy", "testdata/aws/trust-immutable.json"},
		{"migrate", "--json", "--repos", "testdata/migrate/repos.json", "testdata/migrate/policies"},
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
