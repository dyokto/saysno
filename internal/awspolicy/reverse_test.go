package awspolicy

import (
	"strings"
	"testing"
)

func TestDescribeFindings(t *testing.T) {
	k := "token.actions.githubusercontent.com:"
	cases := []struct {
		name    string
		policy  string
		sev     Severity
		snippet string
	}{
		{"no sub", stmt(`{"StringEquals":{"` + k + `aud":"sts.amazonaws.com"}}`), Critical, "No condition on sub"},
		{"only exclusions", stmt(`{"StringNotLike":{"` + k + `sub":"*:pull_request"}}`), Critical, "only exclusions"},
		{"star", stmt(`{"StringLike":{"` + k + `sub":"*"}}`), Critical, "matches every subject"},
		{"any owner", stmt(`{"StringLike":{"` + k + `sub":"repo:*"}}`), Critical, "every GitHub owner"},
		{"owner wildcard", stmt(`{"StringLike":{"` + k + `sub":"repo:octo-*/app:*"}}`), Critical, "wildcard in the owner"},
		{"org wide", stmt(`{"StringLike":{"` + k + `sub":"repo:octo-org/*"}}`), High, "every repository of octo-org"},
		{"repo prefix", stmt(`{"StringLike":{"` + k + `sub":"repo:octo-org/app-*:ref:refs/heads/main"}}`), Medium, "whose name matches"},
		{"any ref", stmt(`{"StringLike":{"` + k + `sub":"repo:octo-org/app:*"}}`), Medium, "any branch, tag"},
		{"no aud", stmt(`{"StringEquals":{"` + k + `sub":"repo:octo-org/app:ref:refs/heads/main"}}`), Medium, "No condition on aud"},
		{"name form without id", stmt(`{"StringEquals":{"` + k + `sub":"repo:octo-org/app:ref:refs/heads/main"}}`), Medium, "Name-based GitHub subjects"},
		{"like without wildcard", stmt(`{"StringLike":{"` + k + `sub":"repo:octo-org/app:ref:refs/heads/main"}}`), Low, "has no wildcard"},
		{"wildcard in equals", stmt(`{"StringEquals":{"` + k + `sub":"repo:octo-org/app:*"}}`), Medium, "compares * and ? literally"},
		{"ForAllValues on sub", stmt(`{"ForAllValues:StringLike":{"` + k + `sub":"repo:octo-org/app:*"}}`), High, "ForAllValues is true when the key is missing"},
		{"ForAnyValue on sub", stmt(`{"ForAnyValue:StringLike":{"` + k + `sub":"repo:octo-org/app:*"}}`), Low, "advises against set operators"},
		{"IfExists on sub", stmt(`{"StringLikeIfExists":{"` + k + `sub":"repo:octo-org/app:*"}}`), Medium, "drop IfExists"},
		{"ignore case on sub", stmt(`{"StringEqualsIgnoreCase":{"` + k + `sub":"repo:octo-org/app:ref:refs/heads/main"}}`), Low, "case-insensitively"},
		{"unmapped key", stmt(`{"StringEquals":{"` + k + `sub":"x","` + k + `repository_owner":"octo-org"}}`), Medium, "not a key AWS populates"},
		{"principal star", `{"Statement":{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity"}}`, Critical, "Principal is \"*\""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, err := Parse([]byte(tc.policy))
			if err != nil {
				t.Fatal(err)
			}
			r := Describe(p, "")
			for _, f := range r.Findings {
				if f.Severity == tc.sev && strings.Contains(f.Message, tc.snippet) {
					return
				}
			}
			t.Errorf("no %s finding containing %q: %+v", tc.sev, tc.snippet, r.Findings)
		})
	}
}

func TestDescribeTightPolicyIsClean(t *testing.T) {
	k := "token.actions.githubusercontent.com:"
	p, err := Parse([]byte(stmt(`{"StringEquals":{"` + k + `aud":"sts.amazonaws.com","` + k + `sub":"repo:octo-org@1/app@2:ref:refs/heads/main","` + k + `repository_id":"2"}}`)))
	if err != nil {
		t.Fatal(err)
	}
	r := Describe(p, ProviderAlias("github"))
	if len(r.Findings) != 0 {
		t.Fatalf("findings on a tight policy: %+v", r.Findings)
	}
	if r.Worst() != "" || len(r.Accepts) != 1 || len(r.Accepts[0].Subjects) != 1 {
		t.Fatalf("%+v", r)
	}
}

func TestDescribeIssuerFilter(t *testing.T) {
	p, err := Parse([]byte(stmt(`{}`)))
	if err != nil {
		t.Fatal(err)
	}
	if r := Describe(p, ProviderAlias("gitlab")); len(r.Accepts) != 0 {
		t.Fatalf("GitHub statement reported for a gitlab filter: %+v", r.Accepts)
	}
	if r := Describe(p, ProviderAlias("https://token.actions.githubusercontent.com/")); len(r.Accepts) != 1 {
		t.Fatalf("URL filter missed the statement: %+v", r)
	}
}

func TestDescribeSkipsDenyAndOtherActions(t *testing.T) {
	p, err := Parse([]byte(`{"Statement":[
		{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111122223333:root"},"Action":"sts:AssumeRole"},
		{"Effect":"Deny","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringLike":{"x:sub":"*:pull_request"}}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	r := Describe(p, "")
	if len(r.Accepts) != 0 || len(r.Denies) != 1 {
		t.Fatalf("%+v", r)
	}
}
