package cli

import (
	"fmt"
	"strings"
	"testing"

	"github.com/dyokto/saysno/internal/awspolicy"
	"github.com/dyokto/saysno/internal/preflight"
	"github.com/dyokto/saysno/internal/report"
	"github.com/dyokto/saysno/internal/testjwt"
	"github.com/dyokto/saysno/internal/token"
)

// The audience match follows the operator of the trust policy's :aud
// condition: StringEquals compares * and ? literally, StringLike does not,
// and only the IgnoreCase operators fold case.
func TestAWSTargetOperators(t *testing.T) {
	cases := []struct {
		name     string
		version  string
		operator string
		value    string
		aud      string
		want     report.Tri
	}{
		{"StringLike pattern", "2012-10-17", "StringLike", "app-*", "app-7", report.Pass},
		{"StringEquals star is literal", "2012-10-17", "StringEquals", "app-*", "app-7", report.Unknown},
		{"StringEquals star itself", "2012-10-17", "StringEquals", "app-*", "app-*", report.Pass},
		{"StringEquals is case-sensitive", "2012-10-17", "StringEquals", "app-7", "App-7", report.Unknown},
		{"IgnoreCase", "2012-10-17", "StringEqualsIgnoreCase", "app-7", "App-7", report.Pass},
		{"StringLike is case-sensitive", "2012-10-17", "StringLike", "app-*", "App-7", report.Unknown},
		{"set operator", "2012-10-17", "ForAnyValue:StringLike", "app-*", "app-7", report.Pass},
		{"policy variable", "2012-10-17", "StringEquals", "${aws:PrincipalTag/app}", "${aws:PrincipalTag/app}",
			report.Unknown},
		{"no variables before 2012-10-17", "2008-10-17", "StringEquals", "${app}", "${app}", report.Pass},
		{"Null is not an audience", "2012-10-17", "Null", "false", "false", report.Unknown},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			doc := fmt.Sprintf(`{"Version": %q, "Statement": [{"Effect": "Allow",
				"Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/login.example.com"},
				"Action": "sts:AssumeRoleWithWebIdentity",
				"Condition": {%q: {"login.example.com:aud": %q, "login.example.com:sub": "user-123"}}}]}`,
				c.version, c.operator, c.value)
			policy, err := awspolicy.Parse([]byte(doc))
			if err != nil {
				t.Fatal(err)
			}
			tok, err := token.Decode(testjwt.Sign(map[string]any{"iss": "https://login.example.com",
				"sub": "user-123", "aud": c.aud, "exp": testjwt.FarFuture}))
			if err != nil {
				t.Fatal(err)
			}
			got := preflight.Classify(tok, awsTarget(policy))
			if got.Inbound != c.want {
				t.Fatalf("inbound %s (%s), want %s", got.Inbound, got.Code, c.want)
			}
		})
	}
}

// An :aud condition that cannot be compared from the claims keeps the
// default audiences out: the policy asked for something else. Two :aud
// conditions in one statement must both hold, so neither alone decides.
func TestAWSTargetUnresolved(t *testing.T) {
	cases := map[string]struct {
		condition string
		want      report.Tri
	}{
		"policy variable": {`"StringEquals": {"login.example.com:aud": "${aws:PrincipalTag/aud}"}`,
			report.Unknown},
		"unmodelled operator": {`"ArnLike": {"login.example.com:aud": "arn:aws:iam::*:role/x"}`,
			report.Unknown},
		"two aud conditions": {`"StringEquals": {"login.example.com:aud": "sts.amazonaws.com"},
			"StringLike": {"login.example.com:aud": "app-*"}`, report.Unknown},
		"Null beside StringEquals": {`"StringEquals": {"login.example.com:aud": "sts.amazonaws.com"},
			"Null": {"login.example.com:aud": "false"}`, report.Pass},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			doc := `{"Version": "2012-10-17", "Statement": [{"Effect": "Allow",
				"Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/login.example.com"},
				"Action": "sts:AssumeRoleWithWebIdentity", "Condition": {` + c.condition + `}}]}`
			policy, err := awspolicy.Parse([]byte(doc))
			if err != nil {
				t.Fatal(err)
			}
			tok, err := token.Decode(testjwt.Sign(map[string]any{"iss": "https://login.example.com",
				"sub": "user-123", "aud": "sts.amazonaws.com", "exp": testjwt.FarFuture}))
			if err != nil {
				t.Fatal(err)
			}
			got := preflight.Classify(tok, awsTarget(policy))
			if got.Inbound != c.want {
				t.Fatalf("inbound %s (%s), want %s", got.Inbound, got.Code, c.want)
			}
			last := got.Evidence[len(got.Evidence)-1]
			if c.want == report.Unknown && !strings.Contains(last, "was not compared") {
				t.Fatalf("evidence %q does not name the unresolved condition", got.Evidence)
			}
		})
	}
}
