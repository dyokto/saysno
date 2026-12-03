package awspolicy

import (
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dyokto/saysno/internal/testjwt"
	"github.com/dyokto/saysno/internal/token"
)

func TestParseErrors(t *testing.T) {
	cases := map[string]string{
		"not JSON":              `{`,
		"array":                 `[]`,
		"duplicate member":      `{"Statement":{"Effect":"Allow","Effect":"Deny","Principal":"*","Action":"sts:*"}}`,
		"trailing data":         `{"Statement":{"Effect":"Allow","Principal":"*","Action":"sts:*"}} {}`,
		"no statement":          `{"Version":"2012-10-17"}`,
		"empty statement":       `{"Statement":[]}`,
		"bad version":           `{"Version":"2020-01-01","Statement":{"Effect":"Allow","Principal":"*","Action":"sts:*"}}`,
		"unknown top level":     `{"Statements":[]}`,
		"lowercase effect":      `{"Statement":{"Effect":"allow","Principal":"*","Action":"sts:*"}}`,
		"no principal":          `{"Statement":{"Effect":"Allow","Action":"sts:*"}}`,
		"NotPrincipal":          `{"Statement":{"Effect":"Allow","NotPrincipal":{"AWS":"x"},"Action":"sts:*"}}`,
		"Resource":              `{"Statement":{"Effect":"Allow","Principal":"*","Action":"sts:*","Resource":"*"}}`,
		"unknown element":       `{"Statement":{"Effect":"Allow","Principal":"*","Action":"sts:*","Conditions":{}}}`,
		"Action and NotAction":  `{"Statement":{"Effect":"Allow","Principal":"*","Action":"a","NotAction":"b"}}`,
		"no action":             `{"Statement":{"Effect":"Allow","Principal":"*"}}`,
		"empty action array":    `{"Statement":{"Effect":"Allow","Principal":"*","Action":[]}}`,
		"numeric action":        `{"Statement":{"Effect":"Allow","Principal":"*","Action":1}}`,
		"principal string":      `{"Statement":{"Effect":"Allow","Principal":"arn:aws:iam::1:root","Action":"sts:*"}}`,
		"principal unknown":     `{"Statement":{"Effect":"Allow","Principal":{"Federal":"x"},"Action":"sts:*"}}`,
		"principal empty":       `{"Statement":{"Effect":"Allow","Principal":{},"Action":"sts:*"}}`,
		"condition not object":  `{"Statement":{"Effect":"Allow","Principal":"*","Action":"sts:*","Condition":[]}}`,
		"operator not object":   `{"Statement":{"Effect":"Allow","Principal":"*","Action":"sts:*","Condition":{"StringEquals":"x"}}}`,
		"operator no keys":      `{"Statement":{"Effect":"Allow","Principal":"*","Action":"sts:*","Condition":{"StringEquals":{}}}}`,
		"null value":            `{"Statement":{"Effect":"Allow","Principal":"*","Action":"sts:*","Condition":{"StringEquals":{"a:b":null}}}}`,
		"object value":          `{"Statement":{"Effect":"Allow","Principal":"*","Action":"sts:*","Condition":{"StringEquals":{"a:b":{}}}}}`,
		"empty value array":     `{"Statement":{"Effect":"Allow","Principal":"*","Action":"sts:*","Condition":{"StringEquals":{"a:b":[]}}}}`,
		"case-duplicate keys":   `{"Statement":{"Effect":"Allow","Principal":"*","Action":"sts:*","Condition":{"StringEquals":{"a:b":"1","A:B":"2"}}}}`,
		"Role not object":       `{"Role":"x"}`,
		"encoded doc garbage":   `{"Role":{"AssumeRolePolicyDocument":"%7B%22Statement"}}`,
		"encoded bad escape":    `{"Role":{"AssumeRolePolicyDocument":"%zz"}}`,
		"policy doc wrong type": `{"AssumeRolePolicyDocument":1}`,
		"statement not object":  `{"Statement":["x"]}`,
		"Sid not string":        `{"Statement":{"Sid":1,"Effect":"Allow","Principal":"*","Action":"sts:*"}}`,
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Parse([]byte(in))
			if err == nil {
				t.Fatal("parsed; want an error")
			}
			if !errors.Is(err, ErrPolicy) {
				t.Fatalf("error %v does not wrap ErrPolicy", err)
			}
		})
	}
	if _, err := Parse([]byte(strings.Repeat(" ", MaxBytes+1))); err == nil {
		t.Fatal("oversized input parsed")
	}
}

func TestParseShapes(t *testing.T) {
	doc := `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Principal":{"Federated":["a","b"]},"Action":["sts:AssumeRoleWithWebIdentity"],"Condition":{"StringEquals":{"x:sub":["1",2,true]}}}}`
	cases := map[string]string{
		"document":         doc,
		"get-role object":  `{"Role":{"RoleName":"r","AssumeRolePolicyDocument":` + doc + `}}`,
		"get-role encoded": `{"Role":{"AssumeRolePolicyDocument":"` + url.QueryEscape(doc) + `"}}`,
		"bare wrapper":     `{"AssumeRolePolicyDocument":` + doc + `}`,
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			p, err := Parse([]byte(in))
			if err != nil {
				t.Fatal(err)
			}
			st := p.Statements[0]
			if len(st.Principal.Federated) != 2 || len(st.Conditions) != 1 {
				t.Fatalf("%+v", st)
			}
			if got := strings.Join(st.Conditions[0].Values, ","); got != "1,2,true" {
				t.Fatalf("values %q", got)
			}
		})
	}
}

func TestSplitOperator(t *testing.T) {
	cases := []struct{ in, q, b string }{
		{"StringEquals", "", "StringEquals"},
		{"StringLikeIfExists", "", "StringLike"},
		{"ForAnyValue:StringEqualsIfExists", "ForAnyValue", "StringEquals"},
		{"ForAllValues:StringNotLike", "ForAllValues", "StringNotLike"},
		{"IfExists", "", "IfExists"},
	}
	for _, c := range cases {
		q, b, _ := splitOperator(c.in)
		if q != c.q || b != c.b {
			t.Errorf("%s: got %q %q", c.in, q, b)
		}
	}
}

func TestTestdataPoliciesParse(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "..", "testdata", "aws", "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no fixtures: %v", err)
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Parse(b); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
}

func FuzzParse(f *testing.F) {
	files, _ := filepath.Glob(filepath.Join("..", "..", "testdata", "aws", "*.json"))
	for _, file := range files {
		if b, err := os.ReadFile(file); err == nil {
			f.Add(b)
		}
	}
	f.Add([]byte(`{"Statement":{"Effect":"Allow","Principal":"*","Action":"sts:*","Condition":{"ForAllValues:StringLikeIfExists":{"a:b":["*","${*}${x}"]}}}}`))
	tok, err := token.Decode(testjwt.Sign(testjwt.GitHub()))
	if err != nil {
		f.Fatal(err)
	}
	ctx := NewContext(tok, nil)
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := Parse(b)
		if err != nil {
			return
		}
		ev := Evaluate(p, tok, ctx)
		switch ev.Verdict {
		case "allowed", "denied", "cannot_evaluate":
		default:
			t.Fatalf("verdict %q", ev.Verdict)
		}
		Describe(p, "")
	})
}
