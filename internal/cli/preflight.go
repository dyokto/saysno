package cli

import (
	"fmt"
	"strings"

	"github.com/dyokto/saysno/internal/awspolicy"
	"github.com/dyokto/saysno/internal/azurefic"
	"github.com/dyokto/saysno/internal/preflight"
	"github.com/dyokto/saysno/internal/report"
	"github.com/dyokto/saysno/internal/token"
)

// classify runs preflight before the policy is evaluated.
func classify(tok *token.Token, target preflight.Target) *report.Preflight {
	p := preflight.Classify(tok, target)
	return &p
}

// awsTarget takes the audiences and providers from the Allow statements
// that grant sts:AssumeRoleWithWebIdentity. Each audience keeps its
// condition's operator, since StringEquals compares * and ? literally.
func awsTarget(p *awspolicy.Policy) preflight.Target {
	var target preflight.Target
	for _, accept := range awspolicy.Describe(p, "").Accepts {
		for _, c := range accept.AudienceConditions {
			found, unresolved := audiences(p, c)
			target.Audiences = append(target.Audiences, found...)
			target.Unresolved = append(target.Unresolved, unresolved...)
		}
		target.Issuers = append(target.Issuers, accept.Providers...)
	}
	if len(target.Audiences) > 0 || len(target.Unresolved) > 0 {
		target.Source = "the trust policy"
	}
	return target
}

// audiences reads one :aud condition. A value with a policy variable
// depends on the request, and an operator other than the string ones is
// not modelled, so those are returned as unresolved rather than compared
// as text. Null only asks for aud to be present.
func audiences(p *awspolicy.Policy, c awspolicy.Condition) ([]preflight.Audience, []string) {
	if c.Base == "Null" {
		return nil, nil
	}
	like := c.Base == "StringLike"
	fold := c.Base == "StringEqualsIgnoreCase"
	modelled := like || fold || c.Base == "StringEquals"
	var found []preflight.Audience
	var unresolved []string
	for _, v := range c.Values {
		if !modelled || (p.Version == "2012-10-17" && strings.Contains(v, "${")) {
			unresolved = append(unresolved, fmt.Sprintf("%s %q", c.Operator, v))
			continue
		}
		found = append(found, preflight.Audience{Value: v, Like: like, FoldCase: fold})
	}
	return found, unresolved
}

func azureTarget(creds []azurefic.Credential) preflight.Target {
	var target preflight.Target
	for _, c := range creds {
		target.Audiences = append(target.Audiences, preflight.Exact(c.Audiences...)...)
		target.Issuers = append(target.Issuers, c.Issuer)
	}
	if len(target.Audiences) > 0 {
		target.Source = "the federated credential"
	}
	return target
}

// preflightHint puts the preflight finding first among the likely fixes
// when the token does not look inbound: then the policy is not the first
// thing to change.
func preflightHint(p *report.Preflight) (report.Hint, bool) {
	if p == nil || p.Inbound == report.Pass || p.Fix == "" {
		return report.Hint{}, false
	}
	return report.Hint{Kind: "preflight_" + p.Code, Message: p.Message + " " + p.Fix}, true
}
