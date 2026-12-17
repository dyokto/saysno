package cli

import (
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
// that grant sts:AssumeRoleWithWebIdentity.
func awsTarget(p *awspolicy.Policy) preflight.Target {
	var target preflight.Target
	for _, accept := range awspolicy.Describe(p, "").Accepts {
		target.Audiences = append(target.Audiences, accept.Audiences...)
		target.Issuers = append(target.Issuers, accept.Providers...)
	}
	if len(target.Audiences) > 0 {
		target.Source = "the trust policy"
	}
	return target
}

func azureTarget(creds []azurefic.Credential) preflight.Target {
	var target preflight.Target
	for _, c := range creds {
		target.Audiences = append(target.Audiences, c.Audiences...)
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
