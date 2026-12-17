// Package preflight says what kind of token saysno was given before any
// policy is evaluated. AWS STS, Entra and SPIFFE all hand out JWTs, and a
// token facing the wrong way (an AWS outbound token, a WIMSE workload
// identity token) or of the wrong kind (an access token for an API) looks
// like an inbound federation token until the claims are read.
//
// It reads the header and claims only: no network, no signature check. A
// token it calls inbound may still have a bad signature or be refused.
package preflight

import (
	"fmt"
	"slices"
	"strings"

	"github.com/dyokto/saysno/internal/glob"
	"github.com/dyokto/saysno/internal/report"
	"github.com/dyokto/saysno/internal/token"
)

// Codes, stable in --json.
const (
	CodeInbound     = "inbound"
	CodeWIT         = "wit"
	CodeAWSOutbound = "aws_outbound"
	CodeJWTSVID     = "jwt_svid"
	CodeAccessToken = "access_token"
	CodeIDToken     = "id_token"
	CodeAmbiguous   = "ambiguous"
)

// DefaultAudiences returns the audiences STS and Entra federation tokens
// usually carry. They are used when the target names none.
// https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-in-aws
// https://learn.microsoft.com/en-us/entra/workload-id/workload-identity-federation-create-trust
func DefaultAudiences() []string {
	return []string{"sts.amazonaws.com", "api://AzureADTokenExchange"}
}

// awsOutboundSuffix is the host suffix of the account-specific issuer of
// tokens from sts:GetWebIdentityToken.
// https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_outbound_token_claims.html
const awsOutboundSuffix = ".tokens.sts.global.api.aws"

// Audience is a value the token's aud is expected to hold, with the way the
// target compares it.
type Audience struct {
	Value string
	// Like makes * and ? wildcards, as AWS StringLike does. Otherwise they
	// are literal, as in StringEquals.
	Like bool
	// FoldCase compares without case, as AWS StringEqualsIgnoreCase does.
	FoldCase bool
}

// Exact returns audiences compared as exact strings.
func Exact(values ...string) []Audience {
	out := make([]Audience, len(values))
	for i, v := range values {
		out[i] = Audience{Value: v}
	}
	return out
}

// Target is what the trust configuration expects, when it is known.
type Target struct {
	// Audiences are the values the token's aud is expected to hold.
	Audiences []Audience
	// Issuers are the issuers the target trusts, as URLs or as AWS provider
	// names (the URL without https://). "*" trusts any issuer.
	Issuers []string
	// Unresolved are audience conditions that cannot be compared from the
	// claims alone, such as a value with a policy variable.
	Unresolved []string
	// Source names where Audiences came from, for the evidence. Empty means
	// the target is not known and DefaultAudiences are used.
	Source string
}

// Classify reads tok in the order the markers are trusted, strongest first,
// and stops at the first that applies. The explicit types (wit+jwt,
// at+jwt; RFC 8725 §3.11) come before the audience, since a token can be
// addressed to the right audience and still be the wrong kind.
func Classify(tok *token.Token, target Target) report.Preflight {
	if target.Source == "" {
		target.Audiences = Exact(DefaultAudiences()...)
	}
	p := classify(tok, target)
	if len(target.Unresolved) > 0 && p.Inbound != report.Pass {
		p.Evidence = append(p.Evidence, fmt.Sprintf("%s also expects aud %s, which was not compared",
			target.Source, strings.Join(target.Unresolved, ", ")))
	}
	return p
}

func classify(tok *token.Token, target Target) report.Preflight {
	if p, ok := wit(tok); ok {
		return p
	}
	if p, ok := awsOutbound(tok, target); ok {
		return p
	}
	if p, ok := typedAccessToken(tok); ok {
		return p
	}
	if p, ok := inbound(tok, target); ok {
		return p
	}
	if p, ok := jwtSVID(tok, target); ok {
		return p
	}
	if p, ok := scopedAccessToken(tok); ok {
		return p
	}
	if p, ok := idToken(tok); ok {
		return p
	}
	return report.Preflight{
		Code:     CodeAmbiguous,
		Inbound:  report.Unknown,
		Evidence: []string{"no typ, issuer, audience or claim marks what kind of token this is"},
		Message: "This could be an inbound token from an IdP the target has not been told about, or a token meant " +
			"for something else; the claims alone do not say. Which issuer it came from and who verifies it decide.",
	}
}

// mediaType normalises a typ header for comparison: RFC 7515 §4.1.9 lets
// the "application/" prefix be left out and compares case-insensitively.
func mediaType(tok *token.Token) string {
	typ, _ := tok.Header["typ"].(string)
	typ = strings.ToLower(typ)
	return strings.TrimPrefix(typ, "application/")
}

// wit recognises a WIMSE Workload Identity Token: typ wit+jwt, with the
// workload's key in cnf.jwk (draft-ietf-wimse-workload-creds-03 §5.1). It
// is presented together with a proof of possession to another workload, not
// exchanged at STS or Entra.
func wit(tok *token.Token) (report.Preflight, bool) {
	if mediaType(tok) != "wit+jwt" {
		return report.Preflight{}, false
	}
	evidence := []string{`typ is "wit+jwt"`}
	if cnf, ok := tok.Claims["cnf"].(map[string]any); ok {
		if _, ok := cnf["jwk"]; ok {
			evidence = append(evidence, "cnf.jwk holds the workload's public key")
		}
	}
	return report.Preflight{
		Code:     CodeWIT,
		Inbound:  report.Fail,
		Evidence: evidence,
		Message: "This is a WIMSE Workload Identity Token. A workload presents it to another workload with a proof " +
			"of possession of the cnf key; it is not an OIDC token for STS or Entra.",
		Fix: "Give the cloud an OIDC token from the workload's identity provider, issued for the audience the " +
			"trust configuration expects.",
	}, true
}

// awsOutbound recognises a token from sts:GetWebIdentityToken (IAM outbound
// identity federation). Such a token carries an AWS identity to a service
// outside AWS. It is checked before scope: GetWebIdentityToken copies its
// Scope parameter into a top-level scope claim.
// https://docs.aws.amazon.com/STS/latest/APIReference/API_GetWebIdentityToken.html
//
// AWS accepts these tokens in AssumeRoleWithWebIdentity only in another
// partition, through a provider for that issuer. A target that trusts the
// issuer is left to the inbound check.
// https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_outbound_cross_partition.html
func awsOutbound(tok *token.Token, target Target) (report.Preflight, bool) {
	host := token.IssuerHost(tok.Issuer())
	if !strings.HasSuffix(host, awsOutboundSuffix) || trusts(target, tok.Issuer()) {
		return report.Preflight{}, false
	}
	evidence := []string{fmt.Sprintf("iss host %s is an AWS outbound issuer (*%s)", host, awsOutboundSuffix)}
	if _, ok := tok.Claims["scope"]; ok {
		evidence = append(evidence, "scope is the Scope parameter of GetWebIdentityToken; it does not make this an access token")
	}
	if _, ok := tok.Claims["https://sts.amazonaws.com/"]; ok {
		evidence = append(evidence, `"https://sts.amazonaws.com/" holds the calling AWS identity`)
	}
	return report.Preflight{
		Code:     CodeAWSOutbound,
		Inbound:  report.Fail,
		Evidence: evidence,
		Message: "This token came out of AWS: sts:GetWebIdentityToken issued it so an AWS workload can call a " +
			"service outside AWS. AssumeRoleWithWebIdentity takes a token coming in from an external IdP, and " +
			"refuses GetWebIdentityToken tokens from the same partition.",
		Fix: "Give this token to the external service it is addressed to. To reach a role in the same " +
			"partition, use AssumeRole; to federate in, use a token from the IdP the trust policy names.",
	}, true
}

// inbound reports a token whose aud is one the target expects. That is what
// an IdP's token for this target looks like, whatever else it carries.
func inbound(tok *token.Token, target Target) (report.Preflight, bool) {
	audiences, _ := tok.Audience()
	for _, audience := range audiences {
		if !expects(target, audience) {
			continue
		}
		return report.Preflight{
			Code:     CodeInbound,
			Inbound:  report.Pass,
			Evidence: []string{fmt.Sprintf("aud %q is an audience %s expects", audience, source(target))},
			Message: "The audience matches what the target expects. The issuer is left to the policy " +
				"checks, and this is not validation.",
		}, true
	}
	return report.Preflight{}, false
}

// jwtSVID recognises a JWT-SVID: sub is a SPIFFE ID and aud and exp are
// present (SPIFFE JWT-SVID §3.1 to §3.3). A JWT-SVID can be an inbound
// assertion when the target trusts its issuer and audience; reaching here
// means the audience did not match.
// https://github.com/spiffe/spiffe/blob/main/standards/JWT-SVID.md
func jwtSVID(tok *token.Token, target Target) (report.Preflight, bool) {
	audiences, hasAudience := tok.Audience()
	_, hasExpiry := tok.Claims["exp"]
	if !strings.HasPrefix(tok.Subject(), "spiffe://") || !hasAudience || !hasExpiry {
		return report.Preflight{}, false
	}
	return report.Preflight{
		Code:    CodeJWTSVID,
		Inbound: report.Unknown,
		Evidence: []string{
			"sub is a SPIFFE ID",
			notExpected(audiences, target),
		},
		Message: "This is a JWT-SVID addressed to another service. A JWT-SVID can be exchanged at STS or Entra " +
			"when the target trusts the SPIFFE issuer and the SVID is minted for the target's audience.",
		Fix: svidFix(target.Audiences),
	}, true
}

// accessTokenMessage and accessTokenFix are shared by the typed and the
// scope-only access token cases.
const (
	accessTokenMessage = "This looks like an access token for an API. A resource server accepts it; " +
		"STS and Entra want a token the IdP issued for them."
	accessTokenFix = "Request an ID token from the IdP with the audience the trust configuration " +
		"expects."
)

// typedAccessToken recognises a JWT access token by typ at+jwt
// (RFC 9068 §2.1), whatever its audience.
func typedAccessToken(tok *token.Token) (report.Preflight, bool) {
	if mediaType(tok) != "at+jwt" {
		return report.Preflight{}, false
	}
	return report.Preflight{
		Code:     CodeAccessToken,
		Inbound:  report.Fail,
		Evidence: []string{`typ is "at+jwt" (RFC 9068 §2.1)`},
		Message:  accessTokenMessage,
		Fix:      accessTokenFix,
	}, true
}

// scopedAccessToken recognises a token that carries scope (RFC 9068
// §2.2.3, RFC 8693 §4.2) or scp. Scope alone is not proof: ID tokens and
// other JWTs can carry it too.
func scopedAccessToken(tok *token.Token) (report.Preflight, bool) {
	for _, name := range []string{"scope", "scp"} {
		if _, ok := tok.Claims[name]; !ok {
			continue
		}
		return report.Preflight{
			Code:     CodeAccessToken,
			Inbound:  report.Unknown,
			Evidence: []string{name + " is present, which access tokens carry; on its own it is not proof"},
			Message:  accessTokenMessage,
			Fix:      accessTokenFix,
		}, true
	}
	return report.Preflight{}, false
}

// idToken recognises an OpenID Connect ID token from a login: nonce and
// auth_time (OpenID Connect Core 1.0 §2) or at_hash (§3.1.3.6). STS and
// Entra take ID tokens, but a login's token is addressed to the app the user
// signed in to.
func idToken(tok *token.Token) (report.Preflight, bool) {
	var present []string
	for _, name := range []string{"nonce", "auth_time", "at_hash"} {
		if _, ok := tok.Claims[name]; ok {
			present = append(present, name)
		}
	}
	if len(present) == 0 {
		return report.Preflight{}, false
	}
	return report.Preflight{
		Code:     CodeIDToken,
		Inbound:  report.Unknown,
		Evidence: []string{strings.Join(present, ", ") + " present, as in an ID token from a user login"},
		Message: "This looks like an ID token from a user signing in to an app. STS and Entra can accept one, " +
			"but only for an audience they are configured with, and this one's aud is not.",
		Fix: "Add the token's aud (the app's client ID) to the trust configuration, or request a token for " +
			"the audience it already expects.",
	}, true
}

// svidFix names the audience to request. An AWS StringLike pattern is not
// an audience anyone can request, so a literal one is preferred.
func svidFix(audiences []Audience) string {
	for _, audience := range audiences {
		if !audience.Like || !glob.Compile(audience.Value).HasWildcard() {
			return fmt.Sprintf("Fetch a JWT-SVID with audience %q.", audience.Value)
		}
	}
	if len(audiences) == 0 {
		return "Fetch a JWT-SVID with the audience the trust configuration expects."
	}
	return fmt.Sprintf("Fetch a JWT-SVID with an audience that matches %q.", audiences[0].Value)
}

// notExpected is the evidence that aud is not one the target names. The
// list is left out when every audience of the target is unresolved.
func notExpected(audiences []string, target Target) string {
	if len(target.Audiences) == 0 {
		return fmt.Sprintf("aud %s is not an audience %s expects", quote(audiences), source(target))
	}
	return fmt.Sprintf("aud %s is not an audience %s expects (%s)", quote(audiences), source(target),
		quote(values(target.Audiences)))
}

func expects(target Target, audience string) bool {
	return slices.ContainsFunc(target.Audiences, func(want Audience) bool {
		switch {
		case want.Like:
			return glob.Match(want.Value, audience)
		case want.FoldCase:
			return strings.EqualFold(want.Value, audience)
		default:
			return want.Value == audience
		}
	})
}

func values(audiences []Audience) []string {
	out := make([]string, len(audiences))
	for i, a := range audiences {
		out[i] = a.Value
	}
	return out
}

func trusts(target Target, issuer string) bool {
	name := token.ProviderName(issuer)
	return slices.ContainsFunc(target.Issuers, func(trusted string) bool {
		return trusted == "*" || trusted == issuer || token.ProviderName(trusted) == name
	})
}

func source(target Target) string {
	if target.Source == "" {
		return "STS or Entra usually"
	}
	return target.Source
}

func quote(values []string) string {
	quoted := make([]string, len(values))
	for i, v := range values {
		quoted[i] = fmt.Sprintf("%q", v)
	}
	return strings.Join(quoted, ", ")
}
