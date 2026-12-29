package awspolicy

import (
	"strings"

	"github.com/dyokto/saysno/internal/report"
	"github.com/dyokto/saysno/internal/token"
)

// KeyState says what is known about a condition key in the request context.
type KeyState int

// Key states.
const (
	// Present: AWS puts this key in the request context and the token
	// carries the claim behind it.
	Present KeyState = iota
	// Absent: AWS maps this key for the provider, but the token lacks the
	// claim, so the key is not in the request context.
	Absent
	// Unmapped: the key is not in AWS's documented mapping for the token's
	// provider (or belongs to another provider). AWS does not populate it,
	// so it is treated as absent, but a result that only holds because of
	// that is reported as unknown rather than trusted.
	Unmapped
	// Unknown: the key comes from the request rather than the token
	// (aws:*, sts:*, ...) and was not supplied with --context.
	Unknown
)

// KeyInfo is the result of looking a key up.
type KeyInfo struct {
	State  KeyState
	Values []string
	Multi  bool   // the key is multivalued (needs ForAnyValue/ForAllValues)
	Source string // where the value came from, e.g. "claim azp"
	Note   string
}

// mappedKey reports whether AWS STS maps the condition key suffix to a
// token claim, per
// https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html#condition-keys-wif
//
// Default mapping (any OIDC provider): amr, aud (azp if set, else aud),
// email, oaud (the first aud value), sub.
// GitHub (token.actions.githubusercontent.com) adds actor, actor_id,
// job_workflow_ref, repository, repository_id, repository_owner_id,
// workflow, ref, environment, enterprise_id.
// CircleCI (oidc.circleci.com/org/<org-id>) adds oidc.circleci.com/project-id,
// per the CircleCI tab of the same page:
// https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html#circleci
func mappedKey(suffix, provider string) bool {
	switch suffix {
	case "amr", "aud", "email", "oaud", "sub":
		return true
	case "actor", "actor_id", "job_workflow_ref", "repository", "repository_id",
		"repository_owner_id", "workflow", "ref", "environment", "enterprise_id":
		return provider == "token.actions.githubusercontent.com"
	case "oidc.circleci.com/project-id":
		org, ok := strings.CutPrefix(provider, "oidc.circleci.com/org/")
		return ok && org != "" && !strings.ContainsAny(org, "/?#")
	}
	return false
}

const audienceNote = "token has several aud values and no azp claim; STS rejects it with InvalidIdentityToken before it reads the trust policy"

// CheckAudience applies the rule STS enforces before policy evaluation: "A
// token with more than one aud value must contain an azp claim. Otherwise,
// the request fails with InvalidIdentityToken."
// https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html#condition-keys-wif
//
// It is a check on the token, not on the policy, so Evaluate does not apply
// it: a caller of Evaluate must call CheckAudience too.
//
// ok is false when the token does not have several audiences, so the rule
// does not apply.
func CheckAudience(tok *token.Token) (c report.Check, ok bool) {
	aud, _ := tok.Audience()
	if len(aud) < 2 {
		return report.Check{}, false
	}
	c = report.Check{Kind: "audience", Label: "azp (required with several aud values)", Expected: []string{"an azp claim"}}
	azp, has := tok.Claims["azp"]
	if !has {
		c.Status = report.Fail
		c.Note = audienceNote + ". Request a token with one audience, or have the issuer set azp"
		return c, true
	}
	s, isScalar := token.ScalarString(azp)
	if !isScalar || s == "" {
		c.Status, c.Note = report.Unknown, "azp claim is empty or not a string"
		return c, true
	}
	c.Status, c.Actual = report.Pass, []string{s}
	return c, true
}

// Context is the request context AWS STS builds for an
// AssumeRoleWithWebIdentity call with one token.
type Context struct {
	Provider string // issuer without https://, the IAM OIDC provider name
	tok      *token.Token
	issuer   string
	extra    map[string][]string // lowercased key -> values, from --context
}

// NewContext builds the request context for tok. extra supplies request-side
// keys (aws:SourceIp, sts:RoleSessionName, ...) that the token cannot.
func NewContext(tok *token.Token, extra map[string][]string) *Context {
	c := &Context{
		Provider: token.ProviderName(tok.Issuer()),
		tok:      tok,

		extra: map[string][]string{},
	}
	if strings.HasPrefix(tok.Issuer(), "https://") {
		c.issuer = c.Provider
	}
	for k, v := range extra {
		c.extra[strings.ToLower(k)] = v
	}
	return c
}

// Lookup resolves a condition key. Key names are case-insensitive in IAM.
func (c *Context) Lookup(key string) KeyInfo {
	lk := strings.ToLower(key)
	// Keys of the token's provider always come from the token; --context
	// cannot override them.
	prefix := strings.ToLower(c.Provider) + ":"
	if suffix, ok := strings.CutPrefix(lk, prefix); ok {
		return c.lookupClaim(suffix)
	}
	if v, ok := c.extra[lk]; ok {
		return KeyInfo{State: Present, Values: v, Multi: len(v) > 1, Source: "--context"}
	}
	p, _, hasColon := strings.Cut(lk, ":")
	if hasColon && strings.Contains(p, ".") {
		return KeyInfo{State: Unmapped, Note: "key belongs to identity provider " + p +
			", not to the token's issuer; AWS does not put it in the request context"}
	}
	return KeyInfo{State: Unknown, Note: "request-side key; its value is not in the token (supply it with --context " + key + "=VALUE)"}
}

func (c *Context) lookupClaim(suffix string) KeyInfo {
	if !mappedKey(suffix, c.issuer) {
		note := "AWS does not map a \"" + suffix + "\" key for this provider"
		if _, has := c.tok.Claims[suffix]; has {
			note += " even though the token has that claim"
		}
		return KeyInfo{State: Unmapped, Note: note + "; see the AWS STS key mapping for OIDC"}
	}
	switch suffix {
	case "aud":
		if azp, ok := c.tok.Claims["azp"]; ok {
			s, ok := token.ScalarString(azp)
			if !ok {
				return KeyInfo{State: Unknown, Note: "azp claim is not a string"}
			}
			return KeyInfo{State: Present, Values: []string{s}, Source: "claim azp (AWS maps :aud to azp when azp is set)"}
		}
		aud, ok := c.tok.Audience()
		if !ok {
			if _, has := c.tok.Claims["aud"]; has {
				return KeyInfo{State: Unknown, Note: "aud claim is neither a string nor an array of strings"}
			}
			return KeyInfo{State: Absent, Note: "token has no aud claim"}
		}
		if len(aud) == 0 {
			return KeyInfo{State: Unknown, Note: "aud claim is an empty array"}
		}
		if len(aud) > 1 {
			// CheckAudience denies such a token, so no value is made up here.
			return KeyInfo{State: Unknown, Values: aud, Note: audienceNote}
		}
		return KeyInfo{State: Present, Values: aud, Source: "claim aud"}
	case "oaud":
		aud, ok := c.tok.Audience()
		if !ok {
			if _, has := c.tok.Claims["aud"]; has {
				return KeyInfo{State: Unknown, Note: "aud claim is neither a string nor an array of strings"}
			}
			return KeyInfo{State: Absent, Note: "token has no aud claim"}
		}
		if len(aud) == 0 {
			return KeyInfo{State: Unknown, Note: "aud claim is an empty array"}
		}
		// Single-valued even when the claim is not: "If the aud claim has
		// more than one value, oaud contains only the first value."
		// https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html#condition-keys-wif-oaud
		src := "claim aud"
		if len(aud) > 1 {
			src = "claim aud (first value)"
		}
		return KeyInfo{State: Present, Values: aud[:1], Source: src}
	case "amr":
		v, has := c.tok.Claims["amr"]
		if !has {
			return KeyInfo{State: Absent, Note: "token has no amr claim"}
		}
		if arr, ok := v.([]any); ok {
			vals := make([]string, 0, len(arr))
			for _, e := range arr {
				s, ok := token.ScalarString(e)
				if !ok {
					return KeyInfo{State: Unknown, Note: "amr has a non-scalar element"}
				}
				vals = append(vals, s)
			}
			return KeyInfo{State: Present, Values: vals, Multi: true, Source: "claim amr"}
		}
		s, ok := token.ScalarString(v)
		if !ok {
			return KeyInfo{State: Unknown, Note: "amr is not a string or array"}
		}
		return KeyInfo{State: Present, Values: []string{s}, Multi: true, Source: "claim amr"}
	}
	v, has := c.tok.Claims[suffix]
	if !has {
		return KeyInfo{State: Absent, Note: "token has no " + suffix + " claim"}
	}
	s, ok := token.ScalarString(v)
	if !ok {
		return KeyInfo{State: Unknown, Note: "claim " + suffix + " is not a string, number or boolean"}
	}
	return KeyInfo{State: Present, Values: []string{s}, Source: "claim " + suffix}
}
