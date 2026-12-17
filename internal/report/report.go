// Package report holds the result of an evaluation and renders it for
// people (text, colour only on a terminal) and for programs (JSON, schema
// "saysno.result/v1").
package report

// Schema identifies the JSON result format. Field meanings and the set of
// verdict and status values are an API; adding fields is not a breaking
// change, renaming or removing them is.
const Schema = "saysno.result/v1"

// Tri is a three-valued truth: a check passed, failed, or could not be
// decided from the inputs.
type Tri string

// Truth values.
const (
	Pass    Tri = "pass"
	Fail    Tri = "fail"
	Unknown Tri = "unknown"
)

// And combines checks: any Fail fails, otherwise any Unknown is Unknown.
func And(ts ...Tri) Tri {
	out := Pass
	for _, t := range ts {
		switch t {
		case Fail:
			return Fail
		case Unknown:
			out = Unknown
		}
	}
	return out
}

// Or combines alternatives: any Pass passes, otherwise any Unknown is
// Unknown. Or() of nothing is Fail.
func Or(ts ...Tri) Tri {
	out := Fail
	for _, t := range ts {
		switch t {
		case Pass:
			return Pass
		case Unknown:
			out = Unknown
		}
	}
	return out
}

// Not negates; Unknown stays Unknown.
func Not(t Tri) Tri {
	switch t {
	case Pass:
		return Fail
	case Fail:
		return Pass
	}
	return Unknown
}

// FromBool converts a decided result.
func FromBool(b bool) Tri {
	if b {
		return Pass
	}
	return Fail
}

// Verdict is the final answer.
type Verdict string

// Verdicts and the exit codes they map to.
const (
	Allowed        Verdict = "allowed"         // exit 0
	Denied         Verdict = "denied"          // exit 1
	CannotEvaluate Verdict = "cannot_evaluate" // exit 2
)

// ExitCode maps a verdict to the process exit status.
func (v Verdict) ExitCode() int {
	switch v {
	case Allowed:
		return 0
	case Denied:
		return 1
	}
	return 2
}

// Check is one comparison between what the trust configuration expects and
// what the token (or request) carries.
type Check struct {
	Kind     string   `json:"kind"` // issuer, audience, subject, principal, action, condition, expression, time, signature
	Label    string   `json:"label"`
	Operator string   `json:"operator,omitempty"`
	Key      string   `json:"key,omitempty"`
	Expected []string `json:"expected"`
	Actual   []string `json:"actual"`
	Status   Tri      `json:"status"`
	Note     string   `json:"note,omitempty"`
}

// Group is a set of checks that together decide one alternative: an AWS
// policy statement or one Azure federated identity credential.
type Group struct {
	Name   string  `json:"name"`
	Effect string  `json:"effect,omitempty"` // Allow or Deny for AWS statements
	Status Tri     `json:"status"`           // whether the group as a whole applies to the token
	Checks []Check `json:"checks"`
}

// Hint is a likely fix.
type Hint struct {
	Kind       string `json:"kind"`
	Message    string `json:"message"`
	Suggestion string `json:"suggestion,omitempty"`
}

// TokenInfo summarises the token.
type TokenInfo struct {
	Kind        string            `json:"kind"`
	Issuer      string            `json:"issuer"`
	Subject     string            `json:"subject"`
	SubjectForm string            `json:"subject_form,omitempty"` // GitHub only: name or immutable
	Audience    []string          `json:"audience"`
	Expires     string            `json:"expires,omitempty"`
	Algorithm   string            `json:"alg"`
	KeyID       string            `json:"kid,omitempty"`
	Highlights  map[string]string `json:"highlights,omitempty"`
}

// Preflight says what kind of token this looks like, from its header and
// claims alone. It is a classification, not validation: Inbound "pass" does
// not mean the signature is good or that the provider will accept the token.
type Preflight struct {
	// Code is stable: inbound, wit, aws_outbound, jwt_svid, access_token,
	// id_token or ambiguous.
	Code string `json:"code"`
	// Inbound is pass when the token looks like one an IdP issued for this
	// target, fail when it faces the other way or is another kind of token,
	// and unknown when the claims alone cannot tell.
	Inbound  Tri      `json:"inbound"`
	Evidence []string `json:"evidence"`
	Message  string   `json:"message"`
	Fix      string   `json:"fix,omitempty"`
}

// SignatureInfo says whether the signature was checked.
type SignatureInfo struct {
	Verified bool   `json:"verified"`
	Checked  bool   `json:"checked"`
	Source   string `json:"source,omitempty"`
	Note     string `json:"note"`
}

// TargetInfo names the trust configuration evaluated.
type TargetInfo struct {
	Type   string `json:"type"` // aws-trust-policy or azure-federated-credential
	Source string `json:"source"`
	Detail string `json:"detail,omitempty"`
}

// Result is the full answer to "why was this token denied?".
type Result struct {
	Schema        string        `json:"schema"`
	Version       string        `json:"saysno_version"`
	Verdict       Verdict       `json:"verdict"`
	Reason        string        `json:"reason"`
	Token         TokenInfo     `json:"token"`
	Preflight     *Preflight    `json:"preflight,omitempty"`
	Signature     SignatureInfo `json:"signature"`
	Target        TargetInfo    `json:"target"`
	Preconditions []Check       `json:"preconditions"`
	Groups        []Group       `json:"groups"`
	Hints         []Hint        `json:"hints"`
	NotChecked    []string      `json:"not_checked"`
}
