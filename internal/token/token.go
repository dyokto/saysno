// Package token decodes the JWTs that workload identity federation sends to
// a cloud provider and classifies who issued them.
//
// Only the JWS Compact Serialization is accepted (RFC 7515 §3.1, §7.1), as
// RFC 7519 §7.2 requires of a JWT. Decoding does not verify the signature;
// see Verify for that.
package token

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/dyokto/saysno/internal/strictjson"
)

// MaxBytes bounds the size of a token. Provider-issued OIDC tokens are a few
// kilobytes; anything far larger is not one.
const MaxBytes = 64 << 10

// ErrMalformed is wrapped by every decoding error.
var ErrMalformed = errors.New("malformed JWT")

// Token is a decoded, unverified JWT.
type Token struct {
	Header       map[string]any
	Claims       map[string]any
	SigningInput []byte // ASCII(BASE64URL(header) || '.' || BASE64URL(payload)), RFC 7515 §5.1
	Signature    []byte
}

// Decode parses a JWS Compact Serialization JWT. Leading and trailing
// whitespace is ignored. Each part must be unpadded base64url (RFC 7515 §2),
// the header and payload must be JSON objects without duplicate member names
// (RFC 7519 §4), and the header must carry "alg" (RFC 7515 §4.1.1).
func Decode(s string) (*Token, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, fmt.Errorf("%w: empty input", ErrMalformed)
	}
	if len(s) > MaxBytes {
		return nil, fmt.Errorf("%w: %d bytes, limit is %d", ErrMalformed, len(s), MaxBytes)
	}
	parts := strings.Split(s, ".")
	switch len(parts) {
	case 3:
	case 5:
		return nil, fmt.Errorf("%w: this is a JWE (5 parts); only signed JWTs (JWS, 3 parts) are supported", ErrMalformed)
	default:
		return nil, fmt.Errorf("%w: expected 3 dot-separated parts, got %d", ErrMalformed, len(parts))
	}
	enc := base64.RawURLEncoding.Strict()
	hb, err := enc.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("%w: header is not base64url: %w", ErrMalformed, err)
	}
	pb, err := enc.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("%w: payload is not base64url: %w", ErrMalformed, err)
	}
	sig, err := enc.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("%w: signature is not base64url: %w", ErrMalformed, err)
	}
	header, err := strictjson.DecodeObject(hb)
	if err != nil {
		return nil, fmt.Errorf("%w: header: %w", ErrMalformed, err)
	}
	alg, ok := header["alg"].(string)
	if !ok || alg == "" {
		return nil, fmt.Errorf("%w: header has no \"alg\" string", ErrMalformed)
	}
	if cty, ok := header["cty"].(string); ok && strings.EqualFold(cty, "JWT") {
		return nil, fmt.Errorf("%w: nested JWT (cty JWT) is not supported", ErrMalformed)
	}
	claims, err := strictjson.DecodeObject(pb)
	if err != nil {
		return nil, fmt.Errorf("%w: payload: %w", ErrMalformed, err)
	}
	return &Token{
		Header:       header,
		Claims:       claims,
		SigningInput: []byte(parts[0] + "." + parts[1]),
		Signature:    sig,
	}, nil
}

// Alg returns the header "alg".
func (t *Token) Alg() string {
	s, _ := t.Header["alg"].(string)
	return s
}

// String returns a claim that is a JSON string.
func (t *Token) String(name string) (string, bool) {
	s, ok := t.Claims[name].(string)
	return s, ok
}

// Issuer returns the "iss" claim (RFC 7519 §4.1.1).
func (t *Token) Issuer() string {
	s, _ := t.String("iss")
	return s
}

// Subject returns the "sub" claim (RFC 7519 §4.1.2).
func (t *Token) Subject() string {
	s, _ := t.String("sub")
	return s
}

// Audience returns the "aud" claim, which RFC 7519 §4.1.3 allows to be a
// string or an array of strings. ok is false if it is absent or any other
// shape.
func (t *Token) Audience() (aud []string, ok bool) {
	switch v := t.Claims["aud"].(type) {
	case string:
		return []string{v}, true
	case []any:
		out := make([]string, 0, len(v))
		for _, e := range v {
			s, isStr := e.(string)
			if !isStr {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	default:
		return nil, false
	}
}

// NumericDate reads a NumericDate claim (RFC 7519 §2: seconds since the
// epoch, possibly fractional). present is false when the claim is absent; an
// error means it is present but not a number.
func (t *Token) NumericDate(name string) (ts time.Time, present bool, err error) {
	v, ok := t.Claims[name]
	if !ok {
		return time.Time{}, false, nil
	}
	n, ok := v.(json.Number)
	if !ok {
		return time.Time{}, true, fmt.Errorf("%w: %q is not a number", ErrMalformed, name)
	}
	f, err := n.Float64()
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 || f > 1e11 {
		return time.Time{}, true, fmt.Errorf("%w: %q is not a usable NumericDate", ErrMalformed, name)
	}
	sec, frac := math.Modf(f)
	return time.Unix(int64(sec), int64(frac*1e9)).UTC(), true, nil
}

// ScalarString renders a claim value the way AWS and Entra compare it: a
// string as is, a number by its JSON text, a boolean as "true" or "false".
// ok is false for objects, arrays and null.
func ScalarString(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case json.Number:
		return x.String(), true
	case bool:
		if x {
			return "true", true
		}
		return "false", true
	default:
		return "", false
	}
}
