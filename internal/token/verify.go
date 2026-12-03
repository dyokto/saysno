package token

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/dyokto/saysno/internal/strictjson"
)

// MaxJWKSBytes bounds a JWKS document.
const MaxJWKSBytes = 1 << 20

// ErrSignature is wrapped when a signature does not verify.
var ErrSignature = errors.New("signature does not verify")

// ErrJWKS is wrapped when the key set cannot be loaded or used.
var ErrJWKS = errors.New("unusable JWKS")

// JWK is one public key from a JWK Set (RFC 7517 §4, §5).
type JWK struct {
	Kid string
	Alg string
	Use string
	Key crypto.PublicKey
}

// LoadJWKS reads a JWK Set from an https URL or a local file. Plain http is
// refused: a key set fetched without TLS proves nothing.
func LoadJWKS(ctx context.Context, client *http.Client, src string) ([]JWK, error) {
	var body []byte
	switch {
	case strings.HasPrefix(src, "https://"):
		u, err := url.Parse(src)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrJWKS, err)
		}
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrJWKS, err)
		}
		req.Header.Set("Accept", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("%w: fetch: %w", ErrJWKS, err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("%w: fetch: HTTP %d", ErrJWKS, resp.StatusCode)
		}
		body, err = io.ReadAll(io.LimitReader(resp.Body, MaxJWKSBytes+1))
		if err != nil {
			return nil, fmt.Errorf("%w: read: %w", ErrJWKS, err)
		}
	case strings.HasPrefix(src, "http://"):
		return nil, fmt.Errorf("%w: refusing plain http JWKS URL; use https or a local file", ErrJWKS)
	default:
		f, err := os.Open(src)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrJWKS, err)
		}
		defer func() { _ = f.Close() }()
		body, err = io.ReadAll(io.LimitReader(f, MaxJWKSBytes+1))
		if err != nil {
			return nil, fmt.Errorf("%w: read: %w", ErrJWKS, err)
		}
	}
	if len(body) > MaxJWKSBytes {
		return nil, fmt.Errorf("%w: larger than %d bytes", ErrJWKS, MaxJWKSBytes)
	}
	return ParseJWKS(body)
}

// ParseJWKS parses a JWK Set (RFC 7517 §5). Keys of an unsupported type are
// skipped; a set with no usable key is an error.
func ParseJWKS(b []byte) ([]JWK, error) {
	doc, err := strictjson.DecodeObject(b)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrJWKS, err)
	}
	raw, ok := doc["keys"].([]any)
	if !ok {
		return nil, fmt.Errorf("%w: no \"keys\" array", ErrJWKS)
	}
	var out []JWK
	for i, r := range raw {
		m, ok := r.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%w: keys[%d] is not an object", ErrJWKS, i)
		}
		k, err := parseJWK(m)
		if err != nil {
			return nil, fmt.Errorf("%w: keys[%d]: %w", ErrJWKS, i, err)
		}
		if k.Key != nil {
			out = append(out, k)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: no supported keys (RSA, EC P-256/384/521, Ed25519)", ErrJWKS)
	}
	return out, nil
}

func b64Field(m map[string]any, name string) ([]byte, error) {
	s, ok := m[name].(string)
	if !ok {
		return nil, fmt.Errorf("missing %q", name)
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("%q is not base64url: %w", name, err)
	}
	return b, nil
}

func parseJWK(m map[string]any) (JWK, error) {
	var k JWK
	k.Kid, _ = m["kid"].(string)
	k.Alg, _ = m["alg"].(string)
	k.Use, _ = m["use"].(string)
	kty, _ := m["kty"].(string)
	switch kty {
	case "RSA": // RFC 7518 §6.3.1
		n, err := b64Field(m, "n")
		if err != nil {
			return k, err
		}
		e, err := b64Field(m, "e")
		if err != nil {
			return k, err
		}
		if len(e) == 0 || len(e) > 4 {
			return k, errors.New("RSA exponent out of range")
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		if pub.N.BitLen() < 2048 {
			return k, fmt.Errorf("RSA key is %d bits; at least 2048 required", pub.N.BitLen())
		}
		k.Key = pub
	case "EC": // RFC 7518 §6.2.1
		crv, _ := m["crv"].(string)
		size := map[string]int{"P-256": 32, "P-384": 48, "P-521": 66}[crv]
		if size == 0 {
			return k, nil
		}
		x, err := b64Field(m, "x")
		if err != nil {
			return k, err
		}
		y, err := b64Field(m, "y")
		if err != nil {
			return k, err
		}
		if len(x) != size || len(y) != size {
			return k, fmt.Errorf("EC coordinates must be %d bytes for %s", size, crv)
		}
		point := append(append([]byte{4}, x...), y...)
		curve := map[string]elliptic.Curve{"P-256": elliptic.P256(), "P-384": elliptic.P384(), "P-521": elliptic.P521()}[crv]
		pub, err := ecdsa.ParseUncompressedPublicKey(curve, point)
		if err != nil {
			return k, fmt.Errorf("EC point: %w", err)
		}
		k.Key = pub
	case "OKP": // RFC 8037 §2
		crv, _ := m["crv"].(string)
		if crv != "Ed25519" {
			return k, nil
		}
		x, err := b64Field(m, "x")
		if err != nil {
			return k, err
		}
		if len(x) != ed25519.PublicKeySize {
			return k, errors.New("Ed25519 key must be 32 bytes")
		}
		k.Key = ed25519.PublicKey(x)
	}
	return k, nil
}

// Verify checks the token's signature against keys (RFC 7515 §5.2). It
// rejects "none", symmetric algorithms, and any "crit" header
// (RFC 7515 §4.1.11), since none of the extensions it could name are
// understood here.
func (t *Token) Verify(keys []JWK) (kid string, err error) {
	alg := t.Alg()
	if _, ok := t.Header["crit"]; ok {
		return "", fmt.Errorf("%w: header has \"crit\", which is not supported", ErrSignature)
	}
	if !supportedAlg(alg) {
		return "", fmt.Errorf("%w: algorithm %q is not accepted", ErrSignature, alg)
	}
	hdrKid, hasKid := t.Header["kid"].(string)
	tried := 0
	for _, k := range keys {
		if hasKid && k.Kid != hdrKid {
			continue
		}
		if !algFits(k.Alg, alg) {
			continue
		}
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		if !keyFits(alg, k.Key) {
			continue
		}
		tried++
		if verifyWith(alg, k.Key, t.SigningInput, t.Signature) {
			return k.Kid, nil
		}
	}
	if tried == 0 {
		if hasKid {
			return "", fmt.Errorf("%w: no %s key with kid %q in the JWKS", ErrSignature, alg, hdrKid)
		}
		return "", fmt.Errorf("%w: no %s key in the JWKS", ErrSignature, alg)
	}
	return "", fmt.Errorf("%w: checked %d candidate key(s)", ErrSignature, tried)
}

func supportedAlg(alg string) bool {
	switch alg {
	case "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA", "Ed25519":
		return true
	}
	return false
}

func keyFits(alg string, key crypto.PublicKey) bool {
	switch key.(type) {
	case *rsa.PublicKey:
		return alg[0] == 'R' || alg[0] == 'P'
	case *ecdsa.PublicKey:
		return alg[0] == 'E' && alg[1] == 'S'
	case ed25519.PublicKey:
		return alg == "EdDSA" || alg == "Ed25519"
	}
	return false
}

func digest(alg string, msg []byte) (crypto.Hash, []byte) {
	switch alg[len(alg)-3:] {
	case "384":
		h := sha512.Sum384(msg)
		return crypto.SHA384, h[:]
	case "512":
		h := sha512.Sum512(msg)
		return crypto.SHA512, h[:]
	default:
		h := sha256.Sum256(msg)
		return crypto.SHA256, h[:]
	}
}

// verifyWith implements RFC 7518 §3.3 (RS*), §3.5 (PS*), §3.4 (ES*) and
// RFC 8037 §3.1 / RFC 9864 (EdDSA, Ed25519).
func verifyWith(alg string, key crypto.PublicKey, msg, sig []byte) bool {
	switch pub := key.(type) {
	case ed25519.PublicKey:
		return ed25519.Verify(pub, msg, sig)
	case *rsa.PublicKey:
		h, d := digest(alg, msg)
		if alg[0] == 'P' {
			return rsa.VerifyPSS(pub, h, d, sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) == nil
		}
		return rsa.VerifyPKCS1v15(pub, h, d, sig) == nil
	case *ecdsa.PublicKey:
		want := map[string]int{"ES256": 32, "ES384": 48, "ES512": 66}[alg]
		if want == 0 || (pub.Curve.Params().BitSize+7)/8 != want || len(sig) != 2*want {
			return false
		}
		_, d := digest(alg, msg)
		r := new(big.Int).SetBytes(sig[:want])
		s := new(big.Int).SetBytes(sig[want:])
		return ecdsa.Verify(pub, d, r, s)
	}
	return false
}

// algFits reports whether a key restricted to keyAlg ("" means any) may
// verify a token signed with alg.
func algFits(keyAlg, alg string) bool {
	return keyAlg == "" || keyAlg == alg || (isEdDSA(alg) && isEdDSA(keyAlg))
}

// isEdDSA treats "EdDSA" (RFC 8037) and "Ed25519" (RFC 9864) as the same
// algorithm for an Ed25519 key.
func isEdDSA(alg string) bool { return alg == "EdDSA" || alg == "Ed25519" }
