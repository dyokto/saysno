package token

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"testing"

	"github.com/dyokto/saysno/internal/testjwt"
)

func b64(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

func TestDecodeMalformed(t *testing.T) {
	good := testjwt.Sign(testjwt.GitHub())
	parts := strings.Split(good, ".")
	cases := map[string]string{
		"empty":               "",
		"whitespace":          "  \n",
		"one part":            "abc",
		"two parts":           parts[0] + "." + parts[1],
		"four parts":          good + ".x",
		"JWE":                 "a.b.c.d.e",
		"padded base64":       parts[0] + "=." + parts[1] + "." + parts[2],
		"std base64 alphabet": strings.Replace(parts[0], "_", "/", 1) + "+." + parts[1] + "." + parts[2],
		"header not JSON":     b64("nope") + "." + parts[1] + "." + parts[2],
		"header array":        b64("[]") + "." + parts[1] + "." + parts[2],
		"header no alg":       b64(`{"typ":"JWT"}`) + "." + parts[1] + "." + parts[2],
		"header alg number":   b64(`{"alg":1}`) + "." + parts[1] + "." + parts[2],
		"nested JWT":          b64(`{"alg":"RS256","cty":"JWT"}`) + "." + parts[1] + "." + parts[2],
		"payload not JSON":    parts[0] + "." + b64("{") + "." + parts[2],
		"payload string":      parts[0] + "." + b64(`"x"`) + "." + parts[2],
		"duplicate claim":     parts[0] + "." + b64(`{"sub":"a","sub":"b"}`) + "." + parts[2],
		"duplicate nested":    parts[0] + "." + b64(`{"kubernetes.io":{"namespace":"a","namespace":"b"}}`) + "." + parts[2],
		"trailing JSON":       parts[0] + "." + b64(`{"sub":"a"}{}`) + "." + parts[2],
		"bad signature b64":   parts[0] + "." + parts[1] + ".!!",
		"oversized":           strings.Repeat("a", MaxBytes+1),
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Decode(in)
			if err == nil {
				t.Fatal("decoded; want an error")
			}
			if !errors.Is(err, ErrMalformed) {
				t.Fatalf("%v does not wrap ErrMalformed", err)
			}
		})
	}
}

func TestDecodeClaims(t *testing.T) {
	tok, err := Decode("  " + testjwt.Sign(testjwt.GitHub()) + "\n")
	if err != nil {
		t.Fatal(err)
	}
	if tok.Kind() != KindGitHub || tok.Issuer() != GitHubIssuer || tok.Alg() != "EdDSA" {
		t.Fatalf("kind %s iss %s alg %s", tok.Kind(), tok.Issuer(), tok.Alg())
	}
	if aud, ok := tok.Audience(); !ok || len(aud) != 1 || aud[0] != "sts.amazonaws.com" {
		t.Fatalf("aud %v", aud)
	}
	exp, has, err := tok.NumericDate("exp")
	if err != nil || !has || exp.Unix() != testjwt.FarFuture {
		t.Fatalf("exp %v %v %v", exp, has, err)
	}
	if _, has, _ := tok.NumericDate("nope"); has {
		t.Fatal("absent claim reported present")
	}
	if n, ok := tok.Claims["iat"].(json.Number); !ok || n.String() != "1796288400" {
		t.Fatalf("iat kept as %T %v", tok.Claims["iat"], tok.Claims["iat"])
	}
}

func TestNumericDateErrors(t *testing.T) {
	for _, v := range []any{"soon", -1, 1e12, true} {
		tok, err := Decode(testjwt.Sign(map[string]any{"exp": v}))
		if err != nil {
			t.Fatal(err)
		}
		if _, has, err := tok.NumericDate("exp"); !has || err == nil {
			t.Errorf("exp=%v accepted", v)
		}
	}
}

func TestAudienceShapes(t *testing.T) {
	cases := []struct {
		aud any
		ok  bool
		n   int
	}{
		{"a", true, 1},
		{[]any{"a", "b"}, true, 2},
		{[]any{"a", 1}, false, 0},
		{1, false, 0},
		{nil, false, 0},
	}
	for _, c := range cases {
		claims := map[string]any{}
		if c.aud != nil {
			claims["aud"] = c.aud
		}
		tok, err := Decode(testjwt.Sign(claims))
		if err != nil {
			t.Fatal(err)
		}
		aud, ok := tok.Audience()
		if ok != c.ok || len(aud) != c.n {
			t.Errorf("aud %v: got %v %v", c.aud, aud, ok)
		}
	}
}

func TestKind(t *testing.T) {
	cases := []struct {
		claims map[string]any
		want   Kind
	}{
		{testjwt.GitHub(), KindGitHub},
		{testjwt.With(testjwt.GitHub(), "iss", "https://token.actions.octo.ghe.com"), KindGitHub},
		{testjwt.GitLab(), KindGitLab},
		{testjwt.Kubernetes(), KindKubernetes},
		{testjwt.Generic(), KindGeneric},
		{testjwt.With(testjwt.GitHub(), "iss", "http://token.actions.githubusercontent.com"), KindGeneric},
		{testjwt.With(testjwt.GitLab(), "sub", "user"), KindGeneric},
	}
	for _, c := range cases {
		tok, err := Decode(testjwt.Sign(c.claims))
		if err != nil {
			t.Fatal(err)
		}
		if got := tok.Kind(); got != c.want {
			t.Errorf("iss %v: kind %s, want %s", c.claims["iss"], got, c.want)
		}
	}
	tok, _ := Decode(testjwt.Sign(testjwt.Kubernetes()))
	if k, ok := tok.Kubernetes(); !ok || k.Namespace != "payments" || k.ServiceAccount != "api" {
		t.Fatalf("%+v", k)
	}
}

func TestVerifyEd25519(t *testing.T) {
	keys, err := ParseJWKS(testjwt.JWKS())
	if err != nil {
		t.Fatal(err)
	}
	good := testjwt.Sign(testjwt.GitHub())
	tok, _ := Decode(good)
	if kid, err := tok.Verify(keys); err != nil || kid != testjwt.KeyID {
		t.Fatalf("verify: %q %v", kid, err)
	}

	parts := strings.Split(good, ".")
	tampered := parts[0] + "." + b64(`{"sub":"repo:evil/x:ref:refs/heads/main"}`) + "." + parts[2]
	bad := []struct {
		name string
		tok  string
	}{
		{"tampered payload", tampered},
		{"alg none", testjwt.SignWithHeader(map[string]any{"alg": "none", "kid": testjwt.KeyID}, testjwt.GitHub())},
		{"alg HS256", testjwt.SignWithHeader(map[string]any{"alg": "HS256", "kid": testjwt.KeyID}, testjwt.GitHub())},
		{"wrong kid", testjwt.SignWithHeader(map[string]any{"alg": "EdDSA", "kid": "other"}, testjwt.GitHub())},
		{"crit header", testjwt.SignWithHeader(map[string]any{"alg": "EdDSA", "kid": testjwt.KeyID, "crit": []any{"exp"}}, testjwt.GitHub())},
		{"alg mismatch with key", testjwt.SignWithHeader(map[string]any{"alg": "RS256", "kid": testjwt.KeyID}, testjwt.GitHub())},
	}
	for _, b := range bad {
		t.Run(b.name, func(t *testing.T) {
			tk, err := Decode(b.tok)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tk.Verify(keys); !errors.Is(err, ErrSignature) {
				t.Fatalf("verified (err %v)", err)
			}
		})
	}
	// No kid: any suitable key may be tried.
	nokid := testjwt.SignWithHeader(map[string]any{"alg": "EdDSA"}, testjwt.GitHub())
	tk, _ := Decode(nokid)
	if _, err := tk.Verify(keys); err != nil {
		t.Fatalf("no-kid token: %v", err)
	}
}

func signedWith(t *testing.T, alg string, sign func([]byte) []byte) *Token {
	t.Helper()
	in := b64(`{"alg":"`+alg+`","kid":"k"}`) + "." + b64(`{"sub":"x"}`)
	tok, err := Decode(in + "." + base64.RawURLEncoding.EncodeToString(sign([]byte(in))))
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestVerifyRSAAndEC(t *testing.T) {
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ek, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecPub, err := ek.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	jwks := `{"keys":[` +
		`{"kty":"RSA","kid":"k","n":"` + base64.RawURLEncoding.EncodeToString(rk.N.Bytes()) + `","e":"AQAB"},` +
		`{"kty":"EC","kid":"k","crv":"P-256","x":"` + base64.RawURLEncoding.EncodeToString(ecPub[1:33]) + `","y":"` + base64.RawURLEncoding.EncodeToString(ecPub[33:]) + `"}]}`
	keys, err := ParseJWKS([]byte(jwks))
	if err != nil {
		t.Fatal(err)
	}
	rs := signedWith(t, "RS256", func(m []byte) []byte {
		h := sha256.Sum256(m)
		s, _ := rsa.SignPKCS1v15(rand.Reader, rk, crypto.SHA256, h[:])
		return s
	})
	ps := signedWith(t, "PS256", func(m []byte) []byte {
		h := sha256.Sum256(m)
		s, _ := rsa.SignPSS(rand.Reader, rk, crypto.SHA256, h[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
		return s
	})
	es := signedWith(t, "ES256", func(m []byte) []byte {
		h := sha256.Sum256(m)
		r, s, _ := ecdsa.Sign(rand.Reader, ek, h[:])
		out := make([]byte, 64)
		r.FillBytes(out[:32])
		s.FillBytes(out[32:])
		return out
	})
	for name, tk := range map[string]*Token{"RS256": rs, "PS256": ps, "ES256": es} {
		if _, err := tk.Verify(keys); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// An ASN.1 DER ECDSA signature is not the JWS form (RFC 7518 §3.4).
	der := signedWith(t, "ES256", func(m []byte) []byte {
		h := sha256.Sum256(m)
		s, _ := ecdsa.SignASN1(rand.Reader, ek, h[:])
		return s
	})
	if _, err := der.Verify(keys); err == nil {
		t.Error("DER ECDSA signature accepted")
	}
	// An RS256 signature does not pass as PS256.
	mixed := signedWith(t, "PS256", func(m []byte) []byte {
		h := sha256.Sum256(m)
		s, _ := rsa.SignPKCS1v15(rand.Reader, rk, crypto.SHA256, h[:])
		return s
	})
	if _, err := mixed.Verify(keys); err == nil {
		t.Error("PKCS#1 v1.5 signature accepted as PS256")
	}
}

func TestParseJWKSErrors(t *testing.T) {
	small := base64.RawURLEncoding.EncodeToString(new(big.Int).Lsh(big.NewInt(1), 1023).Bytes())
	cases := map[string]string{
		"not JSON":       `x`,
		"no keys":        `{}`,
		"keys not array": `{"keys":{}}`,
		"key not object": `{"keys":[1]}`,
		"no usable keys": `{"keys":[{"kty":"oct","k":"AAAA"}]}`,
		"RSA no n":       `{"keys":[{"kty":"RSA","e":"AQAB"}]}`,
		"RSA small":      `{"keys":[{"kty":"RSA","n":"` + small + `","e":"AQAB"}]}`,
		"RSA bad e":      `{"keys":[{"kty":"RSA","n":"AQAB","e":""}]}`,
		"EC short x":     `{"keys":[{"kty":"EC","crv":"P-256","x":"AQAB","y":"AQAB"}]}`,
		"EC off curve":   `{"keys":[{"kty":"EC","crv":"P-256","x":"` + strings.Repeat("A", 43) + `","y":"` + strings.Repeat("A", 43) + `"}]}`,
		"OKP short":      `{"keys":[{"kty":"OKP","crv":"Ed25519","x":"AQAB"}]}`,
		"bad base64":     `{"keys":[{"kty":"OKP","crv":"Ed25519","x":"!!"}]}`,
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseJWKS([]byte(in)); !errors.Is(err, ErrJWKS) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func FuzzDecode(f *testing.F) {
	f.Add(testjwt.Sign(testjwt.GitHub()))
	f.Add(testjwt.Sign(testjwt.Kubernetes()))
	f.Add("a.b.c")
	f.Add("eyJhbGciOiJub25lIn0.e30.")
	f.Add("....")
	keys, err := ParseJWKS(testjwt.JWKS())
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, s string) {
		tok, err := Decode(s)
		if err != nil {
			if !errors.Is(err, ErrMalformed) {
				t.Fatalf("error does not wrap ErrMalformed: %v", err)
			}
			return
		}
		if tok.Alg() == "" {
			t.Fatal("decoded a token without alg")
		}
		_ = tok.Kind()
		_, _ = tok.Audience()
		_, _, _ = tok.NumericDate("exp")
		_, _ = tok.Verify(keys)
	})
}
