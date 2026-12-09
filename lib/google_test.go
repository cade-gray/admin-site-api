package lib

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const testClientID = "123-test.apps.googleusercontent.com"

// fakeGoogle serves a JWKS with one key and signs tokens with it.
type fakeGoogle struct {
	key     *rsa.PrivateKey
	kid     string
	server  *httptest.Server
	fetches int
}

func newFakeGoogle(t *testing.T) *fakeGoogle {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	g := &fakeGoogle{key: key, kid: "test-kid"}
	g.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.fetches++
		w.Header().Set("Cache-Control", "public, max-age=3600")
		json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "RSA",
			"kid": g.kid,
			"alg": "RS256",
			"n":   base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
			"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
		}}})
	}))
	t.Cleanup(g.server.Close)
	return g
}

func (g *fakeGoogle) verifier(now time.Time) *GoogleVerifier {
	return &GoogleVerifier{
		ClientID: testClientID,
		CertsURL: g.server.URL,
		Client:   g.server.Client(),
		Now:      func() time.Time { return now },
	}
}

func (g *fakeGoogle) sign(t *testing.T, header, claims map[string]any) string {
	t.Helper()
	enc := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(b)
	}
	signingInput := enc(header) + "." + enc(claims)
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, g.key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func goodClaims(now time.Time) map[string]any {
	return map[string]any{
		"iss":            "https://accounts.google.com",
		"aud":            testClientID,
		"sub":            "110169484474386276334",
		"email":          "someone@gmail.com",
		"email_verified": true,
		"iat":            now.Add(-time.Minute).Unix(),
		"exp":            now.Add(time.Hour).Unix(),
	}
}

func TestGoogleVerifyAcceptsGoodToken(t *testing.T) {
	g := newFakeGoogle(t)
	now := time.Now()
	v := g.verifier(now)

	token := g.sign(t, map[string]any{"alg": "RS256", "kid": g.kid}, goodClaims(now))
	claims, err := v.Verify(context.Background(), token)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if claims.Subject != "110169484474386276334" || claims.Email != "someone@gmail.com" || !claims.EmailVerified {
		t.Fatalf("claims = %+v", claims)
	}

	// The keys are cached: a second token needs no second fetch.
	if _, err := v.Verify(context.Background(), token); err != nil {
		t.Fatal(err)
	}
	if g.fetches != 1 {
		t.Fatalf("fetched keys %d times, want 1", g.fetches)
	}
}

func TestGoogleVerifyRejects(t *testing.T) {
	g := newFakeGoogle(t)
	now := time.Now()
	header := map[string]any{"alg": "RS256", "kid": g.kid}

	with := func(key string, value any) map[string]any {
		c := goodClaims(now)
		if value == nil {
			delete(c, key)
		} else {
			c[key] = value
		}
		return c
	}

	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	forged := &fakeGoogle{key: other, kid: g.kid}

	good := g.sign(t, header, goodClaims(now))
	parts := strings.Split(good, ".")

	cases := map[string]string{
		"another app's audience": g.sign(t, header, with("aud", "someone-else.apps.googleusercontent.com")),
		"wrong issuer":           g.sign(t, header, with("iss", "https://evil.example")),
		"expired":                g.sign(t, header, with("exp", now.Add(-time.Hour).Unix())),
		"issued in the future":   g.sign(t, header, with("iat", now.Add(time.Hour).Unix())),
		"no subject":             g.sign(t, header, with("sub", nil)),
		"no expiry":              g.sign(t, header, with("exp", nil)),
		"signed by another key":  forged.sign(t, header, goodClaims(now)),
		"unknown kid":            g.sign(t, map[string]any{"alg": "RS256", "kid": "nope"}, goodClaims(now)),
		"alg none":               g.sign(t, map[string]any{"alg": "none", "kid": g.kid}, goodClaims(now)),
		"alg HS256":              g.sign(t, map[string]any{"alg": "HS256", "kid": g.kid}, goodClaims(now)),
		"tampered payload":       parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"attacker"}`)) + "." + parts[2],
		"no signature":           parts[0] + "." + parts[1] + ".",
		"not a JWT":              "hello",
		"empty":                  "",
	}

	for name, token := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := g.verifier(now).Verify(context.Background(), token)
			if !errors.Is(err, ErrInvalidIDToken) {
				t.Fatalf("err = %v, want ErrInvalidIDToken", err)
			}
		})
	}
}

func TestGoogleEmailVerifiedAsString(t *testing.T) {
	g := newFakeGoogle(t)
	now := time.Now()
	c := goodClaims(now)
	c["email_verified"] = "true"
	claims, err := g.verifier(now).Verify(context.Background(), g.sign(t, map[string]any{"alg": "RS256", "kid": g.kid}, c))
	if err != nil || !claims.EmailVerified {
		t.Fatalf("claims = %+v, err = %v", claims, err)
	}
}

func TestNewGoogleVerifierOffWithoutClientID(t *testing.T) {
	t.Setenv("GOOGLE_CLIENT_ID", "")
	if NewGoogleVerifier() != nil {
		t.Fatal("expected nil verifier when GOOGLE_CLIENT_ID is unset")
	}
}
