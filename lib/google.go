package lib

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Signing in with Google uses Google Identity Services on the login page. The
// visitor picks their Google account in Google's own popup, and Google hands
// the page an ID token: a JWT, signed by Google, naming the account (sub) and
// the app it was issued to (aud, our client ID). The page posts it here, and
// this file checks it before anything trusts what it says.
//
// A Google account never creates a user on its own. It only signs in to an
// auth_db user it was linked to (user_identities), which keeps the users table
// exactly the people it was before.

// GoogleCertsURL serves Google's current ID-token signing keys as a JWKS.
const GoogleCertsURL = "https://www.googleapis.com/oauth2/v3/certs"

// GoogleProvider is the user_identities.provider value for Google.
const GoogleProvider = "google"

var ErrInvalidIDToken = errors.New("invalid Google ID token")

// GoogleClaims is the part of a verified ID token this API uses.
type GoogleClaims struct {
	Subject       string // stable Google account id; never reused, unlike email
	Email         string
	EmailVerified bool
}

// GoogleVerifier checks Google ID tokens against one OAuth client ID.
type GoogleVerifier struct {
	ClientID string
	CertsURL string
	Client   *http.Client
	Now      func() time.Time

	mu      sync.Mutex
	keys    map[string]*rsa.PublicKey
	expires time.Time
}

// NewGoogleVerifier returns a verifier for GOOGLE_CLIENT_ID, or nil when it is
// unset, which turns Google sign-in off.
func NewGoogleVerifier() *GoogleVerifier {
	clientID := strings.TrimSpace(os.Getenv("GOOGLE_CLIENT_ID"))
	if clientID == "" {
		return nil
	}
	return &GoogleVerifier{
		ClientID: clientID,
		CertsURL: GoogleCertsURL,
		Client:   &http.Client{Timeout: 10 * time.Second},
		Now:      time.Now,
	}
}

// Google sends both spellings of its issuer.
var googleIssuers = map[string]bool{
	"accounts.google.com":         true,
	"https://accounts.google.com": true,
}

// clockSkew tolerates a server clock slightly off from Google's.
const clockSkew = 2 * time.Minute

// Verify checks the token's signature, issuer, audience and lifetime, and
// returns its claims. Every failure is ErrInvalidIDToken (wrapped), so callers
// never treat a half-checked token as good.
func (v *GoogleVerifier) Verify(ctx context.Context, token string) (GoogleClaims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return GoogleClaims{}, fmt.Errorf("%w: not a JWT", ErrInvalidIDToken)
	}

	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := decodeSegment(parts[0], &header); err != nil {
		return GoogleClaims{}, fmt.Errorf("%w: header: %v", ErrInvalidIDToken, err)
	}
	// Only RS256: refusing everything else is what stops "alg": "none" and
	// HMAC-with-the-public-key tricks.
	if header.Alg != "RS256" {
		return GoogleClaims{}, fmt.Errorf("%w: alg %q", ErrInvalidIDToken, header.Alg)
	}

	key, err := v.key(ctx, header.Kid)
	if err != nil {
		return GoogleClaims{}, err
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return GoogleClaims{}, fmt.Errorf("%w: signature encoding", ErrInvalidIDToken)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], signature); err != nil {
		return GoogleClaims{}, fmt.Errorf("%w: bad signature", ErrInvalidIDToken)
	}

	var claims struct {
		Iss           string          `json:"iss"`
		Aud           string          `json:"aud"`
		Sub           string          `json:"sub"`
		Email         string          `json:"email"`
		EmailVerified json.RawMessage `json:"email_verified"`
		Exp           json.Number     `json:"exp"`
		Iat           json.Number     `json:"iat"`
	}
	if err := decodeSegment(parts[1], &claims); err != nil {
		return GoogleClaims{}, fmt.Errorf("%w: payload: %v", ErrInvalidIDToken, err)
	}

	now := v.Now()
	exp, errExp := claims.Exp.Int64()
	iat, errIat := claims.Iat.Int64()
	switch {
	case !googleIssuers[claims.Iss]:
		return GoogleClaims{}, fmt.Errorf("%w: issuer %q", ErrInvalidIDToken, claims.Iss)
	case claims.Aud != v.ClientID:
		// A token Google issued to some other site's client ID is refused, so
		// another site cannot replay its visitors' tokens here.
		return GoogleClaims{}, fmt.Errorf("%w: audience", ErrInvalidIDToken)
	case claims.Sub == "":
		return GoogleClaims{}, fmt.Errorf("%w: no subject", ErrInvalidIDToken)
	case errExp != nil || now.After(time.Unix(exp, 0).Add(clockSkew)):
		return GoogleClaims{}, fmt.Errorf("%w: expired", ErrInvalidIDToken)
	case errIat != nil || time.Unix(iat, 0).After(now.Add(clockSkew)):
		return GoogleClaims{}, fmt.Errorf("%w: issued in the future", ErrInvalidIDToken)
	}

	return GoogleClaims{
		Subject:       claims.Sub,
		Email:         claims.Email,
		EmailVerified: parseBoolClaim(claims.EmailVerified),
	}, nil
}

// email_verified arrives as a JSON bool, but older tokens sent the string "true".
func parseBoolClaim(raw json.RawMessage) bool {
	var b bool
	if json.Unmarshal(raw, &b) == nil {
		return b
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		b, _ = strconv.ParseBool(s)
	}
	return b
}

func decodeSegment(segment string, into any) error {
	raw, err := base64.RawURLEncoding.DecodeString(segment)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	return dec.Decode(into)
}

// key returns the signing key for kid, refetching Google's keys when the
// cache has expired or does not know kid (Google rotates them every few days).
func (v *GoogleVerifier) key(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	if key, ok := v.keys[kid]; ok && v.Now().Before(v.expires) {
		return key, nil
	}
	if err := v.refresh(ctx); err != nil {
		// Keep using a known key if Google is briefly unreachable.
		if key, ok := v.keys[kid]; ok {
			return key, nil
		}
		return nil, err
	}
	if key, ok := v.keys[kid]; ok {
		return key, nil
	}
	return nil, fmt.Errorf("%w: unknown signing key", ErrInvalidIDToken)
}

var maxAgePattern = regexp.MustCompile(`max-age=(\d+)`)

func (v *GoogleVerifier) refresh(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.CertsURL, nil)
	if err != nil {
		return err
	}
	resp, err := v.Client.Do(req)
	if err != nil {
		return fmt.Errorf("fetching Google signing keys: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("fetching Google signing keys: HTTP %d", resp.StatusCode)
	}

	var jwks struct {
		Keys []struct {
			Kty string `json:"kty"`
			Kid string `json:"kid"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&jwks); err != nil {
		return fmt.Errorf("reading Google signing keys: %w", err)
	}

	keys := map[string]*rsa.PublicKey{}
	for _, k := range jwks.Keys {
		if k.Kty != "RSA" {
			continue
		}
		n, errN := base64.RawURLEncoding.DecodeString(k.N)
		e, errE := base64.RawURLEncoding.DecodeString(k.E)
		if errN != nil || errE != nil || len(e) == 0 || len(e) > 4 {
			continue
		}
		keys[k.Kid] = &rsa.PublicKey{
			N: new(big.Int).SetBytes(n),
			E: int(new(big.Int).SetBytes(e).Int64()),
		}
	}
	if len(keys) == 0 {
		return errors.New("google returned no usable signing keys")
	}

	// Cache for as long as Google says (Cache-Control max-age), else an hour.
	ttl := time.Hour
	if m := maxAgePattern.FindStringSubmatch(resp.Header.Get("Cache-Control")); m != nil {
		if secs, err := strconv.Atoi(m[1]); err == nil && secs > 0 {
			ttl = time.Duration(secs) * time.Second
		}
	}
	v.keys = keys
	v.expires = v.Now().Add(ttl)
	return nil
}
