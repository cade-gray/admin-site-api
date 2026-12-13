package lib

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// The cg_session cookie only reaches apps under COOKIE_DOMAIN (.cadegray.dev).
// An app on its own domain, such as platefind.app, never sees it, so it signs
// in with a one-time code instead, the OAuth 2.0 authorization code flow with
// PKCE (RFC 7636) cut down to what these apps need:
//
//  1. The app makes a random code_verifier, keeps it, and sends the visitor to
//     login.cadegray.dev with redirect_uri, state and
//     code_challenge = BASE64URL(SHA256(code_verifier)).
//  2. Once signed in, the login page calls POST /codes with the cookie. The
//     API stores a short-lived code bound to that user, redirect_uri and
//     challenge, and the page sends the visitor back with ?code=&state=.
//  3. The app calls POST /token with the code and its code_verifier, and gets
//     its own bearer token.
//
// PKCE is what makes a leaked code useless: whoever redeems it must also hold
// the verifier, which never left the app that started the sign-in.

// CodeTTL is how long a code can wait to be redeemed. The hop back to the app
// takes a second or two; anything longer only widens the window for misuse.
const CodeTTL = 2 * time.Minute

// AuthCode is one unredeemed code in auth_db's auth_codes table
// (db/migrations/001_auth_codes.sql). Only the code's hash is stored, so a
// read of the table cannot be replayed.
type AuthCode struct {
	CodeHash      string    `gorm:"column:code_hash;primaryKey"`
	Username      string    `gorm:"column:username"`
	RedirectURI   string    `gorm:"column:redirect_uri"`
	CodeChallenge string    `gorm:"column:code_challenge"`
	ExpiresAt     time.Time `gorm:"column:expires_at"`
}

func (AuthCode) TableName() string {
	return "auth_codes"
}

var (
	ErrRedirectNotAllowed = errors.New("redirect_uri is not an allowed destination")
	ErrBadChallenge       = errors.New("code_challenge must be a base64url SHA-256 (S256) challenge")
	ErrInvalidGrant       = errors.New("code is invalid, expired or already used")
)

// A S256 challenge is 32 bytes base64url-encoded without padding: 43 chars.
var s256Challenge = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

// RFC 7636 section 4.1: 43 to 128 unreserved characters.
var codeVerifier = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)

// CodeRedirectOrigins parses CODE_REDIRECT_ORIGINS, the comma-separated
// origins a code may be sent back to, e.g. "https://platefind.app".
func CodeRedirectOrigins() map[string]bool {
	return parseOrigins(os.Getenv("CODE_REDIRECT_ORIGINS"))
}

func parseOrigins(raw string) map[string]bool {
	allowed := map[string]bool{}
	for _, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if u, err := url.Parse(entry); err == nil && u.Scheme != "" && u.Host != "" {
			allowed[u.Scheme+"://"+u.Host] = true
		}
	}
	return allowed
}

// redirectAllowed compares the parsed origin exactly, never as a prefix, so
// https://platefind.app.evil.example is refused.
func redirectAllowed(redirectURI string, allowed map[string]bool) bool {
	u, err := url.Parse(redirectURI)
	if err != nil || u.Host == "" || u.User != nil {
		return false
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return false
	}
	return allowed[u.Scheme+"://"+u.Host]
}

// S256 is the PKCE transform: BASE64URL-NOPAD(SHA256(verifier)).
func S256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func hashCode(code string) string {
	sum := sha256.Sum256([]byte(code))
	return hex.EncodeToString(sum[:])
}

// IssueCode stores a new single-use code for username and returns it.
func IssueCode(db *gorm.DB, username, redirectURI, challenge string, allowed map[string]bool, now time.Time) (string, error) {
	// expires_at is TIMESTAMP without a zone and comes back read as UTC, so
	// store UTC: a server whose clock zone isn't UTC would otherwise write
	// codes that already look expired (or last hours too long).
	now = now.UTC()
	if !redirectAllowed(redirectURI, allowed) {
		return "", ErrRedirectNotAllowed
	}
	if !s256Challenge.MatchString(challenge) {
		return "", ErrBadChallenge
	}

	code, err := randomHex(32)
	if err != nil {
		return "", err
	}

	// Sweep expired codes while we are here; the table stays tiny.
	db.Where("expires_at < ?", now).Delete(&AuthCode{})

	record := AuthCode{
		CodeHash:      hashCode(code),
		Username:      username,
		RedirectURI:   redirectURI,
		CodeChallenge: challenge,
		ExpiresAt:     now.Add(CodeTTL),
	}
	if err := db.Create(&record).Error; err != nil {
		return "", err
	}
	return code, nil
}

// RedeemCode deletes the code and returns who it was issued to, if the
// verifier and redirect_uri match. The delete happens first and in one
// statement, so two racing redemptions of one code cannot both succeed, and a
// failed attempt still burns the code.
func RedeemCode(db *gorm.DB, code, verifier, redirectURI string, now time.Time) (string, error) {
	now = now.UTC() // see IssueCode
	if code == "" || !codeVerifier.MatchString(verifier) {
		return "", ErrInvalidGrant
	}

	var records []AuthCode
	err := db.Clauses(clause.Returning{}).
		Where("code_hash = ?", hashCode(code)).
		Delete(&records).Error
	if err != nil {
		return "", err
	}
	if len(records) != 1 {
		return "", ErrInvalidGrant
	}
	record := records[0]

	if now.After(record.ExpiresAt) || record.RedirectURI != redirectURI {
		return "", ErrInvalidGrant
	}
	if subtle.ConstantTimeCompare([]byte(S256(verifier)), []byte(record.CodeChallenge)) != 1 {
		return "", ErrInvalidGrant
	}
	return record.Username, nil
}
