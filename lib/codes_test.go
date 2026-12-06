package lib

import (
	"os"
	"testing"
	"time"

	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

const testVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

func TestS256MatchesRFC7636Example(t *testing.T) {
	// The worked example from RFC 7636 appendix B.
	if got, want := S256(testVerifier), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"; got != want {
		t.Fatalf("S256 = %q, want %q", got, want)
	}
}

func TestRedirectAllowed(t *testing.T) {
	allowed := parseOrigins("https://platefind.app, http://localhost:5173/")
	cases := map[string]bool{
		"https://platefind.app/":                     true,
		"https://platefind.app/?x=1#y":               true,
		"http://localhost:5173/callback":             true,
		"https://platefind.app.evil.example/":        false,
		"https://evil.example/https://platefind.app": false,
		"https://user@platefind.app/":                false,
		"http://platefind.app/":                      false,
		"javascript:alert(1)":                        false,
		"/relative":                                  false,
		"":                                           false,
	}
	for uri, want := range cases {
		if got := redirectAllowed(uri, allowed); got != want {
			t.Errorf("redirectAllowed(%q) = %v, want %v", uri, got, want)
		}
	}
}

// testDB connects to TEST_AUTH_DSN (an auth_db with db/dev-init applied), or
// skips: these cases need Postgres for DELETE ... RETURNING.
func testDB(t *testing.T) *gorm.DB {
	dsn := os.Getenv("TEST_AUTH_DSN")
	if dsn == "" {
		t.Skip("TEST_AUTH_DSN not set")
	}
	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Exec("DELETE FROM auth_codes WHERE username = 'codes_test'") })
	return db
}

func TestCodeRoundTrip(t *testing.T) {
	db := testDB(t)
	allowed := parseOrigins("https://platefind.app")
	now := time.Now()
	redirect := "https://platefind.app/"
	challenge := S256(testVerifier)

	if _, err := IssueCode(db, "codes_test", "https://evil.example/", challenge, allowed, now); err != ErrRedirectNotAllowed {
		t.Fatalf("foreign redirect: err = %v", err)
	}
	if _, err := IssueCode(db, "codes_test", redirect, "short", allowed, now); err != ErrBadChallenge {
		t.Fatalf("bad challenge: err = %v", err)
	}

	issue := func() string {
		code, err := IssueCode(db, "codes_test", redirect, challenge, allowed, now)
		if err != nil {
			t.Fatal(err)
		}
		return code
	}

	code := issue()
	user, err := RedeemCode(db, code, testVerifier, redirect, now)
	if err != nil || user != "codes_test" {
		t.Fatalf("redeem = %q, %v", user, err)
	}
	if _, err := RedeemCode(db, code, testVerifier, redirect, now); err != ErrInvalidGrant {
		t.Fatalf("second redeem: err = %v, want ErrInvalidGrant", err)
	}

	wrongVerifier := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	code = issue()
	if _, err := RedeemCode(db, code, wrongVerifier, redirect, now); err != ErrInvalidGrant {
		t.Fatalf("wrong verifier: err = %v", err)
	}
	// A failed attempt burns the code.
	if _, err := RedeemCode(db, code, testVerifier, redirect, now); err != ErrInvalidGrant {
		t.Fatalf("redeem after failed attempt: err = %v", err)
	}

	code = issue()
	if _, err := RedeemCode(db, code, testVerifier, "https://platefind.app/other", now); err != ErrInvalidGrant {
		t.Fatalf("mismatched redirect: err = %v", err)
	}

	code = issue()
	if _, err := RedeemCode(db, code, testVerifier, redirect, now.Add(CodeTTL+time.Second)); err != ErrInvalidGrant {
		t.Fatalf("expired: err = %v", err)
	}
}
