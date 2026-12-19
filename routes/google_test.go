package routes

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"admin-site-api/lib"

	"github.com/gin-gonic/gin"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

const (
	googleTestClientID = "123-test.apps.googleusercontent.com"
	googleTestUser     = "google_test"
	googleOtherUser    = "google_test_other"
	googleNewEmail     = "new.player@example.com" // username of the account sign-up creates
	googleTestPassword = "correct horse battery staple"
	googleTestSubject  = "110169484474386276334"
	pkceVerifier       = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	pkceChallenge      = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
)

// googleHarness is the API wired to a fake Google: a JWKS server with one key
// that also signs ID tokens.
type googleHarness struct {
	t      *testing.T
	db     *gorm.DB
	router *gin.Engine
	key    *rsa.PrivateKey
}

func newGoogleHarness(t *testing.T) *googleHarness {
	dsn := os.Getenv("TEST_AUTH_DSN")
	if dsn == "" {
		t.Skip("TEST_AUTH_DSN not set")
	}
	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatal(err)
	}

	cleanup := func() {
		db.Exec("DELETE FROM users WHERE username LIKE 'google-%' OR username = ?", googleNewEmail)
		for _, u := range []string{googleTestUser, googleOtherUser, googleNewEmail} {
			db.Exec("DELETE FROM tokens WHERE username = ?", u)
			db.Exec("DELETE FROM auth_codes WHERE username = ?", u)
			db.Exec("DELETE FROM users WHERE username = ?", u) // cascades to user_identities
		}
	}
	cleanup()
	t.Cleanup(cleanup)

	hash, err := bcrypt.GenerateFromPassword([]byte(googleTestPassword), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{googleTestUser, googleOtherUser} {
		if err := db.Exec("INSERT INTO users (username, password) VALUES (?, ?)", u, string(hash)).Error; err != nil {
			t.Fatal(err)
		}
	}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	certs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "kid": "k1", "alg": "RS256",
			"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
		}}})
	}))
	t.Cleanup(certs.Close)

	t.Setenv("CODE_REDIRECT_ORIGINS", "https://platefind.app")
	gin.SetMode(gin.TestMode)
	router := gin.New()
	RegisterAuthRoutes(router, db)
	RegisterJokeRoutes(router, db)
	RegisterUserRoutes(router, db)
	RegisterGoogleRoutes(router, db, &lib.GoogleVerifier{
		ClientID: googleTestClientID, CertsURL: certs.URL, Client: certs.Client(), Now: time.Now,
	})
	return &googleHarness{t: t, db: db, router: router, key: key}
}

func (h *googleHarness) idToken(subject, email string) string {
	enc := func(v any) string {
		b, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	now := time.Now()
	input := enc(map[string]any{"alg": "RS256", "kid": "k1"}) + "." + enc(map[string]any{
		"iss": "https://accounts.google.com", "aud": googleTestClientID, "sub": subject,
		"email": email, "email_verified": true, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
	})
	digest := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, h.key, crypto.SHA256, digest[:])
	if err != nil {
		h.t.Fatal(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// browser is a cookie jar for one visitor, sending the CSRF header the way
// login-site does.
type browser struct {
	h       *googleHarness
	cookies map[string]string
}

func (h *googleHarness) browser() *browser {
	return &browser{h: h, cookies: map[string]string{}}
}

type reply struct {
	status int
	body   map[string]any
}

func (b *browser) do(method, path string, body any, headers map[string]string) reply {
	var buf bytes.Buffer
	if body != nil {
		json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	for name, value := range b.cookies {
		req.AddCookie(&http.Cookie{Name: name, Value: value})
	}
	if csrf, ok := b.cookies[lib.CSRFCookie]; ok {
		req.Header.Set(lib.CSRFHeader, csrf)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	rec := httptest.NewRecorder()
	b.h.router.ServeHTTP(rec, req)
	for _, c := range rec.Result().Cookies() {
		if c.MaxAge < 0 {
			delete(b.cookies, c.Name)
		} else {
			b.cookies[c.Name] = c.Value
		}
	}
	out := reply{status: rec.Code, body: map[string]any{}}
	json.Unmarshal(rec.Body.Bytes(), &out.body)
	return out
}

func expectStatus(t *testing.T, step string, r reply, want int) {
	t.Helper()
	if r.status != want {
		t.Fatalf("%s: status %d, want %d (body %v)", step, r.status, want, r.body)
	}
}

func TestGoogleLinkSignInAndPlateFindHandoff(t *testing.T) {
	h := newGoogleHarness(t)
	credential := h.idToken(googleTestSubject, "cade@example.com")

	// The ids PlateFind's sync would store data under for each sign-in path.
	var userID float64

	// 1. Not linked yet: Google alone is refused, with the code login-site
	// uses to ask for the password.
	visitor := h.browser()
	r := visitor.do("POST", "/login/google", gin.H{"credential": credential}, nil)
	expectStatus(t, "unlinked google sign-in", r, http.StatusForbidden)
	if r.body["code"] != "google_not_linked" || r.body["email"] != "cade@example.com" {
		t.Fatalf("unlinked body = %v", r.body)
	}
	if _, ok := visitor.cookies[lib.SessionCookie]; ok {
		t.Fatal("unlinked google sign-in set a session cookie")
	}

	// 2. Password sign-in, then link with the same credential.
	expectStatus(t, "password login", visitor.do("POST", "/login", gin.H{"username": googleTestUser, "password": googleTestPassword}, nil), http.StatusOK)
	me := visitor.do("GET", "/me", nil, nil)
	expectStatus(t, "me after password", me, http.StatusOK)
	userID = me.body["id"].(float64)

	r = visitor.do("POST", "/me/google", gin.H{"credential": credential}, nil)
	expectStatus(t, "link", r, http.StatusOK)
	r = visitor.do("GET", "/me/google", nil, nil)
	if r.body["linked"] != true || r.body["email"] != "cade@example.com" {
		t.Fatalf("link status = %v", r.body)
	}
	// Linking again is a no-op.
	expectStatus(t, "relink", visitor.do("POST", "/me/google", gin.H{"credential": credential}, nil), http.StatusOK)

	// Linking a cookie session without the CSRF header is refused.
	noCSRF := visitor.do("POST", "/me/google", gin.H{"credential": credential}, map[string]string{lib.CSRFHeader: "wrong"})
	expectStatus(t, "link without csrf", noCSRF, http.StatusForbidden)

	// 3. A fresh browser signs in with Google alone and is the same user.
	phone := h.browser()
	r = phone.do("POST", "/login/google", gin.H{"credential": h.idToken(googleTestSubject, "cade@example.com")}, nil)
	expectStatus(t, "linked google sign-in", r, http.StatusOK)
	if r.body["username"] != googleTestUser {
		t.Fatalf("google sign-in user = %v", r.body["username"])
	}
	me = phone.do("GET", "/me", nil, nil)
	if me.body["id"] != userID {
		t.Fatalf("google session id = %v, password session id = %v", me.body["id"], userID)
	}

	// 4. PlateFind's handoff from that Google session: /codes with the cookie,
	// then /token as platefind.app, then /me with the bearer token the way
	// platefind-api checks it before every sync.
	r = phone.do("POST", "/codes", gin.H{
		"redirect_uri": "https://platefind.app/", "code_challenge": pkceChallenge, "code_challenge_method": "S256",
	}, nil)
	expectStatus(t, "codes", r, http.StatusOK)

	platefind := h.browser()
	r = platefind.do("POST", "/token", gin.H{"code": r.body["code"], "code_verifier": pkceVerifier, "redirect_uri": "https://platefind.app/"}, nil)
	expectStatus(t, "token", r, http.StatusOK)
	if r.body["id"] != userID {
		t.Fatalf("platefind token id = %v, want %v (the password account's id)", r.body["id"], userID)
	}
	bearer := r.body["token"].(string)

	platefindAPI := h.browser()
	me = platefindAPI.do("GET", "/me", nil, map[string]string{"Authorization": "Bearer " + bearer})
	expectStatus(t, "me with platefind bearer", me, http.StatusOK)
	if me.body["id"] != userID {
		t.Fatalf("platefind-api /me id = %v, want %v", me.body["id"], userID)
	}

	// 5. Another user cannot take the same Google account.
	other := h.browser()
	expectStatus(t, "other login", other.do("POST", "/login", gin.H{"username": googleOtherUser, "password": googleTestPassword}, nil), http.StatusOK)
	expectStatus(t, "other links same google", other.do("POST", "/me/google", gin.H{"credential": credential}, nil), http.StatusConflict)

	// ...and the first user cannot link a second Google account.
	expectStatus(t, "second google account", visitor.do("POST", "/me/google", gin.H{"credential": h.idToken("999", "other@example.com")}, nil), http.StatusConflict)

	// 6. Unlinking turns Google sign-in back off; the password still works.
	expectStatus(t, "unlink", visitor.do("DELETE", "/me/google", nil, nil), http.StatusOK)
	expectStatus(t, "google after unlink", h.browser().do("POST", "/login/google", gin.H{"credential": credential}, nil), http.StatusForbidden)
	expectStatus(t, "password after unlink", h.browser().do("POST", "/login", gin.H{"username": googleTestUser, "password": googleTestPassword}, nil), http.StatusOK)
}

func TestGoogleSignInRejectsFormPostsAndBadTokens(t *testing.T) {
	h := newGoogleHarness(t)

	// A cross-site form can only send simple content types.
	req := httptest.NewRequest("POST", "/login/google", strings.NewReader(`{"credential":"x"}`))
	req.Header.Set("Content-Type", "text/plain")
	rec := httptest.NewRecorder()
	h.router.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("text/plain: status %d, want 415", rec.Code)
	}

	expectStatus(t, "garbage token", h.browser().do("POST", "/login/google", gin.H{"credential": "not.a.token"}, nil), http.StatusUnauthorized)
	expectStatus(t, "missing token", h.browser().do("POST", "/login/google", gin.H{}, nil), http.StatusBadRequest)
	expectStatus(t, "link without session", h.browser().do("POST", "/me/google", gin.H{"credential": h.idToken(googleTestSubject, "")}, nil), http.StatusUnauthorized)
}

func TestGoogleSignUpMakesRegularGoogleOnlyAccount(t *testing.T) {
	h := newGoogleHarness(t)
	credential := h.idToken("222", googleNewEmail)

	// Without create, an unknown Google account is still refused, so the page
	// can offer linking to an existing account instead.
	expectStatus(t, "no create", h.browser().do("POST", "/login/google", gin.H{"credential": credential}, nil), http.StatusForbidden)

	phone := h.browser()
	r := phone.do("POST", "/login/google", gin.H{"credential": credential, "create": true}, nil)
	expectStatus(t, "sign up", r, http.StatusOK)
	if r.body["username"] != googleNewEmail {
		t.Fatalf("new username = %v, want the email", r.body["username"])
	}
	me := phone.do("GET", "/me", nil, nil)
	if me.body["is_admin"] != false {
		t.Fatalf("new account is_admin = %v", me.body["is_admin"])
	}
	id := me.body["id"]

	// Signing in again, with or without create, reaches the same account.
	for _, create := range []bool{true, false} {
		b := h.browser()
		expectStatus(t, "sign in again", b.do("POST", "/login/google", gin.H{"credential": h.idToken("222", googleNewEmail), "create": create}, nil), http.StatusOK)
		if again := b.do("GET", "/me", nil, nil); again.body["id"] != id {
			t.Fatalf("second sign-in id = %v, want %v", again.body["id"], id)
		}
	}
	var count int64
	h.db.Table("users").Where("username = ?", googleNewEmail).Count(&count)
	if count != 1 {
		t.Fatalf("%d accounts for one Google account", count)
	}

	// PlateFind's handoff works for it like any other account.
	r = phone.do("POST", "/codes", gin.H{"redirect_uri": "https://platefind.app/", "code_challenge": pkceChallenge, "code_challenge_method": "S256"}, nil)
	expectStatus(t, "codes", r, http.StatusOK)
	r = h.browser().do("POST", "/token", gin.H{"code": r.body["code"], "code_verifier": pkceVerifier, "redirect_uri": "https://platefind.app/"}, nil)
	expectStatus(t, "token", r, http.StatusOK)
	if r.body["id"] != id {
		t.Fatalf("platefind id = %v, want %v", r.body["id"], id)
	}

	// Not an admin: the admin-only route refuses it.
	expectStatus(t, "joke as regular user", phone.do("POST", "/joke", nil, nil), http.StatusForbidden)

	// No password, so password sign-in can't reach it, even with an empty one.
	for _, pw := range []string{"", "anything"} {
		expectStatus(t, "password login to google-only", h.browser().do("POST", "/login", gin.H{"username": googleNewEmail, "password": pw}, nil), http.StatusUnauthorized)
	}

	// Google is its only way in, so it can't be unlinked.
	r = phone.do("GET", "/me/google", nil, nil)
	if r.body["linked"] != true || r.body["can_unlink"] != false {
		t.Fatalf("google-only link status = %v", r.body)
	}
	expectStatus(t, "unlink google-only", phone.do("DELETE", "/me/google", nil, nil), http.StatusConflict)
}

func TestGoogleSignUpUsernameFallsBackWhenEmailTaken(t *testing.T) {
	h := newGoogleHarness(t)
	// The email is already someone's username, so the new account gets a
	// name from the Google account id instead.
	r := h.browser().do("POST", "/login/google", gin.H{"credential": h.idToken("333", googleTestUser), "create": true}, nil)
	expectStatus(t, "sign up", r, http.StatusOK)
	name, _ := r.body["username"].(string)
	if !strings.HasPrefix(name, "google-") || len(name) > maxUsername {
		t.Fatalf("fallback username = %q", name)
	}
}

func TestAdminKeepsAdminRoutes(t *testing.T) {
	h := newGoogleHarness(t)
	fakeJokeAPI(t, http.StatusOK, `{"error":false,"type":"twopart","setup":"S","delivery":"P"}`)
	h.db.Exec("UPDATE users SET is_admin = true WHERE username = ?", googleTestUser)

	admin := h.browser()
	expectStatus(t, "admin login", admin.do("POST", "/login", gin.H{"username": googleTestUser, "password": googleTestPassword}, nil), http.StatusOK)
	if me := admin.do("GET", "/me", nil, nil); me.body["is_admin"] != true {
		t.Fatalf("admin /me = %v", me.body)
	}
	r := admin.do("POST", "/joke", nil, nil)
	expectStatus(t, "joke as admin", r, http.StatusOK)
	if r.body["setup"] != "S" || r.body["punchline"] != "P" {
		t.Fatalf("joke as admin = %v", r.body)
	}

	regular := h.browser()
	expectStatus(t, "regular login", regular.do("POST", "/login", gin.H{"username": googleOtherUser, "password": googleTestPassword}, nil), http.StatusOK)
	expectStatus(t, "joke as regular", regular.do("POST", "/joke", nil, nil), http.StatusForbidden)
}
