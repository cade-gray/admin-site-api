package routes

import (
	"net/http"
	"strconv"
	"testing"

	"github.com/gin-gonic/gin"
)

const usersNewName = "users_test_new"

// signedIn logs username in with the shared test password, so its requests
// carry the cookie session and CSRF header.
func (h *googleHarness) signedIn(username string) *browser {
	h.t.Helper()
	b := h.browser()
	expectStatus(h.t, "login "+username, b.do("POST", "/login", gin.H{"username": username, "password": googleTestPassword}, nil), http.StatusOK)
	return b
}

func usersHarness(t *testing.T) *googleHarness {
	h := newGoogleHarness(t)
	cleanup := func() { h.db.Exec("DELETE FROM users WHERE username = ?", usersNewName) }
	cleanup()
	t.Cleanup(cleanup)
	h.db.Exec("UPDATE users SET is_admin = true WHERE username = ?", googleTestUser)
	return h
}

func userIDOf(t *testing.T, h *googleHarness, username string) float64 {
	t.Helper()
	var id uint
	if err := h.db.Raw("SELECT idusers FROM users WHERE username = ?", username).Scan(&id).Error; err != nil || id == 0 {
		t.Fatalf("no id for %s: %v", username, err)
	}
	return float64(id)
}

func TestUsersAreAdminOnly(t *testing.T) {
	h := usersHarness(t)
	regular := h.signedIn(googleOtherUser)
	expectStatus(t, "list as regular", regular.do("GET", "/users", nil, nil), http.StatusForbidden)
	expectStatus(t, "promote self as regular", regular.do("PATCH", "/users/"+itoa(userIDOf(t, h, googleOtherUser)), gin.H{"is_admin": true}, nil), http.StatusForbidden)
	expectStatus(t, "create as regular", regular.do("POST", "/users", gin.H{"username": usersNewName, "password": "long enough password", "is_admin": true}, nil), http.StatusForbidden)
	expectStatus(t, "list signed out", h.browser().do("GET", "/users", nil, nil), http.StatusUnauthorized)

	// A cookie session without the CSRF header can't change anything.
	admin := h.signedIn(googleTestUser)
	r := admin.do("PATCH", "/users/"+itoa(userIDOf(t, h, googleOtherUser)), gin.H{"is_admin": true}, map[string]string{"X-CSRF-Token": "wrong"})
	expectStatus(t, "promote without csrf", r, http.StatusForbidden)
}

func TestAdminPromotesAndDemotes(t *testing.T) {
	h := usersHarness(t)
	admin := h.signedIn(googleTestUser)
	otherID := userIDOf(t, h, googleOtherUser)

	r := admin.do("GET", "/users", nil, nil)
	expectStatus(t, "list", r, http.StatusOK)

	r = admin.do("PATCH", "/users/"+itoa(otherID), gin.H{"is_admin": true}, nil)
	expectStatus(t, "promote", r, http.StatusOK)
	if r.body["is_admin"] != true || r.body["username"] != googleOtherUser || r.body["has_password"] != true {
		t.Fatalf("promote = %v", r.body)
	}
	// The change is live: the promoted account can use admin routes at once.
	other := h.signedIn(googleOtherUser)
	expectStatus(t, "list as promoted", other.do("GET", "/users", nil, nil), http.StatusOK)

	r = admin.do("PATCH", "/users/"+itoa(otherID), gin.H{"is_admin": false}, nil)
	expectStatus(t, "demote", r, http.StatusOK)
	expectStatus(t, "list as demoted", other.do("GET", "/users", nil, nil), http.StatusForbidden)

	expectStatus(t, "demote self", admin.do("PATCH", "/users/"+itoa(userIDOf(t, h, googleTestUser)), gin.H{"is_admin": false}, nil), http.StatusConflict)
	expectStatus(t, "no body", admin.do("PATCH", "/users/"+itoa(otherID), gin.H{}, nil), http.StatusBadRequest)
	expectStatus(t, "missing user", admin.do("PATCH", "/users/999999999", gin.H{"is_admin": true}, nil), http.StatusNotFound)
	expectStatus(t, "bad id", admin.do("PATCH", "/users/abc", gin.H{"is_admin": true}, nil), http.StatusNotFound)
}

func TestAdminCreatesPasswordAccount(t *testing.T) {
	h := usersHarness(t)
	admin := h.signedIn(googleTestUser)

	bad := []gin.H{
		{"username": "", "password": "long enough password"},
		{"username": "has space", "password": "long enough password"},
		{"username": "google-123", "password": "long enough password"},
		{"username": "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstu", "password": "long enough password"},
		{"username": usersNewName, "password": "short"},
	}
	for _, body := range bad {
		expectStatus(t, "create "+body["username"].(string), admin.do("POST", "/users", body, nil), http.StatusBadRequest)
	}

	r := admin.do("POST", "/users", gin.H{"username": " " + usersNewName + " ", "password": googleTestPassword, "is_admin": true}, nil)
	expectStatus(t, "create", r, http.StatusCreated)
	if r.body["username"] != usersNewName || r.body["is_admin"] != true || r.body["has_password"] != true || r.body["google_email"] != nil {
		t.Fatalf("create = %v", r.body)
	}
	if _, leaked := r.body["password"]; leaked {
		t.Fatal("password returned")
	}
	expectStatus(t, "duplicate", admin.do("POST", "/users", gin.H{"username": usersNewName, "password": googleTestPassword}, nil), http.StatusConflict)

	// The new account signs in with that password and is an admin.
	created := h.signedIn(usersNewName)
	if me := created.do("GET", "/me", nil, nil); me.body["is_admin"] != true {
		t.Fatalf("new admin /me = %v", me.body)
	}
}

func TestGoogleAccountShowsItsEmail(t *testing.T) {
	h := usersHarness(t)
	expectStatus(t, "sign up", h.browser().do("POST", "/login/google", gin.H{"credential": h.idToken("444", googleNewEmail), "create": true}, nil), http.StatusOK)

	r := h.signedIn(googleTestUser).do("GET", "/users", nil, nil)
	expectStatus(t, "list", r, http.StatusOK)
	// The list is a JSON array, which do() can't decode into its map; check
	// through the query the handler uses instead.
	users, err := listUsers(h.db, uint(userIDOf(t, h, googleNewEmail)))
	if err != nil || len(users) != 1 {
		t.Fatalf("listUsers = %v, %v", users, err)
	}
	u := users[0]
	if u.IsAdmin || u.HasPassword || u.GoogleEmail == nil || *u.GoogleEmail != googleNewEmail {
		t.Fatalf("google user = %+v", u)
	}
}

func TestUsernameAndPasswordRules(t *testing.T) {
	for _, ok := range []string{"cade", "a.b+c@example.com", "x_y-z"} {
		if msg := checkUsername(ok); msg != "" {
			t.Errorf("checkUsername(%q) = %q", ok, msg)
		}
	}
	for _, bad := range []string{"", "a b", "tab\there", "naïve", "google-1"} {
		if checkUsername(bad) == "" {
			t.Errorf("checkUsername(%q) accepted", bad)
		}
	}
	if checkPassword("elevenchars") == "" || checkPassword("twelve chars") != "" {
		t.Error("minimum length")
	}
	long := make([]byte, 73)
	for i := range long {
		long[i] = 'a'
	}
	if checkPassword(string(long)) == "" || checkPassword(string(long[:72])) != "" {
		t.Error("maximum length")
	}
}

func itoa(f float64) string {
	return strconv.Itoa(int(f))
}
