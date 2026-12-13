package routes

import (
	"errors"
	"net/http"
	"time"

	"admin-site-api/lib"

	"github.com/gin-gonic/gin"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
)

// User is backed by auth_db's users table (schema:
// https://github.com/cade-gray/jokedle-api/blob/main/auth-db-setup.sql).
// Password stores a bcrypt hash and is never serialized back to clients. It
// is empty for an account created by Sign in with Google, which has no
// password and can only sign in with Google.
type User struct {
	ID       uint   `json:"id" gorm:"column:idusers;primaryKey"`
	Username string `json:"username" gorm:"column:username"`
	Password string `json:"-" gorm:"column:password"`
	IsAdmin  bool   `json:"is_admin" gorm:"column:is_admin"`
}

// HasPassword reports whether the user can sign in with a password at all.
func (u User) HasPassword() bool {
	return u.Password != ""
}

func (User) TableName() string {
	return "users"
}

// startSession signs user in: a new token, the shared session cookies, and the
// token in the body. Password and Google sign-in both end here, so either way
// the browser holds the same kind of session for the same users row, and
// every app (PlateFind's sync included, which keys data on users.idusers)
// sees the same account.
func startSession(c *gin.Context, db *gorm.DB, user User) {
	token, err := lib.GenerateAndStoreToken(db, user.Username)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create session"})
		return
	}

	// The cookie is what signs the browser in across every app under
	// COOKIE_DOMAIN. The token stays in the body for non-browser clients
	// (scripts, Postman) that send it back as a bearer header.
	if err := lib.IssueSessionCookies(c, token); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create session"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success":  true,
		"message":  "Login successful",
		"token":    token,
		"username": user.Username,
	})
}

// RegisterAuthRoutes wires up POST /login and POST /logout.
func RegisterAuthRoutes(router *gin.Engine, db *gorm.DB) {
	router.POST("/login", func(c *gin.Context) {
		var req struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if err := c.BindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid JSON"})
			return
		}

		var user User
		if err := db.Where("username = ?", req.Username).First(&user).Error; err != nil {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid credentials"})
			return
		}

		// A Google-only account has no password; refuse it explicitly rather
		// than trusting bcrypt to reject an empty hash.
		if !user.HasPassword() || bcrypt.CompareHashAndPassword([]byte(user.Password), []byte(req.Password)) != nil {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid credentials"})
			return
		}

		startSession(c, db, user)
	})

	// Who the current session belongs to. The browser apps call this on load:
	// 200 means signed in, 401 means send the visitor to the login page. It is
	// a GET so it needs no CSRF token.
	//
	// id is the stable key other services (platefind-api) store user data
	// under, since it never changes even if a username ever does. is_admin
	// says whether the account may use the admin tools.
	router.GET("/me", lib.AuthenticateToken(db), func(c *gin.Context) {
		var user User
		if err := db.Where("username = ?", c.GetString("user")).First(&user).Error; err != nil {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid session"})
			return
		}
		c.JSON(http.StatusOK, gin.H{"id": user.ID, "username": user.Username, "is_admin": user.IsAdmin})
	})

	// Step 2 of the code handoff (see lib/codes.go): the login page, already
	// holding the cookie session, asks for a one-time code to send an app on
	// another domain. Cookie callers must pass the CSRF check, so a cross-site
	// page cannot mint codes for a signed-in visitor.
	router.POST("/codes", lib.AuthenticateToken(db), func(c *gin.Context) {
		var req struct {
			RedirectURI         string `json:"redirect_uri"`
			CodeChallenge       string `json:"code_challenge"`
			CodeChallengeMethod string `json:"code_challenge_method"`
		}
		if err := c.BindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid JSON"})
			return
		}
		if req.CodeChallengeMethod != "S256" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "code_challenge_method must be S256"})
			return
		}

		code, err := lib.IssueCode(db, c.GetString("user"), req.RedirectURI, req.CodeChallenge, lib.CodeRedirectOrigins(), time.Now())
		switch {
		case errors.Is(err, lib.ErrRedirectNotAllowed), errors.Is(err, lib.ErrBadChallenge):
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		case err != nil:
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create code"})
			return
		}
		c.JSON(http.StatusOK, gin.H{"code": code, "expires_in": int(lib.CodeTTL.Seconds())})
	})

	// Step 3: the app trades the code and its PKCE verifier for its own bearer
	// token. No session is needed; the code and verifier are the credential.
	router.POST("/token", func(c *gin.Context) {
		var req struct {
			Code         string `json:"code"`
			CodeVerifier string `json:"code_verifier"`
			RedirectURI  string `json:"redirect_uri"`
		}
		if err := c.BindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid JSON"})
			return
		}

		username, err := lib.RedeemCode(db, req.Code, req.CodeVerifier, req.RedirectURI, time.Now())
		if errors.Is(err, lib.ErrInvalidGrant) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_grant"})
			return
		}
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to redeem code"})
			return
		}

		var user User
		if err := db.Where("username = ?", username).First(&user).Error; err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_grant"})
			return
		}
		token, err := lib.GenerateAndStoreToken(db, user.Username)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create session"})
			return
		}
		c.JSON(http.StatusOK, gin.H{"token": token, "token_type": "Bearer", "id": user.ID, "username": user.Username})
	})

	router.POST("/logout", lib.AuthenticateToken(db), func(c *gin.Context) {
		token := c.GetString("token")
		username := c.GetString("user")

		result := db.Where("token = ? AND username = ?", token, username).Delete(&lib.Token{})
		if result.Error != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Internal server error"})
			return
		}

		// Clear the cookie whether or not a row went away. A token that was
		// already deleted still means this browser should end up signed out.
		lib.ClearSessionCookies(c)

		if result.RowsAffected == 0 {
			c.JSON(http.StatusOK, gin.H{"message": "Session already ended"})
			return
		}

		c.JSON(http.StatusOK, gin.H{"message": "Token removed successfully"})
	})
}
