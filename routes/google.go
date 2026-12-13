package routes

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log"
	"mime"
	"net/http"
	"strings"
	"time"

	"admin-site-api/lib"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// UserIdentity links an outside sign-in (a Google account) to an auth_db
// user (db/migrations/002_user_identities.sql). Subject is Google's stable
// account id; Email is kept only to show the visitor which account is linked.
type UserIdentity struct {
	ID        uint      `gorm:"column:id;primaryKey"`
	UserID    uint      `gorm:"column:user_id"`
	Provider  string    `gorm:"column:provider"`
	Subject   string    `gorm:"column:subject"`
	Email     string    `gorm:"column:email"`
	CreatedAt time.Time `gorm:"column:created_at;autoCreateTime"`
}

func (UserIdentity) TableName() string {
	return "user_identities"
}

type googleRequest struct {
	Credential string `json:"credential"`
	// Create asks /login/google to make a new account when no user has
	// linked this Google account yet.
	Create bool `json:"create"`
}

// RegisterGoogleRoutes wires up Google sign-in, sign-up and account linking.
// With a nil verifier (GOOGLE_CLIENT_ID unset) every route answers 503.
//
//	POST   /login/google  {credential}              sign in with a linked Google account
//	POST   /login/google  {credential, create: true} the same, making a new account if none is linked
//	GET    /me/google                               is this user linked, to which email, can it unlink
//	POST   /me/google     {credential}              link a Google account to this user
//	DELETE /me/google                               unlink it (not for Google-only accounts)
func RegisterGoogleRoutes(router *gin.Engine, db *gorm.DB, verifier *lib.GoogleVerifier) {
	enabled := func(c *gin.Context) {
		if verifier == nil {
			c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": "Google sign-in is not configured"})
			return
		}
		c.Next()
	}

	// verify reads the request and checks its credential, writing the error
	// response itself when either fails.
	verify := func(c *gin.Context) (lib.GoogleClaims, googleRequest, bool) {
		var req googleRequest
		if err := c.BindJSON(&req); err != nil || req.Credential == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "credential is required"})
			return lib.GoogleClaims{}, req, false
		}
		claims, err := verifier.Verify(c.Request.Context(), req.Credential)
		if errors.Is(err, lib.ErrInvalidIDToken) {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "Google sign-in could not be verified. Please try again."})
			return lib.GoogleClaims{}, req, false
		}
		if err != nil {
			log.Printf("google: %v", err)
			c.JSON(http.StatusBadGateway, gin.H{"error": "Could not reach Google to check the sign-in. Please try again."})
			return lib.GoogleClaims{}, req, false
		}
		return claims, req, true
	}

	router.POST("/login/google", enabled, func(c *gin.Context) {
		// No session yet, so there is no CSRF token to check. Requiring JSON
		// instead means a cross-site form cannot post here without passing
		// CORS preflight, so no other site can sign a visitor in to an
		// account of its choosing.
		if mediaType, _, _ := mime.ParseMediaType(c.ContentType()); mediaType != "application/json" {
			c.JSON(http.StatusUnsupportedMediaType, gin.H{"error": "Content-Type must be application/json"})
			return
		}

		claims, req, ok := verify(c)
		if !ok {
			return
		}

		user, err := linkedUser(db, claims)
		if errors.Is(err, gorm.ErrRecordNotFound) && req.Create {
			user, err = createGoogleUser(db, claims)
		}
		if errors.Is(err, gorm.ErrRecordNotFound) {
			// The page offers the choice: make a new account with Google, or
			// sign in with a password once to link this Google account to an
			// existing one.
			c.JSON(http.StatusForbidden, gin.H{
				"error": "No account uses this Google account yet.",
				"code":  "google_not_linked",
				"email": claims.Email,
			})
			return
		}
		if err != nil {
			log.Printf("google sign-in: %v", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Internal server error"})
			return
		}

		startSession(c, db, user)
	})

	me := router.Group("/me/google", enabled, lib.AuthenticateToken(db))

	// currentUser loads the signed-in user, writing a 401 when the token's
	// user is gone.
	currentUser := func(c *gin.Context) (User, bool) {
		var user User
		if err := db.Where("username = ?", c.GetString("user")).First(&user).Error; err != nil {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid session"})
			return User{}, false
		}
		return user, true
	}

	me.GET("", func(c *gin.Context) {
		user, ok := currentUser(c)
		if !ok {
			return
		}
		var identity UserIdentity
		err := db.Where("user_id = ? AND provider = ?", user.ID, lib.GoogleProvider).First(&identity).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			c.JSON(http.StatusOK, gin.H{"linked": false})
			return
		}
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Internal server error"})
			return
		}
		// A Google-only account has no other way in, so it can't unlink.
		c.JSON(http.StatusOK, gin.H{"linked": true, "email": identity.Email, "can_unlink": user.HasPassword()})
	})

	// Linking needs a signed-in session (cookie plus CSRF header, or a bearer
	// token) and a fresh Google credential: proof of both accounts at once.
	me.POST("", func(c *gin.Context) {
		user, ok := currentUser(c)
		if !ok {
			return
		}
		claims, _, ok := verify(c)
		if !ok {
			return
		}

		var existing UserIdentity
		err := db.Where("provider = ? AND subject = ?", lib.GoogleProvider, claims.Subject).First(&existing).Error
		switch {
		case err == nil && existing.UserID == user.ID:
			c.JSON(http.StatusOK, gin.H{"linked": true, "email": claims.Email})
			return
		case err == nil:
			c.JSON(http.StatusConflict, gin.H{"error": "That Google account is already linked to a different user."})
			return
		case !errors.Is(err, gorm.ErrRecordNotFound):
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Internal server error"})
			return
		}

		var mine UserIdentity
		err = db.Where("user_id = ? AND provider = ?", user.ID, lib.GoogleProvider).First(&mine).Error
		if err == nil {
			c.JSON(http.StatusConflict, gin.H{"error": "Your account is already linked to " + mine.Email + ". Unlink it first."})
			return
		}
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Internal server error"})
			return
		}

		identity := UserIdentity{UserID: user.ID, Provider: lib.GoogleProvider, Subject: claims.Subject, Email: claims.Email}
		if err := db.Create(&identity).Error; err != nil {
			// The unique constraints catch a link made by a racing request.
			c.JSON(http.StatusConflict, gin.H{"error": "That Google account could not be linked. Refresh and try again."})
			return
		}
		c.JSON(http.StatusOK, gin.H{"linked": true, "email": claims.Email})
	})

	me.DELETE("", func(c *gin.Context) {
		user, ok := currentUser(c)
		if !ok {
			return
		}
		if !user.HasPassword() {
			c.JSON(http.StatusConflict, gin.H{"error": "This account signs in only with Google, so Google can't be unlinked from it."})
			return
		}
		if err := db.Where("user_id = ? AND provider = ?", user.ID, lib.GoogleProvider).Delete(&UserIdentity{}).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Internal server error"})
			return
		}
		c.JSON(http.StatusOK, gin.H{"linked": false})
	})
}

// linkedUser returns the user a Google account is linked to, or
// gorm.ErrRecordNotFound. It also keeps the stored email current.
func linkedUser(db *gorm.DB, claims lib.GoogleClaims) (User, error) {
	var identity UserIdentity
	if err := db.Where("provider = ? AND subject = ?", lib.GoogleProvider, claims.Subject).First(&identity).Error; err != nil {
		return User{}, err
	}
	var user User
	if err := db.Where("idusers = ?", identity.UserID).First(&user).Error; err != nil {
		return User{}, err
	}
	if claims.Email != "" && claims.Email != identity.Email {
		db.Model(&identity).Update("email", claims.Email)
	}
	return user, nil
}

// maxUsername is users.username's (and tokens.username's) VARCHAR length.
const maxUsername = 45

// createGoogleUser makes a regular (non-admin) account that signs in only
// with Google: no password, linked to this Google account, in one
// transaction. Its username is the Google email when that is verified, fits
// and is free, so apps such as PlateFind show something recognizable;
// otherwise a name derived from the Google account id.
func createGoogleUser(db *gorm.DB, claims lib.GoogleClaims) (User, error) {
	var user User
	err := db.Transaction(func(tx *gorm.DB) error {
		user = User{Username: googleUsername(tx, claims), IsAdmin: false}
		if err := tx.Select("Username", "Password", "IsAdmin").Create(&user).Error; err != nil {
			return err
		}
		return tx.Create(&UserIdentity{
			UserID: user.ID, Provider: lib.GoogleProvider, Subject: claims.Subject, Email: claims.Email,
		}).Error
	})
	if err != nil {
		// Two first sign-ins racing: the other request made the account, so
		// sign in to that one instead of failing.
		if existing, lookupErr := linkedUser(db, claims); lookupErr == nil {
			return existing, nil
		}
		return User{}, err
	}
	return user, nil
}

func googleUsername(db *gorm.DB, claims lib.GoogleClaims) string {
	email := strings.ToLower(strings.TrimSpace(claims.Email))
	if claims.EmailVerified && email != "" && len(email) <= maxUsername {
		var count int64
		if db.Model(&User{}).Where("username = ?", email).Count(&count).Error == nil && count == 0 {
			return email
		}
	}
	// Deterministic and unique per Google account, and always short enough.
	sum := sha256.Sum256([]byte(claims.Subject))
	return "google-" + hex.EncodeToString(sum[:])[:24]
}
