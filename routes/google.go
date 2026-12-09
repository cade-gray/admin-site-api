package routes

import (
	"errors"
	"log"
	"mime"
	"net/http"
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

// RegisterGoogleRoutes wires up Google sign-in and account linking. With a nil
// verifier (GOOGLE_CLIENT_ID unset) every route answers 503.
//
//	POST   /login/google  {credential}  sign in with a linked Google account
//	GET    /me/google                   is this user linked, and to which email
//	POST   /me/google     {credential}  link a Google account to this user
//	DELETE /me/google                   unlink it
func RegisterGoogleRoutes(router *gin.Engine, db *gorm.DB, verifier *lib.GoogleVerifier) {
	enabled := func(c *gin.Context) {
		if verifier == nil {
			c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": "Google sign-in is not configured"})
			return
		}
		c.Next()
	}

	// verify reads {credential} and checks it, writing the error response
	// itself when it fails.
	verify := func(c *gin.Context) (lib.GoogleClaims, bool) {
		var req struct {
			Credential string `json:"credential"`
		}
		if err := c.BindJSON(&req); err != nil || req.Credential == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "credential is required"})
			return lib.GoogleClaims{}, false
		}
		claims, err := verifier.Verify(c.Request.Context(), req.Credential)
		if errors.Is(err, lib.ErrInvalidIDToken) {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "Google sign-in could not be verified. Please try again."})
			return lib.GoogleClaims{}, false
		}
		if err != nil {
			log.Printf("google: %v", err)
			c.JSON(http.StatusBadGateway, gin.H{"error": "Could not reach Google to check the sign-in. Please try again."})
			return lib.GoogleClaims{}, false
		}
		return claims, true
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

		claims, ok := verify(c)
		if !ok {
			return
		}

		var identity UserIdentity
		err := db.Where("provider = ? AND subject = ?", lib.GoogleProvider, claims.Subject).First(&identity).Error
		var user User
		if err == nil {
			err = db.Where("idusers = ?", identity.UserID).First(&user).Error
		}
		if errors.Is(err, gorm.ErrRecordNotFound) {
			// Not an error the page should hide: it tells the visitor to sign
			// in with their password once, which links this Google account.
			c.JSON(http.StatusForbidden, gin.H{
				"error": "This Google account isn't linked to an account yet.",
				"code":  "google_not_linked",
				"email": claims.Email,
			})
			return
		}
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Internal server error"})
			return
		}

		// Keep the shown email current if the Google account's changed.
		if claims.Email != "" && claims.Email != identity.Email {
			db.Model(&identity).Update("email", claims.Email)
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
		c.JSON(http.StatusOK, gin.H{"linked": true, "email": identity.Email})
	})

	// Linking needs a signed-in session (cookie plus CSRF header, or a bearer
	// token) and a fresh Google credential: proof of both accounts at once.
	me.POST("", func(c *gin.Context) {
		user, ok := currentUser(c)
		if !ok {
			return
		}
		claims, ok := verify(c)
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
		if err := db.Where("user_id = ? AND provider = ?", user.ID, lib.GoogleProvider).Delete(&UserIdentity{}).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Internal server error"})
			return
		}
		c.JSON(http.StatusOK, gin.H{"linked": false})
	})
}
