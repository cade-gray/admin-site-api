package routes

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"admin-site-api/lib"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgconn"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
)

// Password limits for accounts made from the admin panel. bcrypt reads only
// the first 72 bytes, so anything longer would be silently cut.
const (
	minPassword = 12
	maxPassword = 72
)

// userSummary is one row of the admin panel's user list. Password hashes
// never leave the API; has_password only says whether one is set.
type userSummary struct {
	ID          uint    `json:"id"`
	Username    string  `json:"username"`
	IsAdmin     bool    `json:"is_admin"`
	HasPassword bool    `json:"has_password"`
	GoogleEmail *string `json:"google_email"`
}

// RegisterUserRoutes wires up the admin panel's user management, all of it
// for admins only:
//
//   - GET   /users      every account, admins first
//   - POST  /users      {username, password, is_admin} makes a password account
//   - PATCH /users/:id  {is_admin} grants or removes admin rights
//
// Admin rights are read live from users.is_admin on every request
// (lib.RequireAdmin, GET /me), so a change takes effect on the account's next
// request without signing it out. An admin cannot remove their own rights,
// which also means the last admin can never lock everyone out.
func RegisterUserRoutes(router *gin.Engine, db *gorm.DB) {
	admins := router.Group("/users", lib.AuthenticateToken(db), lib.RequireAdmin(db))

	admins.GET("", func(c *gin.Context) {
		users, err := listUsers(db, 0)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to load users"})
			return
		}
		c.JSON(http.StatusOK, users)
	})

	admins.POST("", func(c *gin.Context) {
		var req struct {
			Username string `json:"username"`
			Password string `json:"password"`
			IsAdmin  bool   `json:"is_admin"`
		}
		if err := c.BindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid JSON"})
			return
		}
		username := strings.TrimSpace(req.Username)
		if msg := checkUsername(username); msg != "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": msg})
			return
		}
		if msg := checkPassword(req.Password); msg != "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": msg})
			return
		}

		hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create user"})
			return
		}
		user := User{Username: username, Password: string(hash), IsAdmin: req.IsAdmin}
		if err := db.Select("Username", "Password", "IsAdmin").Create(&user).Error; err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23505" {
				c.JSON(http.StatusConflict, gin.H{"error": "That username is already taken"})
				return
			}
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create user"})
			return
		}
		respondWithUser(c, db, user.ID, http.StatusCreated)
	})

	admins.PATCH("/:id", func(c *gin.Context) {
		id, err := strconv.ParseUint(c.Param("id"), 10, 32)
		if err != nil || id == 0 {
			c.JSON(http.StatusNotFound, gin.H{"error": "No such user"})
			return
		}
		var req struct {
			IsAdmin *bool `json:"is_admin"`
		}
		if err := c.BindJSON(&req); err != nil || req.IsAdmin == nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Send {\"is_admin\": true or false}"})
			return
		}

		var target User
		if err := db.First(&target, id).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				c.JSON(http.StatusNotFound, gin.H{"error": "No such user"})
				return
			}
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to load user"})
			return
		}
		if !*req.IsAdmin && target.Username == c.GetString("user") {
			c.JSON(http.StatusConflict, gin.H{"error": "You can't remove your own admin rights. Ask another admin to do it."})
			return
		}

		if err := db.Model(&User{}).Where("idusers = ?", target.ID).Update("is_admin", *req.IsAdmin).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to update user"})
			return
		}
		respondWithUser(c, db, target.ID, http.StatusOK)
	})
}

// listUsers returns every user, or only the one with id when id is not 0,
// with the email of a linked Google account if there is one.
func listUsers(db *gorm.DB, id uint) ([]userSummary, error) {
	q := db.Table("users AS u").
		Select("u.idusers AS id, u.username, u.is_admin, u.password <> '' AS has_password, i.email AS google_email").
		Joins("LEFT JOIN user_identities AS i ON i.user_id = u.idusers AND i.provider = 'google'").
		Order("u.is_admin DESC, lower(u.username)")
	if id != 0 {
		q = q.Where("u.idusers = ?", id)
	}
	users := []userSummary{}
	return users, q.Scan(&users).Error
}

func respondWithUser(c *gin.Context, db *gorm.DB, id uint, status int) {
	users, err := listUsers(db, id)
	if err != nil || len(users) != 1 {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Saved, but failed to reload the user"})
		return
	}
	c.JSON(status, users[0])
}

// checkUsername returns why username can't be used, or "" when it can.
// Usernames go in auth_db's VARCHAR(45) columns and travel in the X-User
// header, so they must be short, single-line and free of spaces.
func checkUsername(username string) string {
	switch {
	case username == "":
		return "Username is required"
	case utf8.RuneCountInString(username) > maxUsername:
		return "Username must be 45 characters or fewer"
	case strings.HasPrefix(username, "google-"):
		return "Usernames starting with google- are kept for Google sign-ups"
	}
	for _, r := range username {
		if unicode.IsSpace(r) || unicode.IsControl(r) || r > unicode.MaxASCII {
			return "Username can only use letters, numbers and symbols, with no spaces"
		}
	}
	return ""
}

// checkPassword returns why password can't be used, or "" when it can.
func checkPassword(password string) string {
	switch {
	case utf8.RuneCountInString(password) < minPassword:
		return "Password must be at least 12 characters"
	case len(password) > maxPassword:
		return "Password must be 72 bytes or fewer"
	}
	return ""
}
