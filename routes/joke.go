package routes

import (
	"encoding/json"
	"log"
	"net/http"
	"time"

	"admin-site-api/lib"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

var jokeHTTPClient = &http.Client{Timeout: 8 * time.Second}

// jokeAPIURL asks JokeAPI (https://jokeapi.dev, free, no key) for one
// two-part joke, setup and delivery, from its pun and misc categories, the
// closest to dad jokes (programming jokes don't suit Jokedle). safe-mode
// leaves out anything flagged nsfw, religious, political, racist, sexist or
// explicit. A variable so tests can point it at a fake.
var jokeAPIURL = "https://v2.jokeapi.dev/joke/Pun,Misc?type=twopart&safe-mode&lang=en"

// jokeSource is what the admin panel fills into a pulled joke's source field
// (jokes.source is VARCHAR(45)).
const jokeSource = "JokeAPI"

// RegisterJokeRoutes wires up POST /joke, which pulls a random two-part joke
// from JokeAPI for the admin panel to edit and save. Requires a valid bearer
// token (see lib.AuthenticateToken) and an admin account (lib.RequireAdmin).
//
// Responds {"success": true, "setup": "...", "punchline": "...", "source":
// "JokeAPI"}, or 502 {"error": "..."} when JokeAPI fails.
func RegisterJokeRoutes(router *gin.Engine, db *gorm.DB) {
	router.POST("/joke", lib.AuthenticateToken(db), lib.RequireAdmin(db), pullJoke)
}

// pullJoke fetches one joke from JokeAPI and hands back setup and punchline.
func pullJoke(c *gin.Context) {
	req, err := http.NewRequestWithContext(c.Request.Context(), http.MethodGet, jokeAPIURL, nil)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to build request"})
		return
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "admin-site-api (+https://admin.cadegray.dev)")

	resp, err := jokeHTTPClient.Do(req)
	if err != nil {
		log.Printf("joke: request to jokeapi failed: %v", err)
		c.JSON(http.StatusBadGateway, gin.H{"error": "Couldn't reach JokeAPI. Try again in a moment."})
		return
	}
	defer resp.Body.Close()

	// JokeAPI answers errors (rate limits included) as JSON too, with
	// "error": true and a message, so decode before looking at the status.
	var result struct {
		Error    bool   `json:"error"`
		Message  string `json:"message"`
		Type     string `json:"type"`
		Setup    string `json:"setup"`
		Delivery string `json:"delivery"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		log.Printf("joke: jokeapi answered %d with an unreadable body: %v", resp.StatusCode, err)
		c.JSON(http.StatusBadGateway, gin.H{"error": "JokeAPI sent an unexpected response. Try again in a moment."})
		return
	}
	if resp.StatusCode != http.StatusOK || result.Error || result.Type != "twopart" || result.Setup == "" || result.Delivery == "" {
		log.Printf("joke: jokeapi answered %d: error=%v message=%q type=%q", resp.StatusCode, result.Error, result.Message, result.Type)
		message := "JokeAPI didn't return a joke. Try again in a moment."
		if result.Message != "" {
			message = "JokeAPI: " + result.Message
		}
		c.JSON(http.StatusBadGateway, gin.H{"error": message})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success":   true,
		"setup":     result.Setup,
		"punchline": result.Delivery,
		"source":    jokeSource,
	})
}
