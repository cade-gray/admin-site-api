package routes

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

// fakeJokeAPI points jokeAPIURL at a server that answers with status and body.
func fakeJokeAPI(t *testing.T, status int, body string) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		w.Write([]byte(body))
	}))
	t.Cleanup(server.Close)
	old := jokeAPIURL
	jokeAPIURL = server.URL
	t.Cleanup(func() { jokeAPIURL = old })
}

func callPullJoke(t *testing.T) (int, map[string]any) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.POST("/joke", pullJoke)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest("POST", "/joke", strings.NewReader("{}")))
	body := map[string]any{}
	json.Unmarshal(rec.Body.Bytes(), &body)
	return rec.Code, body
}

func TestPullJokeReturnsSetupAndPunchline(t *testing.T) {
	// A real JokeAPI two-part response, trimmed.
	fakeJokeAPI(t, http.StatusOK, `{"error":false,"category":"Pun","type":"twopart",
		"setup":"Why was the river rich?","delivery":"Because it had two banks.",
		"flags":{"nsfw":false},"id":181,"safe":true,"lang":"en"}`)

	status, body := callPullJoke(t)
	if status != http.StatusOK {
		t.Fatalf("status %d, body %v", status, body)
	}
	// The admin panel reads exactly these fields (src/pages/Jokes.tsx).
	want := map[string]any{"success": true, "setup": "Why was the river rich?", "punchline": "Because it had two banks.", "source": "JokeAPI"}
	for k, v := range want {
		if body[k] != v {
			t.Errorf("%s = %v, want %v", k, body[k], v)
		}
	}
}

func TestPullJokeReportsJokeAPIFailures(t *testing.T) {
	cases := []struct {
		name, body string
		status     int
		wantError  string
	}{
		{"rate limited", `{"error":true,"internalError":false,"code":101,"message":"Too many requests"}`, http.StatusTooManyRequests, "JokeAPI: Too many requests"},
		{"no matching joke", `{"error":true,"code":106,"message":"No matching joke found"}`, http.StatusBadRequest, "JokeAPI: No matching joke found"},
		{"one-liner instead of two-part", `{"error":false,"type":"single","joke":"x"}`, http.StatusOK, "JokeAPI didn't return a joke. Try again in a moment."},
		{"html error page", `<html>503</html>`, http.StatusServiceUnavailable, "JokeAPI sent an unexpected response. Try again in a moment."},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fakeJokeAPI(t, tc.status, tc.body)
			status, body := callPullJoke(t)
			if status != http.StatusBadGateway || body["error"] != tc.wantError {
				t.Fatalf("status %d, body %v", status, body)
			}
		})
	}
}

func TestPullJokeUnreachable(t *testing.T) {
	old := jokeAPIURL
	jokeAPIURL = "http://127.0.0.1:1/"
	t.Cleanup(func() { jokeAPIURL = old })
	status, body := callPullJoke(t)
	if status != http.StatusBadGateway || body["error"] != "Couldn't reach JokeAPI. Try again in a moment." {
		t.Fatalf("status %d, body %v", status, body)
	}
}

// TestPullJokeLive asks the real JokeAPI once. Skipped with -short.
func TestPullJokeLive(t *testing.T) {
	if testing.Short() {
		t.Skip("live JokeAPI call")
	}
	status, body := callPullJoke(t)
	if status != http.StatusOK || body["setup"] == "" || body["punchline"] == "" {
		t.Fatalf("live JokeAPI: status %d, body %v", status, body)
	}
	t.Logf("live joke: %v / %v", body["setup"], body["punchline"])
}
