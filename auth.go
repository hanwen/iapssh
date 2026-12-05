package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"

	"golang.org/x/oauth2"
)

const cloudPlatformScope = "https://www.googleapis.com/auth/cloud-platform"

// The OAuth client of the Google Cloud SDK, as published in its source
// (googlecloudsdk/core/config.py). Installed-app client secrets are not
// confidential.
const (
	gcloudClientID     = "32555940559.apps.googleusercontent.com"
	gcloudClientSecret = "ZmssLNjJy2998hD4CTg2ejr2"
)

var googleEndpoint = oauth2.Endpoint{
	AuthURL:   "https://accounts.google.com/o/oauth2/auth",
	TokenURL:  "https://oauth2.googleapis.com/token",
	AuthStyle: oauth2.AuthStyleInParams,
}

// credentials is what we persist after "iapssh login".
type credentials struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	RefreshToken string `json:"refresh_token"`
}

func defaultCredentialsPath() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		dir = filepath.Join(os.Getenv("HOME"), ".config")
	}
	return filepath.Join(dir, "iapssh", "credentials.json")
}

func oauthConfig(clientID, clientSecret, redirectURL string) *oauth2.Config {
	return &oauth2.Config{
		ClientID:     clientID,
		ClientSecret: clientSecret,
		Endpoint:     googleEndpoint,
		Scopes:       []string{cloudPlatformScope},
		RedirectURL:  redirectURL,
	}
}

// readClientSecrets parses the JSON file the Cloud Console offers for
// download for a "Desktop app" OAuth client.
func readClientSecrets(path string) (id, secret string, err error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", "", err
	}
	var f struct {
		Installed *struct {
			ClientID     string `json:"client_id"`
			ClientSecret string `json:"client_secret"`
		} `json:"installed"`
	}
	if err := json.Unmarshal(data, &f); err != nil {
		return "", "", fmt.Errorf("%s: %v", path, err)
	}
	if f.Installed == nil || f.Installed.ClientID == "" {
		return "", "", fmt.Errorf("%s: not a Desktop app client (no \"installed\" section)", path)
	}
	return f.Installed.ClientID, f.Installed.ClientSecret, nil
}

func randomString() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}

func openBrowser(url string) {
	var cmd string
	switch runtime.GOOS {
	case "darwin":
		cmd = "open"
	case "windows":
		cmd = "explorer"
	default:
		cmd = "xdg-open"
	}
	c := exec.Command(cmd, url)
	if err := c.Start(); err == nil {
		go c.Wait()
	}
}

// login runs the OAuth 2.0 loopback flow with PKCE (RFC 8252) and
// returns credentials including a refresh token.
func login(ctx context.Context, clientID, clientSecret string, noBrowser bool) (*credentials, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	defer l.Close()
	redirect := fmt.Sprintf("http://127.0.0.1:%d/", l.Addr().(*net.TCPAddr).Port)
	cfg := oauthConfig(clientID, clientSecret, redirect)

	state := randomString()
	verifier := oauth2.GenerateVerifier()
	authURL := cfg.AuthCodeURL(state,
		oauth2.AccessTypeOffline,
		oauth2.ApprovalForce, // always get a refresh token
		oauth2.S256ChallengeOption(verifier))

	type result struct {
		code string
		err  error
	}
	resc := make(chan result, 1)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		q := r.URL.Query()
		var res result
		switch {
		case q.Get("state") != state:
			res.err = errors.New("state mismatch in OAuth redirect")
		case q.Get("error") != "":
			res.err = fmt.Errorf("authorization failed: %s", q.Get("error"))
		case q.Get("code") == "":
			res.err = errors.New("no code in OAuth redirect")
		default:
			res.code = q.Get("code")
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if res.err != nil {
			fmt.Fprintf(w, "<p>Login failed: %s</p>", html.EscapeString(res.err.Error()))
		} else {
			fmt.Fprint(w, "<p>Login succeeded. You can close this window.</p>")
		}
		select {
		case resc <- res:
		default:
		}
	})}
	go srv.Serve(l)
	defer srv.Close()

	fmt.Fprintf(os.Stderr, "Open this URL in a browser to log in:\n\n  %s\n\n", authURL)
	if !noBrowser {
		openBrowser(authURL)
	}

	var res result
	select {
	case res = <-resc:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if res.err != nil {
		return nil, res.err
	}

	tok, err := cfg.Exchange(ctx, res.code, oauth2.VerifierOption(verifier))
	if err != nil {
		return nil, fmt.Errorf("token exchange: %v", err)
	}
	if tok.RefreshToken == "" {
		return nil, errors.New("server did not return a refresh token")
	}
	return &credentials{ClientID: clientID, ClientSecret: clientSecret, RefreshToken: tok.RefreshToken}, nil
}

func saveCredentials(path string, c *credentials) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func loadTokenSource(ctx context.Context, path string) (oauth2.TokenSource, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("no credentials at %s; run \"iapssh login\" first", path)
	} else if err != nil {
		return nil, err
	}
	var c credentials
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	if c.RefreshToken == "" {
		return nil, fmt.Errorf("%s: no refresh token; run \"iapssh login\"", path)
	}
	cfg := oauthConfig(c.ClientID, c.ClientSecret, "")
	// TokenSource caches the access token and refreshes it when it expires.
	return cfg.TokenSource(ctx, &oauth2.Token{RefreshToken: c.RefreshToken}), nil
}
