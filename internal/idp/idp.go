// Package idp gets the gateway's own bearer from qits-idp: client credentials,
// audience qits-platform, cached until 30 s before it expires. It is the
// standard library only, so the gateway imports no qits module.
package idp

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Source mints and caches the bearer.
type Source struct {
	// URL is the idp's base, https://idp.qits.<domain>/idp.
	URL          string
	ClientID     string
	ClientSecret string
	// Client is the HTTP client; nil is a client with a 10 s timeout.
	Client *http.Client

	mu      sync.Mutex
	token   string
	expires time.Time
}

// Token is a valid bearer.
func (s *Source) Token(ctx context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.token != "" && time.Until(s.expires) > 30*time.Second {
		return s.token, nil
	}
	token, expiresIn, err := s.Mint(ctx)
	if err != nil {
		return "", err
	}
	s.token, s.expires = token, time.Now().Add(time.Duration(expiresIn)*time.Second)
	return s.token, nil
}

// Invalidate drops the cached bearer after a 401.
func (s *Source) Invalidate() {
	s.mu.Lock()
	s.token = ""
	s.mu.Unlock()
}

// Mint asks the idp for a new bearer.
func (s *Source) Mint(ctx context.Context) (string, int64, error) {
	body := "grant_type=client_credentials&audience=qits-platform"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(s.URL, "/")+"/token", strings.NewReader(body))
	if err != nil {
		return "", 0, err
	}
	req.SetBasicAuth(url.QueryEscape(s.ClientID), url.QueryEscape(s.ClientSecret))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	client := s.Client
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", 0, fmt.Errorf("idp: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return "", 0, fmt.Errorf("idp: the token request answered %d", resp.StatusCode)
	}
	var answer struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(raw, &answer); err != nil || answer.AccessToken == "" {
		return "", 0, fmt.Errorf("idp: the token answer holds no access_token")
	}
	if answer.ExpiresIn <= 0 {
		answer.ExpiresIn = 60
	}
	return answer.AccessToken, answer.ExpiresIn, nil
}

// Do sends req with the bearer and, after a 401, once more with a new one.
// The request body must be replayable (GetBody set), as
// http.NewRequestWithContext sets it for byte and string readers.
func (s *Source) Do(client *http.Client, req *http.Request) (*http.Response, error) {
	for attempt := 0; ; attempt++ {
		token, err := s.Token(req.Context())
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := client.Do(req)
		if err != nil || resp.StatusCode != http.StatusUnauthorized || attempt > 0 || (req.Body != nil && req.GetBody == nil) {
			return resp, err
		}
		resp.Body.Close()
		s.Invalidate()
		if req.GetBody != nil {
			body, err := req.GetBody()
			if err != nil {
				return nil, err
			}
			req.Body = body
		}
	}
}
