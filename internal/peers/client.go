package peers

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Peer is one ACTIVE peer as network-access lists it.
type Peer struct {
	PeerID    string `json:"peerId"`
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	PublicKey string `json:"publicKey"`
	TunnelIP  string `json:"tunnelIp"`
}

// Answer is one answer of the peer long-poll.
type Answer struct {
	Revision string `json:"revision"`
	Peers    []Peer `json:"peers"`
}

// Doer sends a request with the gateway's bearer.
type Doer interface {
	Do(client *http.Client, req *http.Request) (*http.Response, error)
}

// Client asks network-access for the peers of this gateway:
// GET /network-access/api/private-edges/{application}/peers?after=<revision>&wait=<wait>.
type Client struct {
	// BaseURL is network-access' origin.
	BaseURL     string
	Application string
	Auth        Doer
	// HTTP is the client; nil is one whose timeout is the wait plus 15 s.
	HTTP *http.Client
}

// Poll returns the ACTIVE peers. With after set it waits up to wait for a
// revision other than after; the same revision back means nothing changed.
func (c *Client) Poll(ctx context.Context, after string, wait time.Duration) (Answer, error) {
	u := strings.TrimSuffix(c.BaseURL, "/") + "/network-access/api/private-edges/" + url.PathEscape(c.Application) + "/peers"
	if after != "" {
		u += "?after=" + url.QueryEscape(after) + "&wait=" + fmt.Sprintf("%ds", int(wait.Seconds()))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return Answer{}, err
	}
	req.Header.Set("Accept", "application/json")
	client := c.HTTP
	if client == nil {
		client = &http.Client{Timeout: wait + 15*time.Second}
	}
	resp, err := c.Auth.Do(client, req)
	if err != nil {
		return Answer{}, fmt.Errorf("peers: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode != http.StatusOK {
		return Answer{}, fmt.Errorf("peers: network-access answered %d", resp.StatusCode)
	}
	var a Answer
	if err := json.Unmarshal(raw, &a); err != nil {
		return Answer{}, fmt.Errorf("peers: the answer is not the peer list: %w", err)
	}
	if a.Revision == "" {
		return Answer{}, fmt.Errorf("peers: the answer has no revision")
	}
	return a, nil
}
