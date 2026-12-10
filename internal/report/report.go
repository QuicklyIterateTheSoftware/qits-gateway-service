// Package report tells network-access where the gateway is:
// PUT /network-access/api/private-edges/{application}, at start and whenever
// the public address changes (the apex A record, checked every 5 minutes).
//
// A key that was never reported is reported only when network-access names
// no edge, or names one with the same public key. Otherwise peers' configs
// would be rendered with a key that no peer knows. The gateway is the
// tunnel's only holder (qits-3261): it never deletes its own row.
package report

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"qits.wohlben.eu/qits-gateway-service/internal/key"
)

// Report is the body of the report.
type Report struct {
	PublicKey     string    `json:"publicKey"`
	PublicAddress string    `json:"publicAddress"`
	ListenPort    int       `json:"listenPort"`
	TunnelAddress string    `json:"tunnelAddress"`
	TunnelCidr    string    `json:"tunnelCidr"`
	DNSAddress    string    `json:"dnsAddress"`
	MTU           int       `json:"mtu"`
	Domain        string    `json:"domain"`
	RoutedCidrs   []string  `json:"routedCidrs"`
	ReportedAt    time.Time `json:"reportedAt"`
}

// Doer sends a request with the gateway's bearer.
type Doer interface {
	Do(client *http.Client, req *http.Request) (*http.Response, error)
}

// Client calls network-access.
type Client struct {
	BaseURL     string
	Application string
	Auth        Doer
	// HTTP is the client; nil is one with a 15 s timeout.
	HTTP *http.Client
}

func (c *Client) http() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 15 * time.Second}
}

// Put sends the report.
func (c *Client) Put(ctx context.Context, r Report) error {
	body, err := json.Marshal(r)
	if err != nil {
		return err
	}
	u := strings.TrimSuffix(c.BaseURL, "/") + "/network-access/api/private-edges/" + url.PathEscape(c.Application)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Auth.Do(c.http(), req)
	if err != nil {
		return fmt.Errorf("report: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("report: network-access answered %d", resp.StatusCode)
	}
	return nil
}

// CurrentEdge reads the edge network-access renders configs with (the
// gateway's own row once it reported): its public key, or found false when
// there is none (404).
func (c *Client) CurrentEdge(ctx context.Context) (publicKey string, found bool, err error) {
	u := strings.TrimSuffix(c.BaseURL, "/") + "/network-access/api/private-edge"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", false, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.Auth.Do(c.http(), req)
	if err != nil {
		return "", false, fmt.Errorf("report: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return "", false, nil
	case resp.StatusCode != http.StatusOK:
		return "", false, fmt.Errorf("report: network-access answered %d for the edge", resp.StatusCode)
	}
	var edge struct {
		PublicKey string `json:"publicKey"`
	}
	if err := json.Unmarshal(raw, &edge); err != nil || edge.PublicKey == "" {
		return "", false, fmt.Errorf("report: the edge answer holds no publicKey")
	}
	return edge.PublicKey, true, nil
}

// Reporter reports until its context ends.
type Reporter struct {
	Client *Client
	Key    *key.Key
	// Fixed is the report without the public address and the time.
	Fixed Report
	// Domain is the apex looked up for the public address.
	Domain string
	// Override, when valid, is the public address; no lookup is made.
	Override netip.Addr
	// Lookup resolves the apex; nil is the system resolver.
	Lookup func(ctx context.Context, host string) ([]netip.Addr, error)
	Log    *slog.Logger
	// Every is the lookup interval; zero is 5 minutes.
	Every time.Duration

	reported atomic.Value // netip.Addr last reported
	declined string
}

// Reported is the public address last reported, or false before the first report.
func (r *Reporter) Reported() (netip.Addr, bool) {
	a, ok := r.reported.Load().(netip.Addr)
	return a, ok && a.IsValid()
}

func (r *Reporter) address(ctx context.Context) (netip.Addr, error) {
	if r.Override.IsValid() {
		return r.Override, nil
	}
	lookup := r.Lookup
	if lookup == nil {
		lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	addrs, err := lookup(ctx, r.Domain)
	if err != nil {
		return netip.Addr{}, err
	}
	for _, a := range addrs {
		if a = a.Unmap(); a.Is4() {
			return a, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("report: %s has no A record", r.Domain)
}

// Once reports when it is due: the address changed or was never reported.
func (r *Reporter) Once(ctx context.Context) error {
	addr, err := r.address(ctx)
	if err != nil {
		return err
	}
	if last, ok := r.Reported(); ok && last == addr {
		return nil
	}
	if !r.Key.Reported {
		edgeKey, found, err := r.Client.CurrentEdge(ctx)
		if err != nil {
			return err
		}
		if found && edgeKey != r.Key.Public {
			reason := "network-access renders configs with another key (" + edgeKey + "); this gateway's key " + r.Key.Public + " is " + r.Key.Origin + " and is not reported, so peers' configs stay as they are"
			if reason != r.declined {
				r.declined = reason
				r.Log.Warn("not reporting this gateway: " + reason)
			}
			return nil
		}
	}
	rep := r.Fixed
	rep.PublicKey, rep.PublicAddress, rep.ReportedAt = r.Key.Public, addr.String(), time.Now().UTC().Truncate(time.Millisecond)
	if err := r.Client.Put(ctx, rep); err != nil {
		return err
	}
	if err := r.Key.MarkReported(); err != nil {
		return err
	}
	r.declined = ""
	r.reported.Store(addr)
	r.Log.Info("reported this gateway to network-access", "publicKey", rep.PublicKey, "publicAddress", rep.PublicAddress,
		"listenPort", rep.ListenPort, "routedCidrs", strings.Join(rep.RoutedCidrs, ","))
	return nil
}

// NamedKey is the start's question for key.Load: the key network-access
// renders configs with. A failed read is retried every `every` until `within`
// has passed; then the last error is the answer.
func NamedKey(ctx context.Context, c *Client, every, within time.Duration, log *slog.Logger) func() (string, bool, error) {
	return func() (string, bool, error) {
		deadline := time.Now().Add(within)
		for {
			public, found, err := c.CurrentEdge(ctx)
			if err == nil || time.Now().After(deadline) || ctx.Err() != nil {
				return public, found, err
			}
			log.Warn("the state volume holds no WireGuard key, and network-access did not say whether it names one; asking again", "error", err)
			select {
			case <-ctx.Done():
				return "", false, ctx.Err()
			case <-time.After(every):
			}
		}
	}
}

// Run reports at once, then every interval; a failure is retried after 10 s.
func (r *Reporter) Run(ctx context.Context) {
	every := r.Every
	if every <= 0 {
		every = 5 * time.Minute
	}
	for {
		wait := every
		if err := r.Once(ctx); err != nil {
			if ctx.Err() != nil {
				return
			}
			r.Log.Warn("the report to network-access failed; retrying", "error", err)
			wait = 10 * time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}
