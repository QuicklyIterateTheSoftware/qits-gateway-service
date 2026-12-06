package peers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type bearer struct{}

func (bearer) Do(c *http.Client, r *http.Request) (*http.Response, error) {
	r.Header.Set("Authorization", "Bearer test")
	return c.Do(r)
}

func TestPollAsksWithTheRevision(t *testing.T) {
	var queries []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/network-access/api/private-edges/qits-gateway/peers" || r.Header.Get("Authorization") != "Bearer test" {
			http.Error(w, "wrong request", 400)
			return
		}
		queries = append(queries, r.URL.RawQuery)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"revision":"r2","peers":[{"peerId":"1","kind":"NODE","name":"n","publicKey":"A","tunnelIp":"100.96.0.11"}]}`))
	}))
	defer srv.Close()
	c := &Client{BaseURL: srv.URL, Application: "qits-gateway", Auth: bearer{}}
	if _, err := c.Poll(context.Background(), "", 25*time.Second); err != nil {
		t.Fatal(err)
	}
	a, err := c.Poll(context.Background(), "r1", 25*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if a.Revision != "r2" || len(a.Peers) != 1 || a.Peers[0].TunnelIP != "100.96.0.11" {
		t.Fatalf("answer %+v", a)
	}
	if queries[0] != "" || queries[1] != "after=r1&wait=25s" {
		t.Fatalf("queries %q", queries)
	}
}
