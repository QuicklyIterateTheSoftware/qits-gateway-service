package report

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"testing"

	"qits.wohlben.eu/qits-gateway-service/internal/key"
)

type bearer struct{}

func (bearer) Do(c *http.Client, r *http.Request) (*http.Response, error) {
	r.Header.Set("Authorization", "Bearer test")
	return c.Do(r)
}

type fakeNetworkAccess struct {
	mu      sync.Mutex
	edgeKey string // "" answers 404
	puts    []Report
}

func (f *fakeNetworkAccess) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/network-access/api/private-edge":
		if f.edgeKey == "" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"application": "qits-edge-private", "publicKey": f.edgeKey})
	case r.Method == http.MethodPut && r.URL.Path == "/network-access/api/private-edges/qits-gateway":
		var rep Report
		raw, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(raw, &rep); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		f.puts = append(f.puts, rep)
		w.WriteHeader(http.StatusNoContent)
	default:
		http.NotFound(w, r)
	}
}

func reporter(t *testing.T, na *fakeNetworkAccess, state string) (*Reporter, *key.Key, *netip.Addr) {
	srv := httptest.NewServer(na)
	t.Cleanup(srv.Close)
	k, err := key.Load(state, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	addr := netip.MustParseAddr("46.224.171.33")
	r := &Reporter{
		Client: &Client{BaseURL: srv.URL, Application: "qits-gateway", Auth: bearer{}},
		Key:    k,
		Fixed: Report{ListenPort: 47812, TunnelAddress: "100.96.0.1", TunnelCidr: "100.96.0.0/24", DNSAddress: "100.96.0.1",
			MTU: 1380, Domain: "example.test", RoutedCidrs: []string{"10.231.0.0/20"}},
		Domain: "example.test",
		Lookup: func(context.Context, string) ([]netip.Addr, error) { return []netip.Addr{addr}, nil },
		Log:    slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	return r, k, &addr
}

func TestReportsWhenNoEdgeIsKnown(t *testing.T) {
	na := &fakeNetworkAccess{}
	r, k, addr := reporter(t, na, t.TempDir())
	if err := r.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(na.puts) != 1 {
		t.Fatalf("%d reports, want 1", len(na.puts))
	}
	p := na.puts[0]
	if p.PublicKey != k.Public || p.PublicAddress != "46.224.171.33" || p.RoutedCidrs[0] != "10.231.0.0/20" || p.ReportedAt.IsZero() || !k.Reported {
		t.Fatalf("report %+v, reported %v", p, k.Reported)
	}
	// Unchanged address: no new report.
	if err := r.Once(context.Background()); err != nil || len(na.puts) != 1 {
		t.Fatalf("an unchanged address reported again: %d, %v", len(na.puts), err)
	}
	// A changed address: reported, with no new check of the edge.
	*addr = netip.MustParseAddr("46.224.171.34")
	na.edgeKey = "someone-else"
	if err := r.Once(context.Background()); err != nil || len(na.puts) != 2 || na.puts[1].PublicAddress != "46.224.171.34" {
		t.Fatalf("the changed address: %+v, %v", na.puts, err)
	}
}

func TestReportsWhenTheEdgeHasTheSameKey(t *testing.T) {
	na := &fakeNetworkAccess{}
	r, k, _ := reporter(t, na, t.TempDir())
	na.edgeKey = k.Public
	if err := r.Once(context.Background()); err != nil || len(na.puts) != 1 {
		t.Fatalf("%d reports, %v", len(na.puts), err)
	}
}

// The standby gateway holds a generated key: it must not take the configs over.
func TestDoesNotReportAnotherKeyThanTheEdges(t *testing.T) {
	na := &fakeNetworkAccess{edgeKey: "AAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAc="}
	r, k, _ := reporter(t, na, t.TempDir())
	if err := r.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(na.puts) != 0 || k.Reported {
		t.Fatalf("reported %d times with a key the peers do not know", len(na.puts))
	}
	if _, ok := r.Reported(); ok {
		t.Fatal("Reported says yes")
	}
}
