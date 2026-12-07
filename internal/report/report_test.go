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
	// deleteStatus is the answer to DELETE; 0 is 204 while a gateway row
	// exists (after a PUT or with row set), else 404.
	deleteStatus int
	row          bool
	deletes      int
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
		f.row = true
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodDelete && r.URL.Path == "/network-access/api/private-edges/qits-gateway":
		f.deletes++
		switch {
		case f.deleteStatus != 0:
			w.WriteHeader(f.deleteStatus)
		case f.row:
			f.row = false
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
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

// A rollback: the state volume still says the key was reported, and
// network-access still holds the gateway's row. The standby gateway must not
// report again; it deletes its row once.
func TestStandbyNeverReportsAndDeletesItsRow(t *testing.T) {
	na := &fakeNetworkAccess{row: true}
	r, k, _ := reporter(t, na, t.TempDir())
	if err := k.MarkReported(); err != nil {
		t.Fatal(err)
	}
	na.edgeKey = k.Public
	r.Standby = true
	for i := 0; i < 3; i++ {
		if err := r.Once(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if len(na.puts) != 0 || na.row || na.deletes != 1 {
		t.Fatalf("standby: %d reports, row %v, %d deletes; want 0, false, 1", len(na.puts), na.row, na.deletes)
	}
	if _, ok := r.Reported(); ok {
		t.Fatal("Reported says yes")
	}
}

// No row (404) and a network-access without the delete (405) are harmless;
// any other answer is retried.
func TestStandbyDeleteAnswers(t *testing.T) {
	for _, c := range []struct {
		status  int
		wantErr bool
	}{{http.StatusNotFound, false}, {http.StatusMethodNotAllowed, false}, {http.StatusForbidden, true}, {http.StatusBadGateway, true}} {
		na := &fakeNetworkAccess{deleteStatus: c.status}
		r, _, _ := reporter(t, na, t.TempDir())
		r.Standby = true
		err := r.Once(context.Background())
		if (err != nil) != c.wantErr {
			t.Errorf("%d: error %v, want error %v", c.status, err, c.wantErr)
		}
		_ = r.Once(context.Background())
		want := 1
		if c.wantErr {
			want = 2
		}
		if na.deletes != want || len(na.puts) != 0 {
			t.Errorf("%d: %d deletes, %d reports; want %d, 0", c.status, na.deletes, len(na.puts), want)
		}
	}
}
