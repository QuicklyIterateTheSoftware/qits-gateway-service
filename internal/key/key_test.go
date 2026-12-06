package key

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeKey(t *testing.T, dir string, raw []byte) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, keyFile), []byte(base64.StdEncoding.EncodeToString(raw)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func edgeKey(t *testing.T, seed byte) []byte {
	raw, err := generate()
	if err != nil {
		t.Fatal(err)
	}
	raw[1] = seed
	return raw
}

func TestImportsTheEdgeKey(t *testing.T) {
	state, imp := t.TempDir(), t.TempDir()
	edge := edgeKey(t, 1)
	writeKey(t, imp, edge)
	k, err := Load(state, imp)
	if err != nil {
		t.Fatal(err)
	}
	if string(k.Private) != string(edge) || k.Origin != Imported || k.Changed != "imported" || k.Reported {
		t.Fatalf("got %+v", k)
	}
	// The copy is the gateway's from now on.
	again, err := Load(state, t.TempDir())
	if err != nil || string(again.Private) != string(edge) || again.Changed != "" {
		t.Fatalf("second load: %+v, %v", again, err)
	}
}

func TestGeneratesWithoutAnEdgeKey(t *testing.T) {
	state := t.TempDir()
	k, err := Load(state, filepath.Join(t.TempDir(), "absent"))
	if err != nil {
		t.Fatal(err)
	}
	if k.Origin != Generated || k.Changed != "generated" || len(k.Private) != 32 {
		t.Fatalf("got %+v", k)
	}
	pub, _ := Public(k.Private)
	if pub != k.Public {
		t.Fatalf("public key %s, want %s", k.Public, pub)
	}
}

// The standby gateway generated a key and never reported it: at its cutover
// the edge's key replaces it.
func TestTheEdgeKeyReplacesAnUnreportedGeneratedKey(t *testing.T) {
	state, imp := t.TempDir(), t.TempDir()
	first, err := Load(state, imp)
	if err != nil {
		t.Fatal(err)
	}
	edge := edgeKey(t, 2)
	writeKey(t, imp, edge)
	k, err := Load(state, imp)
	if err != nil {
		t.Fatal(err)
	}
	if string(k.Private) != string(edge) || k.Changed != "replaced" || k.Origin != Imported {
		t.Fatalf("got %+v (first %s)", k, first.Public)
	}
}

// A reported key is the tunnel's identity: never replaced.
func TestAReportedKeyIsKept(t *testing.T) {
	state, imp := t.TempDir(), t.TempDir()
	first, err := Load(state, imp)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.MarkReported(); err != nil {
		t.Fatal(err)
	}
	writeKey(t, imp, edgeKey(t, 3))
	k, err := Load(state, imp)
	if err != nil {
		t.Fatal(err)
	}
	if k.Public != first.Public || k.Changed != "" || !k.Reported {
		t.Fatalf("got %+v, want the reported key %s kept", k, first.Public)
	}
}

func TestRefusesABrokenKey(t *testing.T) {
	state := t.TempDir()
	if err := os.WriteFile(filepath.Join(state, keyFile), []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(state, t.TempDir()); err == nil {
		t.Fatal("a broken key was accepted")
	}
}

func TestEdgeEndpoints(t *testing.T) {
	dir := t.TempDir()
	body := `{"peers":[{"publicKey":"a","endpoint":"1.2.3.4:5"},{"publicKey":"b","endpoint":"[2001:db8::1]:51820"},` +
		`{"publicKey":"c","endpoint":"bad"}],"savedAt":"2026-12-06T12:00:00Z","extra":1}`
	if err := os.WriteFile(filepath.Join(dir, "endpoints.json"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	got, at, err := EdgeEndpoints(dir)
	if err != nil || len(got) != 2 || got["a"] != "1.2.3.4:5" || got["b"] != "[2001:db8::1]:51820" ||
		!at.Equal(time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)) {
		t.Fatalf("got %v %v %v", got, at, err)
	}
	got, _, err = EdgeEndpoints(t.TempDir())
	if err != nil || got != nil {
		t.Fatalf("a missing file: %v, %v", got, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "endpoints.json"), []byte("{half"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, _, err = EdgeEndpoints(dir); got != nil || err == nil {
		t.Fatalf("an unreadable file: %v, %v", got, err)
	}
}
