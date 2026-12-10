package key

import (
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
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

func someKey(t *testing.T, seed byte) []byte {
	raw, err := generate()
	if err != nil {
		t.Fatal(err)
	}
	raw[1] = seed
	return raw
}

// notAsked fails the test when the key's check asks network-access.
func notAsked(t *testing.T) Named {
	return func() (string, bool, error) {
		t.Fatal("network-access was asked although the state volume holds a key")
		return "", false, nil
	}
}

func names(public string, found bool, err error) Named {
	return func() (string, bool, error) { return public, found, err }
}

// The live gateway: its state volume holds the key it took from the private
// edge at the cutover, reported. It is kept, with no import volume and without
// asking network-access.
func TestTheStateKeyIsKeptWithoutTheEdgesVolume(t *testing.T) {
	state := t.TempDir()
	raw := someKey(t, 1)
	writeKey(t, state, raw)
	if err := os.WriteFile(filepath.Join(state, metaFile), []byte(`{"origin":"imported","reported":true}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	k, err := Load(state, notAsked(t))
	if err != nil {
		t.Fatal(err)
	}
	if string(k.Private) != string(raw) || k.Origin != Imported || !k.Reported || k.Changed != "" {
		t.Fatalf("got %+v", k)
	}
}

// A key file without its record predates the record: it is the identity.
func TestAKeyWithoutItsRecordIsTheIdentity(t *testing.T) {
	state := t.TempDir()
	raw := someKey(t, 2)
	writeKey(t, state, raw)
	k, err := Load(state, notAsked(t))
	if err != nil || string(k.Private) != string(raw) || !k.Reported {
		t.Fatalf("got %+v, %v", k, err)
	}
}

// A cold boot: no key, and network-access names no edge. A key is generated
// and kept from then on.
func TestAColdBootGeneratesAKey(t *testing.T) {
	state := t.TempDir()
	k, err := Load(state, names("", false, nil))
	if err != nil {
		t.Fatal(err)
	}
	if k.Origin != Generated || k.Changed != "generated" || len(k.Private) != 32 || k.Reported {
		t.Fatalf("got %+v", k)
	}
	pub, _ := Public(k.Private)
	if pub != k.Public {
		t.Fatalf("public key %s, want %s", k.Public, pub)
	}
	again, err := Load(state, notAsked(t))
	if err != nil || again.Public != k.Public || again.Changed != "" {
		t.Fatalf("second load: %+v, %v", again, err)
	}
}

// The state volume lost its key while network-access still renders every
// config with one: a new key would cut off every peer, so none is made.
func TestALostKeyIsNeverReplacedSilently(t *testing.T) {
	state := t.TempDir()
	_, err := Load(state, names("UX1HCFP1svQLMYtnaxqivGSWmVmFLPBVltU7AwaIpWw=", true, nil))
	if !errors.Is(err, ErrKeyLost) || !strings.Contains(err.Error(), "UX1HCFP1svQLMYtnaxqivGSWmVmFLPBVltU7AwaIpWw=") {
		t.Fatalf("error %v, want ErrKeyLost naming the key", err)
	}
	if _, err := os.Stat(filepath.Join(state, keyFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a key was written: %v", err)
	}
}

// Without an answer from network-access a cold boot cannot be told from a
// lost key: nothing is generated.
func TestNoAnswerGeneratesNothing(t *testing.T) {
	state := t.TempDir()
	_, err := Load(state, names("", false, errors.New("network-access answered 503")))
	if err == nil || errors.Is(err, ErrKeyLost) || !strings.Contains(err.Error(), "503") {
		t.Fatalf("error %v, want the check's error", err)
	}
	if _, err := os.Stat(filepath.Join(state, keyFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a key was written: %v", err)
	}
}

// A reported key is the tunnel's identity: Load keeps it and its mark.
func TestAReportedKeyIsKept(t *testing.T) {
	state := t.TempDir()
	first, err := Load(state, names("", false, nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := first.MarkReported(); err != nil {
		t.Fatal(err)
	}
	k, err := Load(state, notAsked(t))
	if err != nil || k.Public != first.Public || !k.Reported {
		t.Fatalf("got %+v, %v; want the reported key %s kept", k, err, first.Public)
	}
}

func TestRefusesABrokenKey(t *testing.T) {
	state := t.TempDir()
	if err := os.WriteFile(filepath.Join(state, keyFile), []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(state, notAsked(t)); err == nil {
		t.Fatal("a broken key was accepted")
	}
}
