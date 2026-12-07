// Package key keeps the gateway's WireGuard key in the state volume.
//
// The key must be the private edge's key, so every peer config stays valid
// when the gateway takes the tunnel over. The rules:
//
//   - no key in the state volume: copy the edge's key from the import volume
//     (read-only), or generate one when there is none (a cold boot);
//   - a generated key that was never reported to network-access gives way to
//     the edge's key once the import volume holds one: that is the standby
//     gateway, deployed without the edge's volume, at its cutover;
//   - a key that was reported is the tunnel's identity and is never replaced,
//     as long as the gateway holds the tunnel. A standby gateway (a rollback
//     of the cutover) clears the mark with Forget: the private edge holds the
//     tunnel again, so the edge's key is the identity.
package key

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Origins of a key.
const (
	Generated = "generated"
	Imported  = "imported"
)

// Key is the gateway's key.
type Key struct {
	// Private is the 32 raw bytes.
	Private []byte
	// Public is base64, as peers' configs carry it.
	Public string
	// Origin is Generated or Imported.
	Origin string
	// Reported is true once network-access took a report with this key.
	Reported bool
	// Changed says what Load did: "", "imported", "generated" or "replaced".
	Changed string

	stateDir string
}

type meta struct {
	Origin   string `json:"origin"`
	Reported bool   `json:"reported"`
}

const (
	keyFile  = "private.key"
	metaFile = "key.json"
)

// Load reads, imports or generates the key, as the package says.
func Load(stateDir, importDir string) (*Key, error) {
	own, ownErr := readKey(filepath.Join(stateDir, keyFile))
	if ownErr != nil && !errors.Is(ownErr, fs.ErrNotExist) {
		return nil, ownErr
	}
	imported, impErr := readKey(filepath.Join(importDir, keyFile))
	if impErr != nil && !errors.Is(impErr, fs.ErrNotExist) {
		return nil, fmt.Errorf("key: the edge's key: %w", impErr)
	}
	var m meta
	if raw, err := os.ReadFile(filepath.Join(stateDir, metaFile)); err == nil {
		if err := json.Unmarshal(raw, &m); err != nil {
			return nil, fmt.Errorf("key: %s: %w", metaFile, err)
		}
	} else if own != nil {
		// A key without its record predates it; treat it as the identity.
		m = meta{Origin: Imported, Reported: true}
	}
	k := &Key{stateDir: stateDir}
	switch {
	case own == nil && imported != nil:
		k.Private, k.Origin, k.Changed = imported, Imported, "imported"
	case own == nil:
		raw, err := generate()
		if err != nil {
			return nil, err
		}
		k.Private, k.Origin, k.Changed = raw, Generated, "generated"
	case m.Origin == Generated && !m.Reported && imported != nil && string(imported) != string(own):
		k.Private, k.Origin, k.Changed = imported, Imported, "replaced"
	default:
		k.Private, k.Origin, k.Reported = own, m.Origin, m.Reported
	}
	pub, err := Public(k.Private)
	if err != nil {
		return nil, err
	}
	k.Public = pub
	if k.Changed != "" {
		if err := writeFile(filepath.Join(stateDir, keyFile), []byte(base64.StdEncoding.EncodeToString(k.Private)+"\n")); err != nil {
			return nil, err
		}
		if err := k.save(); err != nil {
			return nil, err
		}
	}
	return k, nil
}

// MarkReported records that network-access took this key: from now on it is
// never replaced.
func (k *Key) MarkReported() error {
	if k.Reported {
		return nil
	}
	k.Reported = true
	return k.save()
}

// Forget clears the reported mark: the gateway runs standby, so the private
// edge holds the tunnel and its key is the identity again. It says whether
// there was a mark to clear.
func (k *Key) Forget() (bool, error) {
	if !k.Reported {
		return false, nil
	}
	k.Reported = false
	return true, k.save()
}

func (k *Key) save() error {
	raw, _ := json.Marshal(meta{Origin: k.Origin, Reported: k.Reported})
	return writeFile(filepath.Join(k.stateDir, metaFile), append(raw, '\n'))
}

// Public is the base64 public key of a private key.
func Public(private []byte) (string, error) {
	sk, err := ecdh.X25519().NewPrivateKey(private)
	if err != nil {
		return "", fmt.Errorf("key: %w", err)
	}
	return base64.StdEncoding.EncodeToString(sk.PublicKey().Bytes()), nil
}

func generate() ([]byte, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	// Clamp, as `wg genkey` does.
	raw[0] &= 248
	raw[31] = (raw[31] & 127) | 64
	return raw, nil
}

func readKey(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(b) != 32 {
		return nil, fmt.Errorf("key: %s does not hold a base64 32-byte key", path)
	}
	return b, nil
}

// writeFile writes by rename, so a crash never leaves half a file.
func writeFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// WriteFile is writeFile for the other state files.
func WriteFile(path string, data []byte) error { return writeFile(path, data) }

// EdgeEndpoints reads the edge's endpoints.json from the import volume: the
// peers' last endpoints by public key, and when the edge saved them. The edge
// writes {"peers":[{"publicKey","endpoint"}],"savedAt"} atomically; unknown
// fields are ignored. A missing or unreadable file is no endpoints, and the
// error says why it was unreadable.
func EdgeEndpoints(importDir string) (map[string]string, time.Time, error) {
	path := filepath.Join(importDir, "endpoints.json")
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, time.Time{}, nil
	}
	if err != nil {
		return nil, time.Time{}, err
	}
	var doc struct {
		Peers []struct {
			PublicKey string `json:"publicKey"`
			Endpoint  string `json:"endpoint"`
		} `json:"peers"`
		SavedAt time.Time `json:"savedAt"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, time.Time{}, fmt.Errorf("key: %s is unreadable: %w", path, err)
	}
	at := doc.SavedAt
	if at.IsZero() {
		if info, err := os.Stat(path); err == nil {
			at = info.ModTime()
		}
	}
	out := map[string]string{}
	for _, p := range doc.Peers {
		if _, err := netip.ParseAddrPort(p.Endpoint); err == nil && p.PublicKey != "" {
			out[p.PublicKey] = p.Endpoint
		}
	}
	return out, at, nil
}
