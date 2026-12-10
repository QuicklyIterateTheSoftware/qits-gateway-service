// Package key keeps the gateway's WireGuard key in its state volume.
//
// Every peer config names the gateway's public key, so the key is the
// tunnel's identity. The rules:
//
//   - a key in the state volume is used as it is, and network-access is not
//     asked. The live key came from the private edge at the cutover
//     (qits-3259) and has been in the state volume since; the edge's volume
//     is no longer read (qits-3261);
//   - no key in the state volume: network-access is asked which key it
//     renders configs with. None (a cold boot): a key is generated. One: the
//     state volume lost the key, and a new one would cut off every peer, so
//     the gateway refuses to start (ErrKeyLost). No answer: nothing is
//     generated, and the caller decides when to give up.
package key

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Origins of a key. Imported is the private edge's key, taken at the cutover;
// no key is imported any more.
const (
	Generated = "generated"
	Imported  = "imported"
)

// Named answers which key network-access renders configs with: found is
// false when it names none.
type Named func() (publicKey string, found bool, err error)

// ErrKeyLost: the state volume holds no key, while network-access renders
// configs with one.
var ErrKeyLost = errors.New("key: the state volume holds no WireGuard key, but network-access renders every config with one")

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
	// Changed says what Load did: "" or "generated".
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

// Load reads the key from stateDir, or generates one when named says that
// network-access names no key (a cold boot), as the package says.
func Load(stateDir string, named Named) (*Key, error) {
	own, ownErr := readKey(filepath.Join(stateDir, keyFile))
	if ownErr != nil && !errors.Is(ownErr, fs.ErrNotExist) {
		return nil, ownErr
	}
	k := &Key{stateDir: stateDir}
	if own != nil {
		var m meta
		if raw, err := os.ReadFile(filepath.Join(stateDir, metaFile)); err == nil {
			if err := json.Unmarshal(raw, &m); err != nil {
				return nil, fmt.Errorf("key: %s: %w", metaFile, err)
			}
		} else {
			// A key without its record predates it; treat it as the identity.
			m = meta{Origin: Imported, Reported: true}
		}
		k.Private, k.Origin, k.Reported = own, m.Origin, m.Reported
	} else {
		public, found, err := named()
		if err != nil {
			return nil, fmt.Errorf("key: the state volume holds no key, and network-access could not say whether it names one: %w", err)
		}
		if found {
			return nil, fmt.Errorf("%w (%s): restore %s from the node's state volume; to start the tunnel with a new key, which every peer must fetch again, delete the gateway's row in network-access first", ErrKeyLost, public, filepath.Join(stateDir, keyFile))
		}
		raw, err := generate()
		if err != nil {
			return nil, err
		}
		k.Private, k.Origin, k.Changed = raw, Generated, "generated"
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
