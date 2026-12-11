package node

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/0xmhha/wbft/consensus/privval"
	"github.com/0xmhha/wbft/crypto/bls"
	"github.com/0xmhha/wbft/internal/fsys"
)

// A node with a BLS key file seals with that key and reports it; a key that
// differs from the key registered for the validator is accepted with a
// warning, the registered key without one. A BLS key file without a node
// key refuses construction.
func TestBLSKeyFile(t *testing.T) {
	key := testKey(0)
	cj, g := testGenesis(t, key)
	registered, err := bls.DeriveSecretKey(key)
	if err != nil {
		t.Fatal(err)
	}
	other := bytes.Repeat([]byte{0x22}, 32)
	otherKey, err := bls.SecretKeyFromBytes(other)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		secret []byte
		pub    []byte
		warn   bool
	}{
		{other, otherKey.PublicKey().Bytes(), true},
		{registered.Bytes(), registered.PublicKey().Bytes(), false},
	} {
		fs := fsys.NewMem()
		if err := fs.MkdirAll("/keys", 0o700); err != nil {
			t.Fatal(err)
		}
		if err := fsys.WriteFileAtomic(fs, "/keys", "/keys/blskey", privval.FormatBLSKeyFile(c.secret), 0o600); err != nil {
			t.Fatal(err)
		}
		a := newTestApp(cj, g)
		var logs bytes.Buffer
		n, err := New(Config{DataDir: "/data", BLSKeyFile: "/keys/blskey"},
			Deps{App: a, Authority: a, fs: fs, key: key, Logger: slog.New(slog.NewJSONHandler(&logs, nil))})
		if err != nil {
			t.Fatal(err)
		}
		a.cons = n.Consensus()
		if err := n.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		info := (backend{n}).NodeInfo()
		stop(t, n)
		if info.BLSPublicKey != "0x"+hex.EncodeToString(c.pub) {
			t.Fatalf("node BLS key %s, want %x", info.BLSPublicKey, c.pub)
		}
		if got := strings.Contains(logs.String(), "differs from the key registered for this validator"); got != c.warn {
			t.Fatalf("warning %v, want %v: %s", got, c.warn, logs.String())
		}
	}

	a := newTestApp(cj, g)
	if _, err := New(Config{DataDir: "/data", BLSKeyFile: "/keys/blskey"}, Deps{App: a, Authority: a, fs: fsys.NewMem()}); !errors.Is(err, ErrConfig) {
		t.Fatalf("a BLS key file without a node key: %v", err)
	}
}
