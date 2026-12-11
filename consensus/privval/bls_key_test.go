package privval

import (
	"bytes"
	"errors"
	"math/big"
	"strings"
	"testing"

	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/crypto/bls"
	"github.com/0xmhha/wbft/internal/fsys"
	"github.com/0xmhha/wbft/types"
)

// A BLS secret key given in the options replaces the key derived from the
// node key; without one the derived key is used as before.
func TestSignerWithSeparateBLSKey(t *testing.T) {
	nodeKey := bytes.Repeat([]byte{0x11}, 32)
	blsSecret := bytes.Repeat([]byte{0x22}, 32)
	want, err := bls.SecretKeyFromBytes(blsSecret)
	if err != nil {
		t.Fatal(err)
	}
	derived, err := bls.DeriveSecretKey(nodeKey)
	if err != nil {
		t.Fatal(err)
	}
	open := func(opt Options) *FileSigner {
		t.Helper()
		opt.FS = fsys.NewMem()
		if err := opt.FS.MkdirAll("/sign", 0o700); err != nil {
			t.Fatal(err)
		}
		s, err := NewKeySignerWithOptions(opt, nodeKey, "/sign/state")
		if err != nil {
			t.Fatal(err)
		}
		return s
	}

	s := open(Options{BLSSecret: blsSecret})
	if !bytes.Equal(s.BLSPublicKey(), want.PublicKey().Bytes()) {
		t.Fatal("the separate BLS key is not used")
	}
	sig, err := s.SignBLSRandao(big.NewInt(8283), types.HeightFromUint64(5))
	if err != nil {
		t.Fatal(err)
	}
	pk, err := bls.DecodePublicKey(want.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	ds, err := bls.DecodeSignature(sig)
	if err != nil || !bls.Verify(pk, codec.BLSRandaoData(big.NewInt(8283), types.HeightFromUint64(5)), ds) {
		t.Fatalf("a signature with the separate key does not verify: %v", err)
	}
	if s := open(Options{}); !bytes.Equal(s.BLSPublicKey(), derived.PublicKey().Bytes()) {
		t.Fatal("without a separate key the derived key is not used")
	}
	domain, err := types.NewRoundChangeDomain(big.NewInt(8283), types.Hash{1}, types.HeightFromUint64(1))
	if err != nil {
		t.Fatal(err)
	}
	if s := open(Options{BLSSecret: blsSecret, RoundChangeDomain: domain}); !bytes.Equal(s.BLSPublicKey(), want.PublicKey().Bytes()) {
		t.Fatal("the domain-bound signer does not use the separate BLS key")
	}
	if _, err := NewKeySignerWithOptions(Options{FS: fsys.NewMem(), BLSSecret: make([]byte, 32)}, nodeKey, "/sign/state"); err == nil {
		t.Fatal("a zero BLS key accepted")
	}
}

// TestParseBLSKeyFile reads 64 hex characters with at most two newlines,
// as a node key file, and refuses a key that is not a BLS secret key.
func TestParseBLSKeyFile(t *testing.T) {
	key := strings.Repeat("22", 32)
	order := "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001"
	for _, in := range []string{key, key + "\n", key + "\r\n"} {
		got, err := ParseBLSKeyFile([]byte(in))
		if err != nil || !bytes.Equal(got, bytes.Repeat([]byte{0x22}, 32)) {
			t.Errorf("%q: %x %v", in, got, err)
		}
	}
	if got := FormatBLSKeyFile(bytes.Repeat([]byte{0x22}, 32)); string(got) != key {
		t.Errorf("format %s", got)
	}
	for _, in := range []string{"", key[:63], key + "00", strings.Repeat("0", 64), order, strings.Repeat("zz", 32), key + "\n\n\n", " " + key} {
		if _, err := ParseBLSKeyFile([]byte(in)); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
	if _, err := ParseBLSKeyFile([]byte(strings.Repeat("0", 64))); !errors.Is(err, ErrBLSKeyFile) {
		t.Errorf("zero key: %v", err)
	}
}
