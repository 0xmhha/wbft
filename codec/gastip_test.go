package codec

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/0xmhha/wbft/types"
)

// TestGasTipEncodeDecodeEquivalence pins the wire rule of the gas tip: an
// absent and a zero gas tip both encode as 0x80, 0x80 decodes to a present
// zero, and an empty list is rejected in the gas tip position.
func TestGasTipEncodeDecodeEquivalence(t *testing.T) {
	want := unhex(t, "ca808080c0c080c0c080c0")
	for _, tip := range []*big.Int{nil, big.NewInt(0)} {
		got, err := EncodeExtra(&types.WBFTExtra{GasTip: tip})
		if err != nil {
			t.Fatalf("encode tip %v: %v", tip, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("encode tip %v: have %x, want %x", tip, got, want)
		}
	}
	x, err := DecodeExtraBytes(want)
	if err != nil {
		t.Fatal(err)
	}
	if x.GasTip == nil || x.GasTip.Sign() != 0 {
		t.Fatalf("0x80 gas tip decoded as %v, want a present 0", x.GasTip)
	}
	if _, err := DecodeExtraBytes(unhex(t, "ca808080c0c080c0c0c0c0")); err == nil {
		t.Fatal("empty list in the gas tip position was accepted")
	}
}
