package types

import (
	"math/big"
	"strings"
	"testing"
)

// TestParseCheckpoint reads "<number>=<hash>" with a decimal number of any
// size and a 0x-prefixed 32-byte hash, and refuses other forms.
func TestParseCheckpoint(t *testing.T) {
	hash := "0x" + strings.Repeat("ab", 32)
	big65 := new(big.Int).Lsh(big.NewInt(1), 65)
	for _, c := range []struct {
		in     string
		number *big.Int
	}{
		{"0=" + hash, big.NewInt(0)},
		{"1234567=" + hash, big.NewInt(1234567)},
		{big65.String() + "=" + hash, big65},
		{" 7 = " + hash + " ", big.NewInt(7)},
	} {
		cp, err := ParseCheckpoint(c.in)
		if err != nil || cp.Number.Big().Cmp(c.number) != 0 || "0x"+strings.Repeat("ab", 32) != cp.Hash.Hex() {
			t.Errorf("%q: %+v %v", c.in, cp, err)
		}
	}
	for _, in := range []string{"", "7", "=" + hash, "7=", "-1=" + hash, "0x7=" + hash, "7=" + hash[:64], "7=" + hash + "00", "7=" + strings.Repeat("ab", 32), "7=0x" + strings.Repeat("zz", 32), "7=" + hash + "=1"} {
		if cp, err := ParseCheckpoint(in); err == nil {
			t.Errorf("%q accepted as %+v", in, cp)
		}
	}
}
