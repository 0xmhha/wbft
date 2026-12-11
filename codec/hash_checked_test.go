package codec

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/0xmhha/wbft/types"
)

// TestHashWithRoundAndSealDataChecked checks that the checked forms agree
// with HashWithRound and SealData on a decodable header and fail where those
// fall back to keccak256(0xc0): an undecodable extra, an absent header, and a
// field that does not encode.
func TestHashWithRoundAndSealDataChecked(t *testing.T) {
	h := headerH(t)
	hr, err := HashWithRoundChecked(h, 3)
	if err != nil || hr != HashWithRound(h, 3) {
		t.Fatalf("decodable header: %x, %v", hr, err)
	}
	sd, err := SealDataChecked(h, 3, types.CommitSeal)
	if err != nil || !bytes.Equal(sd, SealData(h, 3, types.CommitSeal)) {
		t.Fatalf("decodable header seal data: %x, %v", sd, err)
	}

	bad := h.Copy()
	bad.Extra = []byte{0x01, 0x02}
	negDiff := h.Copy()
	negDiff.Difficulty = big.NewInt(-1)
	negBase := h.Copy()
	negBase.BaseFee = big.NewInt(-1)
	for name, x := range map[string]*types.Header{"undecodable extra": bad, "absent header": nil, "negative difficulty": negDiff, "negative base fee": negBase} {
		if _, err := HashWithRoundChecked(x, 0); err == nil {
			t.Errorf("%s: HashWithRoundChecked succeeded", name)
		}
		if _, err := SealDataChecked(x, 0, types.PrepareSeal); err == nil {
			t.Errorf("%s: SealDataChecked succeeded", name)
		}
	}
	// The unchecked forms keep the reference fallback.
	if HashWithRound(bad, 0) != absentHeaderHash || HashWithRound(nil, 0) != absentHeaderHash {
		t.Error("HashWithRound lost the keccak256(0xc0) fallback")
	}
}
