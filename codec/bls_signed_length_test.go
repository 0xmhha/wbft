package codec

import (
	"math/big"
	"testing"

	"github.com/0xmhha/wbft/crypto/bls"
	"github.com/0xmhha/wbft/types"
)

// TestBLSSignedStringsAreNotPublicKeyLength pins the length of every string
// a validator signs with its BLS key: the seal data and the BLS randao data
// are 32 bytes. A BLS-signed string must never have the length of a public
// key: the proof of possession signs the 48-byte public key under the same
// domain separation tag, and only the length keeps a seal or another
// protocol signature from being taken as a proof of possession, or the
// converse.
func TestBLSSignedStringsAreNotPublicKeyLength(t *testing.T) {
	const want = 32
	if want == bls.PublicKeyLength {
		t.Fatal("the signed length equals the public key length")
	}
	far := headerH(t).Copy()
	far.Number = types.HeightFromUint64(1 << 40)
	for _, h := range []*types.Header{headerH(t), far} {
		for _, round := range []uint32{0, 7} {
			for _, st := range []types.SealType{types.PrepareSeal, types.CommitSeal} {
				if n := len(SealData(h, round, st)); n != want {
					t.Errorf("seal data of block %s round %d type %d: %d bytes", h.Number, round, st, n)
				}
				d, err := SealDataChecked(h, round, st)
				if err != nil || len(d) != want {
					t.Errorf("checked seal data of block %s round %d type %d: %d bytes, %v", h.Number, round, st, len(d), err)
				}
			}
		}
	}
	maxU64 := types.MustHeightFromBig(new(big.Int).SetUint64(^uint64(0)))
	for _, chainID := range []*big.Int{nil, big.NewInt(8283), new(big.Int).Lsh(big.NewInt(1), 70)} {
		for _, number := range []types.Height{types.HeightFromUint64(0), types.HeightFromUint64(1), maxU64} {
			if n := len(BLSRandaoData(chainID, number)); n != want {
				t.Errorf("BLS randao data of chain %v block %s: %d bytes", chainID, number, n)
			}
		}
	}
}
