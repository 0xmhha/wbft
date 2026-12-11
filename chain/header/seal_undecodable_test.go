package header

import (
	"errors"
	"math/big"
	"testing"

	"github.com/0xmhha/wbft/chain/validator"
	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/crypto/bls"
	"github.com/0xmhha/wbft/types"
)

// TestVerifyAggregatedSealRejectsUndecodableExtra checks that a quorum seal
// over the constant seal data of an undecodable extra does not verify: that
// value is never a seal target.
//
// Covers: WBFT-CRYPTO-044
func TestVerifyAggregatedSealRejectsUndecodableExtra(t *testing.T) {
	acc := accounts(t, 4)
	var addrs []types.Address
	var keys [][]byte
	for _, a := range acc {
		addrs = append(addrs, a.addr)
		keys = append(keys, a.bls.PublicKey().Bytes())
	}
	vs, err := validator.NewSet(addrs, keys, types.ProposerPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	h := &types.Header{Number: types.HeightFromUint64(1), Difficulty: big.NewInt(1), Extra: []byte{0x01, 0x02}}
	msg := codec.SealData(h, 0, types.PrepareSeal)
	var sigs [][]byte
	for _, a := range acc[:3] {
		sigs = append(sigs, a.bls.Sign(msg).Bytes())
	}
	sig, err := bls.AggregateSignatures(sigs)
	if err != nil {
		t.Fatal(err)
	}
	agg := &types.AggregatedSeal{Sealers: types.SealerSet{0x07}, Signature: sig.Bytes()}
	if err := VerifyAggregatedSeal(vs, h, 0, agg, types.PrepareSeal); !errors.Is(err, ErrInvalidExtraDataFormat) {
		t.Fatalf("quorum seal over an undecodable extra: %v", err)
	}
	// The membership checks still come first.
	short := &types.AggregatedSeal{Sealers: types.SealerSet{0x01}, Signature: sig.Bytes()}
	if err := VerifyAggregatedSeal(vs, h, 0, short, types.PrepareSeal); !errors.Is(err, ErrLackOfSealCount) {
		t.Fatalf("short seal: %v", err)
	}
}
