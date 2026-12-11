package consensus

import (
	"testing"

	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/types"
)

// A seal over the constant seal data of an undecodable extra is rejected.
//
// Covers: WBFT-CRYPTO-044
func TestVerifySealRejectsUndecodableExtra(t *testing.T) {
	h := newHarness(t, 5, 1)
	hdr := h.proposal(1).Header.Copy()
	hdr.Extra = []byte{0x01, 0x02}
	seal := h.blsK[4].Sign(codec.SealData(hdr, 0, types.PrepareSeal)).Bytes()
	if verifySeal(h.vs, hdr, 0, types.PrepareSeal, seal, h.addrs[4]) {
		t.Fatal("seal over an undecodable extra accepted")
	}
}

// An accepted proposal whose extra does not decode produces no PREPARE: the
// node does not seal the constant seal data of an undecodable extra.
//
// Covers: WBFT-CRYPTO-044
func TestBroadcastVoteSkipsUndecodableExtra(t *testing.T) {
	h := newHarness(t, 4, 1)
	h.start()
	b := h.proposal(1)
	b.Header.Extra = []byte{0x01, 0x02}
	h.deliver(0, h.preprepare(0, view(10, 0), b, nil, nil))
	if v := h.vars(); v.State != Preprepared {
		t.Fatalf("proposal not accepted (state %s)", v.State)
	}
	if got := h.broadcasts(); len(got) != 0 {
		t.Fatalf("PREPARE sent for an undecodable extra: %v", got)
	}
}
