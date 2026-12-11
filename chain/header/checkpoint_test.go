package header

import (
	"errors"
	"testing"

	"github.com/0xmhha/wbft/chain/validator/source"
	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/types"
)

// A configured checkpoint makes header-only verification refuse a header
// at its number with another hash, and changes nothing else: the
// checkpoint block itself, headers at other numbers and proposal
// verification give the results they give without it.
func TestCheckpointHeaderOnly(t *testing.T) {
	b := newBuilder(t)
	b.build(3)
	h := b.seal(b.propose(3, nil, nil), 0, []int{0, 1, 2})
	env := b.env(t0 + 100)
	s, err := source.NewAuthoritySnapshot(types.HeightFromUint64(3), h.ParentHash, b.tip, b.set(h, nil).Addresses(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	env.Snapshots = staticSnapshots{h.ParentHash: s}
	proposal := Options{CheckSeals: true, Mode: Proposal}
	want := VerifyHeader(env, h, nil, proposal)

	env.Checkpoint = &types.Checkpoint{Number: h.Number, Hash: codec.BlockHash(h)}
	if err := VerifyHeader(env, h, nil, headerOnly); err != nil {
		t.Fatalf("the checkpoint block: %v", err)
	}
	env.Checkpoint = &types.Checkpoint{Number: h.Number, Hash: types.Hash{1}}
	err = VerifyHeader(env, h, nil, headerOnly)
	if !errors.Is(err, ErrCheckpointMismatch) || stepOf(err) != "checkpoint" {
		t.Fatalf("another block at the checkpoint's number: %v", err)
	}
	if got := VerifyHeader(env, h, nil, proposal); !errors.Is(got, want) && (got == nil) != (want == nil) {
		t.Fatalf("proposal verification changed: %v, want %v", got, want)
	}
	env.Checkpoint = &types.Checkpoint{Number: h.Number.AddUint64(1), Hash: types.Hash{1}}
	if err := VerifyHeader(env, h, nil, headerOnly); err != nil {
		t.Fatalf("a header below the checkpoint: %v", err)
	}
}
