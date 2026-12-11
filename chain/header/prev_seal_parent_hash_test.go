package header

import (
	"errors"
	"testing"

	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/crypto/keccak"
	"github.com/0xmhha/wbft/types"
)

// sideParent returns a sealed header at the next height on top of the head
// that is stored by hash only, so it is not the canonical header of its
// number.
func sideParent(b *builder, key int, round uint32, idx []int) *types.Header {
	h := b.seal(b.propose(key, nil, nil), round, idx)
	b.chain.byHash[codec.BlockHash(h)] = h
	return h
}

func skeletonOn(parent *types.Header) *types.Header {
	n := parent.Number.AddUint64(1)
	return &types.Header{ParentHash: codec.BlockHash(parent), UncleHash: types.EmptyUncleHash, Number: n,
		Root: keccak.Sum256(n.Bytes()), GasLimit: parent.GasLimit, BaseFee: parent.BaseFee}
}

func parentHashInputs(b *builder, key int, byHash bool) ProposalInputs {
	return ProposalInputs{Coinbase: b.acc[key].addr, Signer: keySigner{b.acc[key].key}, ParentGasTip: b.tip, PrevSealByParentHash: byHash}
}

// On a side-chain parent the default copies the previous seals of the
// canonical header of the parent's number; PrevSealByParentHash copies those
// of the parent itself, which the header rule checks.
func TestPrepareProposalPrevSealByParentHashSideChain(t *testing.T) {
	b := newBuilder(t)
	b.build(1)
	side := sideParent(b, 2, 2, []int{1, 2, 3})
	b.store(b.seal(b.propose(1, nil, nil), 0, []int{0, 1, 2}))
	vs := b.set(side, nil)

	h, err := PrepareProposal(b.env(side.Time), skeletonOn(side), parentHashInputs(b, 3, false))
	if err != nil {
		t.Fatal(err)
	}
	x, err := codec.DecodeConsensusExtra(h)
	if err != nil {
		t.Fatal(err)
	}
	if x.PrevRound != 0 || verifyPrevSeals(side, vs, x) == nil {
		t.Fatalf("default took round %d; its previous seals were expected to come from the canonical header", x.PrevRound)
	}

	h, err = PrepareProposal(b.env(side.Time), skeletonOn(side), parentHashInputs(b, 3, true))
	if err != nil {
		t.Fatal(err)
	}
	x, err = codec.DecodeConsensusExtra(h)
	if err != nil {
		t.Fatal(err)
	}
	if x.PrevRound != 2 {
		t.Fatalf("previous round %d, want the parent's round 2", x.PrevRound)
	}
	if err := verifyPrevSeals(side, vs, x); err != nil {
		t.Fatalf("previous seals of the parent fail the header rule: %v", err)
	}
}

// When no canonical header is stored at the parent's number, the default
// fails and PrevSealByParentHash uses the parent found by hash.
func TestPrepareProposalPrevSealByParentHashShorterCanonical(t *testing.T) {
	b := newBuilder(t)
	b.build(1)
	side := sideParent(b, 2, 1, []int{0, 1, 2, 3})
	if _, err := PrepareProposal(b.env(side.Time), skeletonOn(side), parentHashInputs(b, 3, false)); !errors.Is(err, ErrUnknownAncestor) {
		t.Fatalf("default without a canonical parent: %v", err)
	}
	h, err := PrepareProposal(b.env(side.Time), skeletonOn(side), parentHashInputs(b, 3, true))
	if err != nil {
		t.Fatal(err)
	}
	x, err := codec.DecodeConsensusExtra(h)
	if err != nil || x.PrevRound != 1 || verifyPrevSeals(side, b.set(side, nil), x) != nil {
		t.Fatalf("parent by hash: round %d, %v", x.PrevRound, err)
	}
}

// On the canonical chain both settings build the same header, alone and
// together with VerifyMergedPrevSeals, and the first height has no previous
// seals either way.
func TestPrepareProposalPrevSealByParentHashCanonicalUnchanged(t *testing.T) {
	b := newBuilder(t)
	first := b.head()
	def, err := PrepareProposal(b.env(first.Time), skeletonOn(first), parentHashInputs(b, 0, false))
	if err != nil {
		t.Fatal(err)
	}
	opt, err := PrepareProposal(b.env(first.Time), skeletonOn(first), parentHashInputs(b, 0, true))
	if err != nil || string(opt.Extra) != string(def.Extra) {
		t.Fatalf("first height differs: %v", err)
	}
	b.build(3)
	parent := b.head()
	def, err = PrepareProposal(b.env(parent.Time), skeletonOn(parent), parentHashInputs(b, 0, false))
	if err != nil {
		t.Fatal(err)
	}
	for _, merged := range []bool{false, true} {
		in := parentHashInputs(b, 0, true)
		in.VerifyMergedPrevSeals = merged
		opt, err := PrepareProposal(b.env(parent.Time), skeletonOn(parent), in)
		if err != nil || string(opt.Extra) != string(def.Extra) {
			t.Fatalf("canonical parent (merged %t) differs: %v", merged, err)
		}
	}
}
