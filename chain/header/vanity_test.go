package header

import (
	"bytes"
	"testing"

	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/types"
)

func vanityFixture(t *testing.T) (*builder, func([]byte) *types.Header, ProposalInputs) {
	b := newBuilder(t)
	b.build(3)
	parent := b.head()
	skel := func(extra []byte) *types.Header {
		return &types.Header{ParentHash: codec.BlockHash(parent), Number: parent.Number.AddUint64(1), Extra: extra,
			GasLimit: parent.GasLimit, BaseFee: parent.BaseFee, UncleHash: types.EmptyUncleHash, Root: types.Hash{9}}
	}
	return b, skel, ProposalInputs{Coinbase: b.acc[3].addr, Signer: keySigner{b.acc[3].key}, ParentGasTip: b.tip}
}

// A 32-byte builder vanity that does not decode fails by default; with
// Allow32ByteVanity it becomes the vanity of the new extra, byte for byte,
// and the header passes verification.
func TestPrepareProposalAllow32ByteVanityUndecodable(t *testing.T) {
	b, skel, in := vanityFixture(t)
	vanity := bytes.Repeat([]byte{0x01}, types.ExtraVanity)
	if _, err := PrepareProposal(b.env(0), skel(vanity), in); err == nil {
		t.Fatal("default accepted an undecodable 32-byte vanity")
	}
	in.Allow32ByteVanity = true
	s := skel(bytes.Clone(vanity))
	h, err := PrepareProposal(b.env(0), s, in)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(s.Extra, vanity) {
		t.Fatal("skeleton extra changed")
	}
	x, err := codec.DecodeExtra(h)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(x.VanityData, vanity) {
		t.Fatalf("vanity %x", x.VanityData)
	}
	s.Extra[0] = 0xff
	if x2, _ := codec.DecodeExtra(h); !bytes.Equal(x2.VanityData, vanity) {
		t.Fatal("header vanity shares the skeleton bytes")
	}
	if err := VerifyHeader(b.env(h.Time), b.seal(h, 0, []int{0, 1, 2}), nil, headerOnly); err != nil {
		t.Fatalf("proposal with the vanity fails verification: %v", err)
	}
}

// A 32-byte builder extra that decodes keeps its decoded fields with the
// option, as without it.
func TestPrepareProposalAllow32ByteVanityDecodablePreserved(t *testing.T) {
	b, skel, in := vanityFixture(t)
	extra, err := codec.EncodeExtra(&types.WBFTExtra{VanityData: bytes.Repeat([]byte{0x07}, 21), Round: 5})
	if err != nil || len(extra) != types.ExtraVanity {
		t.Fatalf("fixture extra of %d bytes: %v", len(extra), err)
	}
	def, err := PrepareProposal(b.env(0), skel(bytes.Clone(extra)), in)
	if err != nil {
		t.Fatal(err)
	}
	in.Allow32ByteVanity = true
	opt, err := PrepareProposal(b.env(0), skel(bytes.Clone(extra)), in)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(def.Extra, opt.Extra) {
		t.Fatal("decodable 32-byte extra changed with the option")
	}
	x, _ := codec.DecodeExtra(opt)
	if x.Round != 5 || !bytes.Equal(x.VanityData, bytes.Repeat([]byte{0x07}, 21)) {
		t.Fatalf("decoded fields lost: round %d vanity %x", x.Round, x.VanityData)
	}
}

// Longer builder extras are never taken as vanity, and shorter ones are
// padded as before.
func TestPrepareProposalAllow32ByteVanityOtherLengths(t *testing.T) {
	b, skel, in := vanityFixture(t)
	in.Allow32ByteVanity = true
	if _, err := PrepareProposal(b.env(0), skel(bytes.Repeat([]byte{0x01}, types.ExtraVanity+1)), in); err == nil {
		t.Fatal("undecodable 33-byte extra accepted")
	}
	for _, n := range []int{0, 11, 31} {
		short := bytes.Repeat([]byte{0x02}, n)
		def := in
		def.Allow32ByteVanity = false
		a, err1 := PrepareProposal(b.env(0), skel(bytes.Clone(short)), def)
		c, err2 := PrepareProposal(b.env(0), skel(bytes.Clone(short)), in)
		if err1 != nil || err2 != nil || !bytes.Equal(a.Extra, c.Extra) {
			t.Fatalf("%d-byte vanity differs with the option: %v %v", n, err1, err2)
		}
	}
}
