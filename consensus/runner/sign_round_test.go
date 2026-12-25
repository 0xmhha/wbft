package runner

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/consensus"
	"github.com/0xmhha/wbft/types"
)

// Three events of round 0 or 1 of height 10 arrive together with block 10. A
// ROUND-CHANGE for round 1 of height 11 from a core that has just entered this
// height in round 0 keeps the validator from voting in round 0.
//   - A retry that was queued before the new head sends one, unless
//     CancelStaleRetries is on.
//   - A round timer and F+1 ROUND-CHANGEs send one only when the core sees the
//     new head before the NewHead input (ResetHeightState prevents it there).
//     The runner changes the head of the core with this input, so they do not.
func TestVoteAfterEarlyRoundChange(t *testing.T) {
	for _, tt := range []struct {
		name   string
		option consensus.Improvement
		early  bool // sends the ROUND-CHANGE without the option
		enter  func(n *tnode, head *types.Header)
	}{
		{"queued retry", consensus.CancelStaleRetries, true, func(n *tnode, head *types.Header) {
			n.advance(2 * time.Second)
			n.clock.advance(n.clock.now + 2*time.Second)
			if !n.r.timers.pending() {
				n.t.Fatal("no queued retry")
			}
		}},
		{"round timer", consensus.ResetHeightState, false, func(n *tnode, head *types.Header) {
			n.chain.head = head
			n.advance(2 * time.Second)
		}},
		{"F+1 ROUND-CHANGEs", consensus.ResetHeightState, false, func(n *tnode, head *types.Header) {
			n.chain.head = head
			for i := range 2 {
				n.deliver(i, codec.CodeRoundChange, n.k.sign(n.t, i, &codec.Message{Code: codec.CodeRoundChange, View: view(10, 1)}, nil))
			}
		}},
	} {
		for _, on := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, option %t", tt.name, on), func(t *testing.T) {
				k := newKeys(t, 4)
				n := newTNode(t, k, 3)
				if on {
					n.opts.Improvements = n.opts.Improvements.With(tt.option)
				}
				n.boot()
				head := block(t, 10, 1, k.addrs[1], codec.BlockHash(n.chain.head)).Header
				tt.enter(n, head)
				if n.r.Vars().View.Cmp(view(10, 1)) != 0 {
					t.Fatal("not in round 1 of height 10")
				}
				n.importHead(head)
				n.refused = nil
				propose := func(round uint64, rcs []*codec.Message) *types.Block {
					i := slices.Index(k.addrs, n.r.Vars().Proposer)
					b := block(t, 11, byte(round), k.addrs[i], codec.BlockHash(head))
					n.deliver(i, codec.CodePreprepare, k.sign(t, i, &codec.Message{Code: codec.CodePreprepare, View: view(11, round), Proposal: b, RoundChanges: rcs}, nil))
					if v := n.r.Vars(); v.View.Cmp(view(11, round)) != 0 || v.State != consensus.Preprepared {
						t.Fatalf("the proposal of round %d is not accepted: view %s/%s, state %s", round, v.View.Sequence, v.View.Round, v.State)
					}
					return b
				}
				propose(0, nil)
				var want []uint64
				if tt.early && !on {
					want = []uint64{uint64(codec.CodePrepare)}
				}
				if !slices.Equal(n.refused, want) {
					t.Fatalf("refused %x in round 0, want %x", n.refused, want)
				}
				n.refused = nil
				n.advance(2 * time.Second)
				var rcs []*codec.Message
				for i := range 3 {
					m, err := codec.DecodeMessage(codec.CodeRoundChange, k.sign(t, i, &codec.Message{Code: codec.CodeRoundChange, View: view(11, 1)}, nil))
					if err != nil {
						t.Fatal(err)
					}
					rcs = append(rcs, m)
				}
				b := propose(1, rcs)
				for i := range 3 {
					n.deliver(i, codec.CodePrepare, k.vote(t, i, codec.CodePrepare, view(11, 1), b))
				}
				if v := n.r.Vars(); v.State != consensus.Prepared || len(n.refused) > 0 {
					t.Fatalf("state %s, refused %x in round 1", v.State, n.refused)
				}
			})
		}
	}
}
