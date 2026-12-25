package runner

import (
	"slices"
	"testing"
	"time"

	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/consensus"
	"github.com/0xmhha/wbft/types"
)

// A retry expiry that was queued before a new head still sends a ROUND-CHANGE
// for its round at the new height, unless the core cancels stale retries. The
// signer then holds a ROUND-CHANGE for round 1 while the core is in round 0:
// the validator does not vote in round 0, and votes from round 1 on.
func TestVoteBelowStaleRoundChange(t *testing.T) {
	for _, cancel := range []bool{false, true} {
		k := newKeys(t, 4)
		n := newTNode(t, k, 3)
		if cancel {
			n.opts.Improvements = n.opts.Improvements.With(consensus.CancelStaleRetries)
		}
		n.boot()
		n.advance(2 * time.Second)
		n.clock.advance(n.clock.now + 2*time.Second)
		if n.r.Vars().View.Cmp(view(10, 1)) != 0 || !n.r.timers.pending() {
			t.Fatal("no queued retry of round 1")
		}
		head := block(t, 10, 1, k.addrs[1], codec.BlockHash(n.chain.head))
		n.importHead(head.Header)
		n.refused = nil
		propose := func(round uint64, rcs []*codec.Message) *types.Block {
			i := slices.Index(k.addrs, n.r.Vars().Proposer)
			b := block(t, 11, byte(round), k.addrs[i], codec.BlockHash(head.Header))
			n.deliver(i, codec.CodePreprepare, k.sign(t, i, &codec.Message{Code: codec.CodePreprepare, View: view(11, round), Proposal: b, RoundChanges: rcs}, nil))
			if v := n.r.Vars(); v.View.Cmp(view(11, round)) != 0 || v.State != consensus.Preprepared {
				t.Fatalf("the proposal of round %d is not accepted: round %s, state %s", round, v.View.Round, v.State)
			}
			return b
		}
		propose(0, nil)
		if refused := slices.Equal(n.refused, []uint64{uint64(codec.CodePrepare)}); refused == cancel || cancel && len(n.refused) > 0 {
			t.Fatalf("stale retries cancelled %t: refused %x in round 0", cancel, n.refused)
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
			t.Fatalf("stale retries cancelled %t: state %s, refused %x in round 1", cancel, v.State, n.refused)
		}
	}
}
