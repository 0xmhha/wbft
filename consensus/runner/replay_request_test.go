package runner

import (
	"fmt"
	"testing"
	"time"

	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/consensus"
	"github.com/0xmhha/wbft/types"
)

// restartRunner stops the runner of n and starts a new one on its log, which
// it must replay completely.
func restartRunner(t *testing.T, n *tnode) {
	t.Helper()
	closeValidatorHistoryNode(t, n)
	n.net.sent = nil
	n.clock.advance(n.clock.now + 10*time.Millisecond)
	n.boot()
	if info := n.r.LastReplay(); !info.Replayed || info.Stopped != "" || info.Records == 0 {
		t.Fatalf("replay %+v", info)
	}
}

// submit gives the block of the builder to n.
func submit(n *tnode, b *types.Block) {
	n.r.Submit(b)
	n.r.Pump()
}

// changeRound delivers ROUND-CHANGEs of peers for (10, round) without a
// prepared certificate.
func changeRound(t *testing.T, n *tnode, round uint64, peers ...int) {
	t.Helper()
	for _, i := range peers {
		n.deliver(i, codec.CodeRoundChange, n.k.sign(t, i, &codec.Message{Code: codec.CodeRoundChange, View: view(10, round)}, nil))
	}
}

// wantPending fails unless n waits for a proposal in (10, round) and holds b
// as its request.
func wantPending(t *testing.T, n *tnode, round uint64, b *types.Block) {
	t.Helper()
	v := n.r.Vars()
	if v == nil || v.View.Cmp(view(10, round)) != 0 || v.State != consensus.AcceptRequest || v.PendingRequest == nil || *v.PendingRequest != codec.BlockHash(b.Header) {
		t.Fatalf("state %+v, want round %d with the request %x", v, round, codec.BlockHash(b.Header))
	}
}

// wantProposal fails unless n sent exactly one PRE-PREPARE in (10, round),
// with block b.
func wantProposal(t *testing.T, n *tnode, round uint64, b *types.Block) {
	t.Helper()
	sent := preprepares(t, n, view(10, round))
	if len(sent) != 1 || codec.BlockHash(sent[0].Proposal.Header) != codec.BlockHash(b.Header) {
		t.Fatalf("PRE-PREPAREs of (10, %d): %d, want one with the block %x", round, len(sent), codec.BlockHash(b.Header))
	}
}

// TestReplayReplacesUncheckedRequest: every validator builds a block in every
// round. One that restarts gets its block of the current round back from the
// log, and when the others are first in the next round, it proposes that
// block there before a new one is built. A run without VerifyMergedPrevSeals
// did not check the previous seals of that block, so a run with the option
// asks the builder again and proposes the new block. The profiles that keep a
// validator history refuse a log that was written with other options, so they
// cannot restore such a block.
func TestReplayReplacesUncheckedRequest(t *testing.T) {
	for round := range uint64(2) {
		for _, verify := range []bool{false, true} {
			t.Run(fmt.Sprintf("round %d verify %v", round, verify), func(t *testing.T) {
				k := newKeys(t, 4)
				self := int(round) + 1 // the proposer of the next round
				n := newTNode(t, k, self)
				n.boot()
				t.Cleanup(func() { closeValidatorHistoryNode(t, n) })
				if round > 0 {
					n.advance(3 * time.Second)
				}
				parent := codec.BlockHash(n.chain.head)
				old, rebuilt := block(t, 10, 1, k.addrs[self], parent), block(t, 10, 2, k.addrs[self], parent)
				submit(n, old)
				if verify {
					n.opts.Improvements = n.opts.Improvements.With(consensus.VerifyMergedPrevSeals)
				}
				restartRunner(t, n)
				wantPending(t, n, round, old)
				want, proposal := 1, old
				if verify {
					want, proposal = 2, rebuilt
				}
				if got := buildsFor(n.app, view(10, round)); got != want {
					t.Fatalf("build requests for (10, %d) after the restart: %d, want %d", round, got, want)
				}
				if verify {
					if got := restoredBuildStamps(t, n.events); got != 1 {
						t.Fatalf("BUILD_REQUEST events of the restarted run: %d", got)
					}
					submit(n, rebuilt)
				}
				wantPending(t, n, round, proposal)
				// F+1 round changes take the validator into the next round,
				// where they are a quorum with its own.
				changeRound(t, n, round+1, (self+1)%4, (self+2)%4)
				wantProposal(t, n, round+1, proposal)
				// The log with the second request replays as well.
				restartRunner(t, n)
				if v := n.r.Vars(); v == nil || v.View.Cmp(view(10, round+1)) != 0 {
					t.Fatalf("state after the second restart: %+v", v)
				}
				if len(preprepares(t, n, view(10, round+1))) != 0 {
					t.Fatal("the second restart proposed again")
				}
			})
		}
	}
}

// TestReplayRequestAndRoundChangeQuorum: the proposer of round 1 restarts
// before the round changes of the others are a quorum. The new block replaces
// the restored one when it comes first. When the quorum comes first, the core
// proposes the block that it holds, and the new block does not lead to a
// second proposal in that round.
func TestReplayRequestAndRoundChangeQuorum(t *testing.T) {
	verify := consensus.ImprovementSet(0).With(consensus.VerifyMergedPrevSeals)
	for _, tc := range []struct {
		name  string
		flags consensus.ImprovementSet
	}{
		{"verify", verify},
		{"verify and resume", verify.With(consensus.ResumeRoundProposals)},
		{"verify and validate", verify.With(consensus.ValidateRoundProposals)},
		{"all", verify.With(consensus.ResumeRoundProposals).With(consensus.ValidateRoundProposals)},
	} {
		for _, blockFirst := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s block first %v", tc.name, blockFirst), func(t *testing.T) {
				k := newKeys(t, 4)
				n := newTNode(t, k, 1)
				n.boot()
				t.Cleanup(func() { closeValidatorHistoryNode(t, n) })
				n.advance(3 * time.Second)
				parent := codec.BlockHash(n.chain.head)
				old, rebuilt := block(t, 10, 1, k.addrs[1], parent), block(t, 10, 2, k.addrs[1], parent)
				submit(n, old)
				changeRound(t, n, 1, 2)
				n.opts.Improvements = n.opts.Improvements | tc.flags
				restartRunner(t, n)
				wantPending(t, n, 1, old)
				if got := buildsFor(n.app, view(10, 1)); got != 2 {
					t.Fatalf("build requests for (10, 1) after the restart: %d, want 2", got)
				}
				if blockFirst {
					submit(n, rebuilt)
					if len(preprepares(t, n, view(10, 1))) != 0 {
						t.Fatal("a proposal without a quorum of round changes")
					}
					changeRound(t, n, 1, 3)
					wantProposal(t, n, 1, rebuilt)
					return
				}
				changeRound(t, n, 1, 3)
				wantProposal(t, n, 1, old)
				submit(n, rebuilt)
				wantProposal(t, n, 1, old)
			})
		}
	}
}

// TestReplayKeepsProposedAndPreparedBlock: with VerifyMergedPrevSeals the
// builder is not asked again for a block that the validator has proposed in
// the current round, nor when it holds a prepared block: the validators that
// sent PREPARE have checked that one.
func TestReplayKeepsProposedAndPreparedBlock(t *testing.T) {
	for _, tc := range []struct {
		name  string
		self  int
		round uint64
		setup func(t *testing.T, n *tnode, own *types.Block)
	}{
		// The own PRE-PREPARE waits as a block of the future, so the core
		// stays in AcceptRequest with its request.
		{"proposed in round 0", 0, 0, func(t *testing.T, n *tnode, own *types.Block) {
			n.chain.future[codec.BlockHash(own.Header)] = time.Hour
			submit(n, own)
			wantProposal(t, n, 0, own)
		}},
		{"proposed in round 1", 1, 1, func(t *testing.T, n *tnode, own *types.Block) {
			n.chain.future[codec.BlockHash(own.Header)] = time.Hour
			n.advance(3 * time.Second)
			submit(n, own)
			changeRound(t, n, 1, 2, 3)
			wantProposal(t, n, 1, own)
		}},
		{"prepared in round 0", 2, 1, func(t *testing.T, n *tnode, own *types.Block) {
			b := block(t, 10, 3, n.k.addrs[0], codec.BlockHash(n.chain.head))
			submit(n, own)
			n.deliver(0, codec.CodePreprepare, n.k.preprepare(t, 0, view(10, 0), b))
			for _, i := range []int{0, 1} {
				n.deliver(i, codec.CodePrepare, n.k.vote(t, i, codec.CodePrepare, view(10, 0), b))
			}
			n.advance(3 * time.Second)
			if v := n.r.Vars(); v == nil || v.LockedBlock == nil || *v.LockedBlock != codec.BlockHash(b.Header) {
				t.Fatalf("no prepared block: %+v", v)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k := newKeys(t, 4)
			n := newTNode(t, k, tc.self)
			n.opts.Improvements = n.opts.Improvements.With(consensus.VerifyMergedPrevSeals)
			n.boot()
			t.Cleanup(func() { closeValidatorHistoryNode(t, n) })
			own := block(t, 10, 1, k.addrs[tc.self], codec.BlockHash(n.chain.head))
			tc.setup(t, n, own)
			before := len(n.app.builds)
			restartRunner(t, n)
			wantPending(t, n, tc.round, own)
			if got := len(n.app.builds); got != before {
				t.Fatalf("the restarted run asked for %d blocks", got-before)
			}
			if len(preprepares(t, n, view(10, tc.round))) != 0 {
				t.Fatal("the restarted run proposed again")
			}
		})
	}
}
