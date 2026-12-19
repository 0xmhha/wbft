package runner

import (
	"context"
	"testing"
	"time"

	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/consensus"
	"github.com/0xmhha/wbft/observe/event"
	"github.com/0xmhha/wbft/types"
)

// buildsFor returns the build requests of the application for view v.
func buildsFor(a *fakeApp, v types.View) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	count := 0
	for _, b := range a.builds {
		if b.Height.Cmp(v.Sequence) == 0 && b.Round.Cmp(v.Round) == 0 {
			count++
		}
	}
	return count
}

// preprepares returns the PRE-PREPAREs of view v that the node sent; the
// node also relays the PRE-PREPAREs of other proposers.
func preprepares(t *testing.T, n *tnode, v types.View) []*codec.Message {
	t.Helper()
	var out []*codec.Message
	for _, p := range n.net.own(codec.CodePreprepare) {
		m, err := codec.DecodeMessage(codec.CodePreprepare, p)
		if err != nil {
			t.Fatal(err)
		}
		if m.View.Cmp(v) == 0 {
			out = append(out, m)
		}
	}
	return out
}

// TestReplayRequestsBuildOfCurrentView: a proposer that restarts in round 0
// of a height before it received its block replays the log of that height
// and asks the builder for the block of the current view again. The replay
// discards the RequestBuild of the replayed round start; without a new one
// the builder never builds and the proposal waits for the round timeout.
func TestReplayRequestsBuildOfCurrentView(t *testing.T) {
	k := newKeys(t, 4)
	// Validator 0 is the proposer of (10, 0).
	n := newTNode(t, k, 0)
	n.boot()
	if got := buildsFor(n.app, view(10, 0)); got != 1 {
		t.Fatalf("build requests for (10, 0) after the first start: %d", got)
	}
	// An honest late COMMIT of the previous height is logged after the run
	// start, so the restart has an input of height 10 to replay.
	prev := block(t, 9, 0, k.addrs[3], types.Hash{})
	if codec.BlockHash(prev.Header) != codec.BlockHash(n.chain.head) {
		t.Fatal("head block differs")
	}
	n.deliver(2, codec.CodeCommit, k.vote(t, 2, codec.CodeCommit, view(9, 0), prev))
	if err := n.log.Sync(); err != nil {
		t.Fatal(err)
	}
	n.crash()
	n.boot()
	if info := n.r.LastReplay(); !info.Replayed || info.Stopped != "" || info.Records == 0 {
		t.Fatalf("replay %+v", info)
	}
	if v := n.r.Vars(); v == nil || v.View.Cmp(view(10, 0)) != 0 || v.State != consensus.AcceptRequest || v.PendingRequest != nil {
		t.Fatalf("replayed state %+v", v)
	}
	if got := buildsFor(n.app, view(10, 0)); got != 2 {
		t.Fatalf("build requests for (10, 0) after the replay: %d, want 2", got)
	}
	// The request is not an output of a replayed step: it has no step and
	// is stamped after the engine start, not at the moment of an earlier
	// step.
	n.events.mu.Lock()
	defer n.events.mu.Unlock()
	start, builds := -1, 0
	for i, rec := range n.events.recs {
		switch rec.Kind {
		case event.EngineStart:
			start = i
		case event.BuildRequest:
			builds++
			at := n.events.stamps[i]
			if start < 0 || at.Step != nil || at.Mono < n.events.stamps[start].Mono || at.Wall.Before(n.events.stamps[start].Wall) {
				t.Fatalf("BUILD_REQUEST stamped %+v, ENGINE_START at index %d", at, start)
			}
		}
	}
	if builds != 1 {
		t.Fatalf("BUILD_REQUEST events of the replayed run: %d", builds)
	}
}

// TestReplayDoesNotRebuildAfterRequest: a proposer that already took its
// block for the current view does not ask the builder again after the
// replay, so it cannot propose a second block in round 0. Its own
// PRE-PREPARE is deferred as a future block, so the core stays in
// AcceptRequest with the pending request.
func TestReplayDoesNotRebuildAfterRequest(t *testing.T) {
	k := newKeys(t, 4)
	n := newTNode(t, k, 0)
	n.boot()
	a := block(t, 10, 1, k.addrs[0], codec.BlockHash(n.chain.head))
	n.chain.future[codec.BlockHash(a.Header)] = time.Hour
	n.r.Submit(a)
	n.r.Pump()
	if len(n.net.own(codec.CodePreprepare)) != 1 {
		t.Fatal("no PRE-PREPARE sent")
	}
	n.crash()
	n.net.sent = nil
	n.boot()
	if info := n.r.LastReplay(); !info.Replayed || info.Stopped != "" || info.Records == 0 {
		t.Fatalf("replay %+v", info)
	}
	v := n.r.Vars()
	if v == nil || v.State != consensus.AcceptRequest || v.PendingRequest == nil || *v.PendingRequest != codec.BlockHash(a.Header) {
		t.Fatalf("replayed state %+v", v)
	}
	if got := buildsFor(n.app, view(10, 0)); got != 1 {
		t.Fatalf("build requests for (10, 0) after the replay: %d, want 1", got)
	}
	if len(n.events.kinds(event.BuildRequest)) != 0 || len(n.net.own(codec.CodePreprepare)) != 0 {
		t.Fatal("the replayed run asked for another block or proposed again")
	}
}

// restoredBuildStamps checks the BUILD_REQUEST events written after the last
// ENGINE_START: each has no step and is stamped at or after the engine start.
// It returns their number.
func restoredBuildStamps(t *testing.T, l *eventLog) int {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	start := -1
	for i, rec := range l.recs {
		if rec.Kind == event.EngineStart {
			start = i
		}
	}
	if start < 0 {
		t.Fatal("no ENGINE_START")
	}
	builds := 0
	for i := start + 1; i < len(l.recs); i++ {
		if l.recs[i].Kind != event.BuildRequest {
			continue
		}
		builds++
		at, began := l.stamps[i], l.stamps[start]
		if at.Step != nil || at.Mono < began.Mono || at.Wall.Before(began.Wall) {
			t.Errorf("BUILD_REQUEST stamped %+v (with step: %v), ENGINE_START at %+v", at, at.Step != nil, began)
		}
	}
	return builds
}

// TestValidatorHistoryRestoredBuildStamp: under the validator history
// profile, a restart that replays the log of the current height asks the
// builder again for the block of the current view. The request is not an
// output of a replayed step, so its event has no step and is stamped at the
// current time: after the ENGINE_START of the new run, not at the zero
// moment of a new runner or at the moment the previous run stopped.
func TestValidatorHistoryRestoredBuildStamp(t *testing.T) {
	k := newKeys(t, 4)
	n := newTNode(t, k, 0)
	n.opts.Improvements = n.opts.Improvements.With(consensus.DeferValidatorStart)
	n.boot()
	t.Cleanup(func() { closeValidatorHistoryNode(t, n) })
	if got := buildsFor(n.app, view(10, 0)); got != 1 {
		t.Fatalf("build requests for (10, 0) after the first start: %d", got)
	}
	// A process restart: a new runner replays the log.
	closeValidatorHistoryNode(t, n)
	n.clock.advance(n.clock.now + time.Second)
	n.boot()
	if info := n.r.LastReplay(); !info.Replayed {
		t.Fatalf("replay %+v", info)
	}
	if got := buildsFor(n.app, view(10, 0)); got != 2 {
		t.Fatalf("build requests for (10, 0) after the restart: %d, want 2", got)
	}
	if got := restoredBuildStamps(t, n.events); got != 1 {
		t.Fatalf("BUILD_REQUEST events of the restarted run: %d", got)
	}
	// An engine restart of the same runner replays the log again.
	if err := n.r.Stop(); err != nil {
		t.Fatal(err)
	}
	n.clock.advance(n.clock.now + time.Second)
	if err := n.r.Start(context.Background(), n.chain.head.Number.AddUint64(1)); err != nil {
		t.Fatal(err)
	}
	n.r.Pump()
	if info := n.r.LastReplay(); !info.Replayed {
		t.Fatalf("replay %+v", info)
	}
	if got := buildsFor(n.app, view(10, 0)); got != 3 {
		t.Fatalf("build requests for (10, 0) after the engine restart: %d, want 3", got)
	}
	if got := restoredBuildStamps(t, n.events); got != 1 {
		t.Fatalf("BUILD_REQUEST events of the restarted engine: %d", got)
	}
}

// TestReplayRequestsBuildAfterEarlierPreprepare: the proposer of round 1
// that accepted the PRE-PREPARE of round 0 without a lock, moved to round 1
// on the round timeout and restarted before its block arrived asks the
// builder again for the block of round 1. The round state keeps the
// PRE-PREPARE of round 0, but that is not a proposal of round 1: without the
// block the proposer has nothing to propose when the round changes reach a
// quorum.
func TestReplayRequestsBuildAfterEarlierPreprepare(t *testing.T) {
	for _, tc := range []struct {
		name  string
		flags consensus.ImprovementSet
	}{
		{"default", 0},
		{"deferred validator start", consensus.ImprovementSet(0).With(consensus.DeferValidatorStart)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k := newKeys(t, 4)
			// Validator 1 is the proposer of (10, 1), validator 0 of (10, 0).
			n := newTNode(t, k, 1)
			n.opts.Improvements = n.opts.Improvements | tc.flags
			n.boot()
			b0 := block(t, 10, 0, k.addrs[0], codec.BlockHash(n.chain.head))
			n.deliver(0, codec.CodePreprepare, k.preprepare(t, 0, view(10, 0), b0))
			if v := n.r.Vars(); v == nil || v.State != consensus.Preprepared {
				t.Fatalf("PRE-PREPARE of round 0 not accepted: %+v", v)
			}
			n.advance(3 * time.Second)
			check := func(when string) {
				t.Helper()
				v := n.r.Vars()
				if v == nil || v.View.Cmp(view(10, 1)) != 0 || v.State != consensus.AcceptRequest || v.Preprepare == nil ||
					!v.Preprepare.Round.IsZero() || v.PendingRequest != nil || v.LockedBlock != nil || !v.PreprepareSent.IsZero() {
					t.Fatalf("state %s: %+v", when, v)
				}
			}
			check("after the round timeout")
			if got := buildsFor(n.app, view(10, 1)); got != 1 {
				t.Fatalf("build requests for (10, 1) after the round change: %d", got)
			}
			n.crash()
			n.net.sent = nil
			n.boot()
			if info := n.r.LastReplay(); !info.Replayed || info.Stopped != "" || info.Records == 0 {
				t.Fatalf("replay %+v", info)
			}
			check("after the replay")
			if got := buildsFor(n.app, view(10, 1)); got != 2 {
				t.Fatalf("build requests for (10, 1) after the replay: %d, want 2", got)
			}
			// The builder answers and the round changes of round 1 reach a
			// quorum with the node's own: it proposes its block.
			b1 := block(t, 10, 1, k.addrs[1], codec.BlockHash(n.chain.head))
			n.r.Submit(b1)
			n.r.Pump()
			for _, i := range []int{0, 2} {
				n.deliver(i, codec.CodeRoundChange, k.sign(t, i, &codec.Message{Code: codec.CodeRoundChange, View: view(10, 1)}, nil))
			}
			sent := preprepares(t, n, view(10, 1))
			if len(sent) != 1 || codec.BlockHash(sent[0].Proposal.Header) != codec.BlockHash(b1.Header) {
				t.Fatalf("PRE-PREPAREs of (10, 1) sent after the replay: %d", len(sent))
			}
		})
	}
}

// TestReplayDoesNotRebuildAfterRoundProposal: the proposer of round 1 that
// keeps the PRE-PREPARE of round 0 and already proposed in round 1 is not
// asked for another block after the replay, so it cannot propose a second
// block in round 1. Its own PRE-PREPARE is deferred as a future block, so
// the core stays in AcceptRequest without a pending request.
func TestReplayDoesNotRebuildAfterRoundProposal(t *testing.T) {
	for _, tc := range []struct {
		name  string
		flags consensus.ImprovementSet
	}{
		{"default", 0},
		{"deferred validator start", consensus.ImprovementSet(0).With(consensus.DeferValidatorStart)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k := newKeys(t, 4)
			n := newTNode(t, k, 1)
			n.opts.Improvements = n.opts.Improvements | tc.flags
			n.boot()
			b0 := block(t, 10, 0, k.addrs[0], codec.BlockHash(n.chain.head))
			n.deliver(0, codec.CodePreprepare, k.preprepare(t, 0, view(10, 0), b0))
			n.advance(3 * time.Second)
			// The round changes of the peers carry a prepared certificate of
			// the block of round 0, which the proposer of round 1 proposes
			// again; the chain holds that block as a future block now.
			n.chain.future[codec.BlockHash(b0.Header)] = time.Hour
			var prepares []*codec.Message
			for _, i := range []int{0, 2, 3} {
				m, err := codec.DecodeMessage(codec.CodePrepare, k.vote(t, i, codec.CodePrepare, view(10, 0), b0))
				if err != nil {
					t.Fatal(err)
				}
				prepares = append(prepares, m)
			}
			round := types.Round{}
			for _, i := range []int{0, 2} {
				m := &codec.Message{Code: codec.CodeRoundChange, View: view(10, 1), PreparedRound: &round, PreparedBlock: b0, PreparedDigest: codec.BlockHash(b0.Header), Prepares: prepares}
				n.deliver(i, codec.CodeRoundChange, k.sign(t, i, m, nil))
			}
			if sent := preprepares(t, n, view(10, 1)); len(sent) != 1 || codec.BlockHash(sent[0].Proposal.Header) != codec.BlockHash(b0.Header) {
				t.Fatalf("PRE-PREPAREs of (10, 1) sent: %d", len(sent))
			}
			check := func(when string) {
				t.Helper()
				v := n.r.Vars()
				if v == nil || v.View.Cmp(view(10, 1)) != 0 || v.State != consensus.AcceptRequest || v.Preprepare == nil ||
					!v.Preprepare.Round.IsZero() || v.PendingRequest != nil || v.LockedBlock != nil || v.PreprepareSent.Cmp(v.View.Round) != 0 {
					t.Fatalf("state %s: %+v", when, v)
				}
			}
			check("after the proposal")
			n.crash()
			n.net.sent = nil
			n.boot()
			if info := n.r.LastReplay(); !info.Replayed || info.Stopped != "" || info.Records == 0 {
				t.Fatalf("replay %+v", info)
			}
			check("after the replay")
			if got := buildsFor(n.app, view(10, 1)); got != 1 {
				t.Fatalf("build requests for (10, 1) after the replay: %d, want 1", got)
			}
			if len(n.events.kinds(event.BuildRequest)) != 0 || len(preprepares(t, n, view(10, 1))) != 0 {
				t.Fatal("the replayed run asked for another block or proposed again")
			}
		})
	}
}

// TestRoundChangeDomainReplayRequestsBuildOfCurrentView: under the
// round-change domain profile without the deferred validator start, a
// proposer that restarts in round 0 before it received its block replays
// the log of the height and asks the builder again for the block of the
// current view, as under the other profiles.
func TestRoundChangeDomainReplayRequestsBuildOfCurrentView(t *testing.T) {
	k := newKeys(t, 4)
	// Validator 0 is the proposer of (10, 0).
	n := newTNode(t, k, 0)
	config, err := types.ParseChainConfig([]byte(`{"chainId":7,"anzeon":{"wbft":{"requestTimeoutSeconds":2,"blockPeriodSeconds":1,"epochLength":1099511627776,"proposerPolicy":0}},"wbftRules":{"consensusRules":{"roundChangeDomain":10}}}`))
	if err != nil {
		t.Fatal(err)
	}
	domain, err := types.DomainForConfig(config, types.Hash{1})
	if err != nil || domain == nil {
		t.Fatal("no round-change domain", err)
	}
	n.opts.Config, n.opts.RoundChangeDomain = config, domain
	n.noJournal = true
	n.boot()
	t.Cleanup(func() { closeValidatorHistoryNode(t, n) })
	if got := buildsFor(n.app, view(10, 0)); got != 1 {
		t.Fatalf("build requests for (10, 0) after the first start: %d", got)
	}
	closeValidatorHistoryNode(t, n)
	n.clock.advance(n.clock.now + time.Second)
	n.boot()
	if info := n.r.LastReplay(); !info.Replayed {
		t.Fatalf("replay %+v", info)
	}
	if v := n.r.Vars(); v == nil || v.View.Cmp(view(10, 0)) != 0 || v.State != consensus.AcceptRequest || v.PendingRequest != nil {
		t.Fatalf("replayed state %+v", v)
	}
	if got := buildsFor(n.app, view(10, 0)); got != 2 {
		t.Fatalf("build requests for (10, 0) after the restart: %d, want 2", got)
	}
	if got := restoredBuildStamps(t, n.events); got != 1 {
		t.Fatalf("BUILD_REQUEST events of the restarted run: %d", got)
	}
}
