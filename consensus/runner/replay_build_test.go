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
