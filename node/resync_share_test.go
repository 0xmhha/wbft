package node

import (
	"context"
	"testing"
	"time"

	"github.com/0xmhha/wbft/app"
	"github.com/0xmhha/wbft/internal/fsys"
)

// resyncSteps drives a validator with a limit of its synchronisation stops
// by hand: the test clock moves only with advance, and the
// test handles the states and the signals of the stall timer itself.
type resyncSteps struct {
	t     *testing.T
	n     *Node
	a     *testApp
	clock *preparedLifecycleClock
}

// startResyncSteps starts a validator with pause_on_resync after its first
// synchronisation.
func startResyncSteps(t *testing.T) *resyncSteps {
	t.Helper()
	s := newResyncSteps(t, "pause_on_resync")
	s.end(true)
	return s
}

// newResyncSteps starts a validator with option before its first
// synchronisation.
func newResyncSteps(t *testing.T, option string) *resyncSteps {
	t.Helper()
	key := testKey(0)
	cj, g := testGenesis(t, key)
	a, clock := newTestApp(cj, g), &preparedLifecycleClock{}
	n, err := New(Config{DataDir: "/data", Improvements: []string{option}},
		Deps{App: a, Authority: a, fs: fsys.NewMem(), key: key, clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	a.cons = n.Consensus()
	n.syncWake, n.resyncWake = nil, nil // the test calls the handlers
	if err := n.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stop(t, n) })
	return &resyncSteps{t: t, n: n, a: a, clock: clock}
}

// begin reports a synchronisation with a large gap and returns whether it
// paused the core.
func (s *resyncSteps) begin() bool {
	s.a.cons.OnSyncState(app.SyncState{Syncing: true, Gap: 64, GapKnown: true})
	s.n.handleSync()
	return !s.n.Runner().Running()
}

func (s *resyncSteps) end(success bool) {
	s.t.Helper()
	s.a.cons.OnSyncState(app.SyncState{Success: success})
	s.n.handleSync()
	if !s.n.Runner().Running() {
		s.t.Fatal("the core does not run after a synchronisation")
	}
}

// run lets the synchronisation go on for d and returns how long the core
// was stopped in that time.
func (s *resyncSteps) run(d time.Duration) (stopped time.Duration) {
	const step = defaultResyncPauseMaxStall / 10
	for ; d > 0; d -= step {
		if !s.n.Runner().Running() {
			stopped += step
		}
		s.clock.advance(step)
		s.n.syncMu.Lock()
		timer, _ := s.n.resyncStall.(*preparedLifecycleTimer)
		s.n.syncMu.Unlock()
		if timer == nil {
			continue
		}
		s.clock.mu.Lock()
		fired := timer.stopped
		s.clock.mu.Unlock()
		if fired {
			s.n.handleResyncStall()
		}
	}
	return stopped
}

// stored stores a block as the synchronisation does.
func (s *resyncSteps) stored() {
	s.a.cons.OnNewHead(app.NewHead{Header: addHead(s.t, s.a), Path: app.Synced})
}

// Synchronisations that end without success and without a stored block
// share the limit of a pause: one after the other cannot keep the core
// stopped for longer. After the limit none pauses the core, until one
// succeeded or stored a block.
func TestResyncPauseLimitIsShared(t *testing.T) {
	const limit = defaultResyncPauseMaxStall
	for _, renew := range []string{"success", "stored block"} {
		t.Run(renew, func(t *testing.T) {
			s := startResyncSteps(t)
			var stopped time.Duration
			for range 10 {
				s.begin()
				stopped += s.run(limit * 2 / 5)
				s.end(false)
			}
			if stopped != limit {
				t.Fatalf("ten synchronisations without result stopped the core for %s, the limit is %s", stopped, limit)
			}
			if renew == "stored block" {
				if s.begin() {
					t.Fatal("paused after the limit")
				}
				s.stored()
			}
			s.end(renew == "success")
			if !s.begin() {
				t.Fatalf("no pause after a %s", renew)
			}
			if stopped = s.run(2 * limit); stopped != limit {
				t.Fatalf("the pause after a %s took %s, the limit is %s", renew, stopped, limit)
			}
		})
	}
}

// Synchronisations that fail at once stop the core only a limited number of
// times: every stop starts the round timer again, so a longer round would
// never end while they repeat. Before the first success and after it.
func TestShortFailedSyncsStopTheCoreRarely(t *testing.T) {
	for _, option := range []string{"limit_first_sync_stop", "pause_on_resync"} {
		t.Run(option, func(t *testing.T) {
			s := newResyncSteps(t, option)
			if option == "pause_on_resync" {
				s.end(true)
			}
			stops := 0
			for range 100 {
				if s.begin() {
					stops++
				}
				s.clock.advance(time.Millisecond)
				s.end(false)
				s.clock.advance(10 * time.Second)
			}
			if stops != maxFailedStops {
				t.Errorf("100 synchronisations that failed at once stopped the core %d times, want %d", stops, maxFailedStops)
			}
			// A success renews the limit.
			s.end(true)
			if paused := s.begin(); paused != (option == "pause_on_resync") {
				t.Errorf("stopped after a success: %v", paused)
			}
		})
	}
}

// A synchronisation that stored a block and then ended without success
// leaves the whole limit to the next one.
func TestResyncPauseLimitIsRenewedByProgress(t *testing.T) {
	const limit = defaultResyncPauseMaxStall
	s := startResyncSteps(t)
	for range 5 {
		if !s.begin() {
			t.Fatal("no pause")
		}
		if stopped := s.run(limit * 4 / 5); stopped != limit*4/5 {
			t.Fatalf("the pause ended after %s, the limit is %s", stopped, limit)
		}
		s.stored()
		s.end(false)
	}
}

// A signal of the stall timer of an earlier pause that the node handles
// during a later pause does not end that pause: its own limit does.
func TestResyncPauseIgnoresEarlierSignal(t *testing.T) {
	const limit = defaultResyncPauseMaxStall
	s := startResyncSteps(t)
	if !s.begin() {
		t.Fatal("no pause")
	}
	// The limit passes, and the synchronisation ends before the node
	// handled the signal.
	s.clock.advance(limit)
	s.end(true)
	if !s.begin() {
		t.Fatal("no later pause")
	}
	s.n.handleResyncStall()
	if s.n.Runner().Running() {
		t.Error("the signal of the earlier pause ended the later one")
	}
	if stopped := s.run(2 * limit); stopped != limit {
		t.Errorf("the later pause took %s, the limit is %s", stopped, limit)
	}
	if s.begin() {
		t.Error("the same limit was used twice")
	}
}

// A failed synchronisation that used up the limit leaves nothing for the
// next one, also before the first success: it does not stop the core just to
// start it again at once.
func TestUsedLimitStopsNoCore(t *testing.T) {
	const limit = defaultResyncPauseMaxStall
	s := newResyncSteps(t, "limit_first_sync_stop")
	if !s.begin() {
		t.Fatal("the first synchronisation did not stop the core")
	}
	// The limit passes, and the synchronisation ends before the node
	// handled the signal.
	s.clock.advance(limit)
	s.end(false)
	if s.begin() {
		t.Error("a synchronisation stopped the core after the limit was used")
	}
}

// A rewind of the head is not progress of the synchronisation, whether or not
// the block it leads to was reported to the node.
func TestRewindIsNoSyncProgress(t *testing.T) {
	const limit = defaultResyncPauseMaxStall
	s := startResyncSteps(t)
	for range 3 {
		addHead(t, s.a) // stored before the node followed the chain
	}
	if !s.begin() {
		t.Fatal("no pause")
	}
	s.a.mu.Lock()
	parent := s.a.byHash[s.a.head.Header.ParentHash]
	s.a.head = parent
	s.a.mu.Unlock()
	if stopped := s.run(3 * limit); stopped != limit {
		t.Errorf("the pause took %s after a rewind, the limit is %s", stopped, limit)
	}
}

// A node that stops during a pause stops the stall timer too: no timer of a
// closed node is left running.
func TestCloseStopsTheStallTimer(t *testing.T) {
	s := startResyncSteps(t)
	if !s.begin() {
		t.Fatal("no pause")
	}
	timer := s.n.resyncStall.(*preparedLifecycleTimer)
	if err := s.n.Stop(); err != nil {
		t.Fatal(err)
	}
	s.clock.mu.Lock()
	defer s.clock.mu.Unlock()
	if !timer.stopped {
		t.Error("the stall timer runs on after the node stopped")
	}
}
