package node

import (
	"context"
	"testing"

	"github.com/0xmhha/wbft/app"
	"github.com/0xmhha/wbft/internal/fsys"
)

// refusedStart starts a validator that handles the states of the
// synchronisation only when the test calls handle, lets the first
// synchronisation stop its core, and then has every attempt of the start at
// its end refused: the head moves after each read. next arrives before the
// node handled the end (superseded) or right after it.
func refusedStart(t *testing.T, end, next app.SyncState, superseded bool, improvements ...string) (*Node, *preparedLifecycleClock, func()) {
	t.Helper()
	key := testKey(0)
	cj, g := testGenesis(t, key)
	a, clock := &movingHeadApp{testApp: newTestApp(cj, g), t: t, moves: 1 << 20}, &preparedLifecycleClock{}
	n, err := New(Config{DataDir: "/data", Improvements: improvements}, Deps{App: a, Authority: a, fs: fsys.NewMem(), key: key, clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	a.cons = n.Consensus()
	n.resyncWake = nil
	n.syncWake = nil // the test handles the states
	if err := n.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stop(t, n) })
	a.cons.OnSyncState(app.SyncState{Syncing: true})
	n.handleSync()
	if n.Runner().Running() {
		t.Fatal("the first synchronisation did not stop the core")
	}
	a.cons.OnSyncState(end)
	if superseded {
		a.cons.OnSyncState(next)
	}
	a.reads.Store(1 << 20) // the head moves from now on
	n.handleSync()
	if n.Runner().Running() {
		t.Fatal("the core started while the head moved")
	}
	a.reads.Store(0) // the head rests
	if !superseded {
		a.cons.OnSyncState(next)
	}
	// What the wake after a refused start and the one of next do.
	return n, clock, func() { n.handleSync(); n.handleSync() }
}

// A start after a success that was refused at every attempt is not lost when
// the next synchronisation begins: that one does not stop the core, so the
// core must run during it. This is the default behavior.
func TestRefusedStartOutlivesTheNextSync(t *testing.T) {
	for _, superseded := range []bool{true, false} {
		n, _, handle := refusedStart(t, app.SyncState{Success: true}, app.SyncState{Syncing: true}, superseded)
		handle()
		if !n.Runner().Running() {
			t.Errorf("superseded %v: the core stays stopped during a synchronisation after the first success", superseded)
		}
	}
}

// With the limits of the synchronisation stops, the next synchronisation can
// stop the core, but not for longer than the limit, also when the start
// before it was refused.
func TestRefusedStartKeepsTheLimitOfTheNextStop(t *testing.T) {
	for _, c := range []struct {
		option    string
		end, next app.SyncState
	}{
		{"limit_first_sync_stop", app.SyncState{}, app.SyncState{Syncing: true}},
		{"pause_on_resync", app.SyncState{Success: true}, app.SyncState{Syncing: true, Gap: 64, GapKnown: true}},
	} {
		for _, superseded := range []bool{true, false} {
			n, clock, handle := refusedStart(t, c.end, c.next, superseded, c.option)
			handle()
			clock.advance(defaultResyncPauseMaxStall)
			n.handleResyncStall()
			if !n.Runner().Running() {
				t.Errorf("%s, superseded %v: the core stays stopped after the limit", c.option, superseded)
			}
		}
	}
}

// Without a limit, the next synchronisation before the first success keeps
// the core stopped as before: a failed end is not handled again.
func TestRefusedStartBeforeTheFirstSuccess(t *testing.T) {
	n, _, handle := refusedStart(t, app.SyncState{}, app.SyncState{Syncing: true}, false)
	before := n.syncOperations
	handle()
	if n.Runner().Running() {
		t.Error("the core runs during a synchronisation before the first success")
	}
	if got := n.syncOperations - before; got != 2 {
		t.Errorf("two handlings of the latest state made %d records", got)
	}
}
