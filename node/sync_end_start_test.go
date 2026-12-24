package node

import (
	"context"
	"testing"
	"time"

	"github.com/0xmhha/wbft/app"
	"github.com/0xmhha/wbft/internal/fsys"
)

// startStoppedNode starts a validator with the default behavior whose first
// synchronisation stopped the core, and whose head moves after moves of its
// reads.
func startStoppedNode(t *testing.T, moves int32) (*Node, *movingHeadApp, fsys.FS, uint64) {
	t.Helper()
	key := testKey(0)
	cj, g := testGenesis(t, key)
	a, fs := &movingHeadApp{testApp: newTestApp(cj, g), t: t, moves: moves}, fsys.NewMem()
	n, err := New(Config{DataDir: "/data"}, Deps{App: a, Authority: a, fs: fs, key: key})
	if err != nil {
		t.Fatal(err)
	}
	a.cons = n.Consensus()
	if err := n.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stop(t, n) })
	a.cons.OnSyncState(app.SyncState{Syncing: true})
	r := waitSyncRecord(t, n, fs, 0)
	if r.Action != "stop" || r.RunningAfter {
		t.Fatalf("the first synchronisation did not stop the core: %+v", r)
	}
	return n, a, fs, r.Operation
}

// The core starts at the end of a synchronisation although a block arrives
// while the node reads the head, whichever read that is.
func TestSyncEndStartsWhenTheHeadMoves(t *testing.T) {
	for reads := int32(1); reads <= 4; reads++ {
		for _, success := range []bool{true, false} {
			n, a, fs, op := startStoppedNode(t, 1)
			a.reads.Store(reads)
			a.cons.OnSyncState(app.SyncState{Success: success})
			if r := waitSyncRecord(t, n, fs, op); r.Action != "start" || r.Failed || !r.RunningAfter {
				t.Errorf("success %v, head moved after read %d: %+v", success, reads, r)
			}
		}
	}
}

// The same after a stall: the core runs although the head moved at every
// attempt of the first check.
func TestResyncStallStartsAgainAfterFailedAttempts(t *testing.T) {
	key := testKey(0)
	cj, g := testGenesis(t, key)
	a, fs := &movingHeadApp{testApp: newTestApp(cj, g), t: t, moves: 12}, fsys.NewMem()
	clock := &preparedLifecycleClock{}
	n, err := New(Config{DataDir: "/data", Improvements: []string{"pause_on_resync"}}, Deps{App: a, Authority: a, fs: fs, key: key, clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	a.cons = n.Consensus()
	if err := n.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stop(t, n) })
	var op uint64
	for _, st := range []app.SyncState{{Syncing: true}, {Success: true}, {Syncing: true, Gap: 64, GapKnown: true}} {
		a.cons.OnSyncState(st)
		op = waitSyncRecord(t, n, fs, op).Operation
	}
	// The first read is the check itself; the head moves after the others.
	a.reads.Store(13)
	clock.advance(defaultResyncPauseMaxStall)
	r := waitSyncRecord(t, n, fs, op)
	if r.Action != "start" || r.Reason != "resync_stall" || !r.Failed || r.RunningAfter {
		t.Fatalf("first check: %+v", r)
	}
	preparedLifecycleWait(t, clock, "a start after the refused one", n.Runner().Running)
}

// When the head moves at every attempt of one handling, the state is
// handled again until the core runs.
func TestSyncEndStartsAgainAfterFailedAttempts(t *testing.T) {
	const moves = 20
	n, a, fs, op := startStoppedNode(t, moves)
	a.reads.Store(moves)
	a.cons.OnSyncState(app.SyncState{Success: true})
	r := waitSyncRecord(t, n, fs, op)
	if r.Action != "start" || !r.Failed || r.RunningAfter {
		t.Fatalf("first handling: %+v", r)
	}
	request := r.Request
	for deadline := time.Now().Add(5 * time.Second); !n.Runner().Running(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the core stays stopped after the synchronisation ended")
		}
	}
	for r.Failed {
		if r = waitSyncRecord(t, n, fs, r.Operation); r.Request != request || r.Action != "start" {
			t.Fatalf("later handling: %+v", r)
		}
	}
}
