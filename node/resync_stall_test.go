package node

import (
	"context"
	"math/big"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0xmhha/wbft/app"
	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/internal/fsys"
	"github.com/0xmhha/wbft/types"
)

// addHead stores an empty block on the head of the application, as a path
// other than the node's own finalize does, and returns its header.
func addHead(t *testing.T, a *testApp) *types.Header {
	t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	head := a.head.Header
	h := &types.Header{ParentHash: codec.BlockHash(head), UncleHash: types.EmptyUncleHash, Root: head.Root, Difficulty: big.NewInt(1),
		Number: head.Number.AddUint64(1), GasLimit: head.GasLimit, Time: head.Time + 1, BaseFee: head.BaseFee}
	if err := codec.SetExtra(h, &types.WBFTExtra{GasTip: new(big.Int).SetUint64(types.InitialGasTip)}); err != nil {
		t.Fatal(err)
	}
	a.insert(&types.Block{Header: h, Body: types.BodyRaw{{0xc0}, {0xc0}}})
	return h
}

// Blocks that arrive by propagation during a pause of pause_on_resync are
// not progress of the synchronisation: the stall limit ends the pause while
// the head advances with them.
func TestResyncStallIgnoresImportedHeads(t *testing.T) {
	const limit = 200 * time.Millisecond
	n, a, fs, op := startResyncNode(t, []string{"pause_on_resync"}, limit)
	a.cons.OnSyncState(app.SyncState{Syncing: true, Gap: 64, GapKnown: true})
	r := waitSyncRecord(t, n, fs, op)
	if r.Action != "stop" || r.Reason != "resync_gap" {
		t.Fatalf("pause: %+v", r)
	}
	for deadline := time.Now().Add(10 * limit); !n.Runner().Running(); time.Sleep(limit / 10) {
		if time.Now().After(deadline) {
			t.Fatalf("the core is still paused after ten stall limits, at height %s", a.Head().Number)
		}
		a.cons.OnNewHead(app.NewHead{Header: addHead(t, a), Path: app.Imported})
	}
	if r = waitSyncRecord(t, n, fs, r.Operation); r.Action != "start" || r.Reason != "resync_stall" || r.Failed || !r.RunningAfter {
		t.Fatalf("stall: %+v", r)
	}
}

// Heads the synchronisation stored keep the pause, whether they were
// reported or the application still stores the batch they belong to, and
// the limit ends the pause once they stop.
func TestResyncStallCountsSyncedHeads(t *testing.T) {
	const limit = 200 * time.Millisecond
	for _, reported := range []bool{true, false} {
		n, a, fs, op := startResyncNode(t, []string{"pause_on_resync"}, limit)
		a.cons.OnSyncState(app.SyncState{Syncing: true, Gap: 64, GapKnown: true})
		r := waitSyncRecord(t, n, fs, op)
		if r.Action != "stop" || r.Reason != "resync_gap" {
			t.Fatalf("pause: %+v", r)
		}
		for end := time.Now().Add(5 * limit); time.Now().Before(end); time.Sleep(limit / 10) {
			h := addHead(t, a)
			if reported {
				a.cons.OnNewHead(app.NewHead{Header: h, Path: app.Synced})
				// A block that arrives by propagation in between hides
				// nothing.
				a.cons.OnNewHead(app.NewHead{Header: addHead(t, a), Path: app.Imported})
			}
			if n.Runner().Running() {
				t.Fatalf("reported %v: the core started while the synchronisation stored blocks", reported)
			}
		}
		if r = waitSyncRecord(t, n, fs, r.Operation); r.Action != "start" || r.Reason != "resync_stall" || r.Failed || !r.RunningAfter {
			t.Fatalf("reported %v: stall: %+v", reported, r)
		}
	}
}

// movingHeadApp stores a block right after each of the last moves reads of
// its head until reads is zero.
type movingHeadApp struct {
	*testApp
	t     *testing.T
	moves int32
	reads atomic.Int32
}

func (a *movingHeadApp) Head() *types.Header {
	h := a.testApp.Head()
	if left := a.reads.Add(-1); left >= 0 && left < a.moves {
		addHead(a.t, a.testApp)
	}
	return h
}

// The start after a stall succeeds although the head moves while the node
// reads it.
func TestResyncStallStartsWhenTheHeadMoves(t *testing.T) {
	for reads := int32(1); reads <= 3; reads++ {
		key := testKey(0)
		cj, g := testGenesis(t, key)
		a := &movingHeadApp{testApp: newTestApp(cj, g), t: t, moves: 1}
		n, err := New(Config{DataDir: "/data", Improvements: []string{"pause_on_resync"}, ResyncPauseMaxStall: time.Hour},
			Deps{App: a, Authority: a, fs: fsys.NewMem(), key: key})
		if err != nil {
			t.Fatal(err)
		}
		a.cons = n.Consensus()
		n.syncWake = nil // the test handles the states itself
		if err := n.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { stop(t, n) })
		for _, st := range []app.SyncState{{Syncing: true}, {Success: true}, {Syncing: true, Gap: 64, GapKnown: true}} {
			a.cons.OnSyncState(st)
			n.handleSync()
		}
		if n.Runner().Running() {
			t.Fatal("the core is not paused")
		}
		a.reads.Store(reads)
		n.syncMu.Lock()
		n.resyncDue = 0 // the limit passed
		n.syncMu.Unlock()
		n.handleResyncStall()
		if !n.Runner().Running() {
			t.Errorf("head moved after read %d: the core does not run", reads)
		}
	}
}
