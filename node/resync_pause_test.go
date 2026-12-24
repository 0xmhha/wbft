package node

import (
	"context"
	"testing"
	"time"

	"github.com/0xmhha/wbft/app"
	"github.com/0xmhha/wbft/internal/fsys"
	"github.com/0xmhha/wbft/observe/journal"
)

// startSyncNode starts a validator with the improvements and the stall
// limit; no synchronisation started yet.
func startSyncNode(t *testing.T, improvements []string, stall time.Duration) (*Node, *testApp, fsys.FS) {
	t.Helper()
	key := testKey(0)
	cj, g := testGenesis(t, key)
	a, fs := newTestApp(cj, g), fsys.NewMem()
	n, err := New(Config{DataDir: "/data", Improvements: improvements, ResyncPauseMaxStall: stall}, Deps{App: a, Authority: a, fs: fs, key: key})
	if err != nil {
		t.Fatal(err)
	}
	a.cons = n.Consensus()
	if err := n.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stop(t, n) })
	return n, a, fs
}

// startResyncNode starts a validator with the improvements and the stall
// limit after its first synchronisation completed.
func startResyncNode(t *testing.T, improvements []string, stall time.Duration) (*Node, *testApp, fsys.FS, uint64) {
	t.Helper()
	n, a, fs := startSyncNode(t, improvements, stall)
	var op uint64
	for _, st := range []app.SyncState{{Syncing: true}, {Success: true}} {
		a.cons.OnSyncState(st)
		op = waitSyncRecord(t, n, fs, op).Operation
	}
	return n, a, fs, op
}

// With pause_on_resync, a synchronisation after the first one that reports
// a gap of at least 32 blocks stops the core; a smaller or unknown gap
// keeps it running, and the end of the synchronisation starts it again.
func TestPauseOnResyncStopsAfterFirstSyncWhenGapIsLarge(t *testing.T) {
	n, a, fs, op := startResyncNode(t, []string{"pause_on_resync"}, time.Hour)
	for _, c := range []struct {
		state  app.SyncState
		action string
		reason string
	}{
		{app.SyncState{Syncing: true, Gap: 5, GapKnown: true}, "none", ""},
		{app.SyncState{Syncing: true, Gap: 64}, "none", ""},
		{app.SyncState{Syncing: true, Gap: 64, GapKnown: true}, "stop", "resync_gap"},
		{app.SyncState{Success: true, Gap: 64, GapKnown: true}, "start", ""},
	} {
		a.cons.OnSyncState(c.state)
		r := waitSyncRecord(t, n, fs, op)
		op = r.Operation
		if r.Action != c.action || r.Reason != c.reason || r.Gap != c.state.Gap || r.GapKnown != c.state.GapKnown || r.Failed {
			t.Fatalf("%+v: %+v", c.state, r)
		}
		if c.action == "stop" && (r.MinGap != 32 || r.MaxStallMs != uint64(time.Hour/time.Millisecond) || r.RunningAfter) {
			t.Fatalf("pause: %+v", r)
		}
	}
	if !n.Runner().Running() {
		t.Fatal("the core does not run after the synchronisation")
	}
	stop(t, n)
	records, err := journal.ReadAll(fs, "/data/"+journalDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, record := range records {
		if s, ok := record.Body.(*journal.SegmentRec); ok && s.Core.SyncTrace != journal.SyncTraceGapVersion {
			t.Fatalf("sync trace %d", s.Core.SyncTrace)
		}
	}
}

// A pause whose head does not advance for the stall limit starts the core
// again, and the same synchronisation does not pause it a second time.
func TestPauseOnResyncRestartsAfterStall(t *testing.T) {
	n, a, fs, op := startResyncNode(t, []string{"pause_on_resync"}, 200*time.Millisecond)
	a.cons.OnSyncState(app.SyncState{Syncing: true, Gap: 64, GapKnown: true})
	r := waitSyncRecord(t, n, fs, op)
	if r.Action != "stop" || r.Reason != "resync_gap" {
		t.Fatalf("pause: %+v", r)
	}
	r = waitSyncRecord(t, n, fs, r.Operation)
	if r.Action != "start" || r.Reason != "resync_stall" || r.Failed || !r.RunningAfter {
		t.Fatalf("stall: %+v", r)
	}
	n.syncWake <- struct{}{} // the same synchronisation handled again
	r = waitSyncRecord(t, n, fs, r.Operation)
	if r.Action != "none" || !r.RunningAfter {
		t.Fatalf("paused again in the same synchronisation: %+v", r)
	}
	a.cons.OnSyncState(app.SyncState{Success: true})
	r = waitSyncRecord(t, n, fs, r.Operation)
	a.cons.OnSyncState(app.SyncState{Syncing: true, Gap: 64, GapKnown: true})
	if r = waitSyncRecord(t, n, fs, r.Operation); r.Action != "stop" || r.Reason != "resync_gap" {
		t.Fatalf("a new synchronisation does not pause: %+v", r)
	}
}

// Without the improvement a synchronisation after the first never stops
// the core, whatever its gap, and the records keep their original form.
func TestPauseOnResyncOffKeepsReference(t *testing.T) {
	n, a, fs, op := startResyncNode(t, nil, 0)
	a.cons.OnSyncState(app.SyncState{Syncing: true, Gap: 1 << 20, GapKnown: true})
	r := waitSyncRecord(t, n, fs, op)
	if r.Action != "none" || r.Reason != "" || r.Gap != 0 || r.GapKnown || !r.RunningAfter {
		t.Fatalf("%+v", r)
	}
	stop(t, n)
	records, err := journal.ReadAll(fs, "/data/"+journalDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, record := range records {
		if s, ok := record.Body.(*journal.SegmentRec); ok && s.Core.SyncTrace != journal.SyncTraceVersion {
			t.Fatalf("sync trace %d", s.Core.SyncTrace)
		}
	}
}
