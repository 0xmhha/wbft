package node

import (
	"testing"
	"time"

	"github.com/0xmhha/wbft/app"
	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/observe/journal"
)

// The stop before the first successful synchronisation ends after the limit
// with limit_first_sync_stop when the synchronisation does not advance the
// head, and no synchronisation stops the core again. Without the option the
// core stays stopped, and the records keep their form.
func TestFirstSyncStopLimit(t *testing.T) {
	const limit = 200 * time.Millisecond
	for _, c := range []struct {
		name         string
		improvements []string
		starts       bool
	}{
		{"default", nil, false},
		{"pause_on_resync", []string{"pause_on_resync"}, false},
		{"limit_first_sync_stop", []string{"limit_first_sync_stop"}, true},
		{"both", []string{"pause_on_resync", "limit_first_sync_stop"}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			n, a, fs := startSyncNode(t, c.improvements, limit)
			a.cons.OnSyncState(app.SyncState{Syncing: true, Gap: 7, GapKnown: true})
			r := waitSyncRecord(t, n, fs, 0)
			if r.Action != "stop" || r.Reason != "" || r.MinGap != 0 || r.FirstBefore || r.RunningAfter {
				t.Fatalf("stop: %+v", r)
			}
			if !c.starts {
				time.Sleep(5 * limit)
				if n.Runner().Running() || r.MaxStallMs != 0 {
					t.Fatalf("the core runs %v while the first synchronisation runs; stop: %+v", n.Runner().Running(), r)
				}
				return
			}
			if r.MaxStallMs != 200 || r.Gap != 7 || !r.GapKnown {
				t.Fatalf("stop: %+v", r)
			}
			r = waitSyncRecord(t, n, fs, r.Operation)
			if r.Action != "start" || r.Reason != "resync_stall" || r.MaxStallMs != 200 || r.MinGap != 0 || r.Request != 1 ||
				!r.Syncing || r.FirstBefore || r.FirstAfter || r.Failed || !r.RunningAfter {
				t.Fatalf("start after the limit: %+v", r)
			}
			// The same synchronisation handled again, its failure and a new
			// synchronisation leave the core running.
			n.syncWake <- struct{}{}
			r = waitSyncRecord(t, n, fs, r.Operation)
			if r.Request != 1 || r.Action != "none" || !r.RunningAfter {
				t.Fatalf("the same synchronisation: %+v", r)
			}
			for _, st := range []app.SyncState{{}, {Syncing: true}} {
				a.cons.OnSyncState(st)
				if r = waitSyncRecord(t, n, fs, r.Operation); r.Action != "none" || !r.RunningAfter {
					t.Fatalf("%+v: %+v", st, r)
				}
			}
			stop(t, n)
			records, err := journal.ReadAll(fs, "/data/"+journalDir)
			if err != nil {
				t.Fatal(err)
			}
			for _, record := range records {
				if s, ok := record.Body.(*journal.SegmentRec); ok && s.Core.SyncTrace != journal.SyncTraceGapVersion {
					t.Errorf("sync trace %d", s.Core.SyncTrace)
				}
			}
		})
	}
}

// Heads that the synchronisation stored keep the core stopped before the
// first success; blocks that arrive by propagation do not.
func TestFirstSyncStopLimitCountsSyncedHeads(t *testing.T) {
	const limit = 200 * time.Millisecond
	n, a, fs := startSyncNode(t, []string{"limit_first_sync_stop"}, limit)
	a.cons.OnSyncState(app.SyncState{Syncing: true})
	waitSyncRecord(t, n, fs, 0)
	for end := time.Now().Add(5 * limit); time.Now().Before(end); time.Sleep(limit / 10) {
		a.cons.OnNewHead(app.NewHead{Header: addHead(t, a), Path: app.Synced})
		if n.Runner().Running() {
			t.Fatal("the core started while the synchronisation stored blocks")
		}
	}
	for deadline := time.Now().Add(10 * limit); !n.Runner().Running(); time.Sleep(limit / 10) {
		if time.Now().After(deadline) {
			t.Fatal("propagated blocks kept the core stopped")
		}
		a.cons.OnNewHead(app.NewHead{Header: addHead(t, a), Path: app.Imported})
	}
}

// Synchronisations that end without success before the limit share it: one
// after the other cannot keep the core stopped for longer. Progress of one
// of them gives the next the whole limit again.
func TestFirstSyncStopLimitCoversFailedSyncs(t *testing.T) {
	const limit = time.Second
	for _, progress := range []bool{false, true} {
		n, a, fs := startSyncNode(t, []string{"limit_first_sync_stop"}, limit)
		var op uint64
		stops := 0
		for ; stops < 10; stops++ {
			a.cons.OnSyncState(app.SyncState{Syncing: true})
			r := waitSyncRecord(t, n, fs, op)
			if r.Action != "stop" {
				break
			}
			time.Sleep(limit / 5)
			if progress {
				a.cons.OnNewHead(app.NewHead{Header: addHead(t, a), Path: app.Synced})
			}
			a.cons.OnSyncState(app.SyncState{})
			for op = r.Operation; !r.RunningAfter || r.Syncing; op = r.Operation {
				r = waitSyncRecord(t, n, fs, op)
			}
		}
		if progress && stops != 10 || !progress && (stops < 2 || stops > 5) {
			t.Errorf("progress %v: %d synchronisations without success stopped the core", progress, stops)
		}
	}
}

// Four validators whose first synchronisation neither ends nor stores a
// block decide blocks again after the limit, and agree on them. Without the
// option the chain stands still for as long as the synchronisations run.
func TestFirstSyncStopLimitNetwork(t *testing.T) {
	if testing.Short() {
		t.Skip("network test")
	}
	const limit = time.Second
	for _, on := range []bool{false, true} {
		cfg := Config{ResyncPauseMaxStall: limit}
		if on {
			cfg.Improvements = []string{"limit_first_sync_stop"}
		}
		net := startNetwork(t, 4, cfg)
		for _, a := range net.apps {
			a.cons.OnSyncState(app.SyncState{Syncing: true})
		}
		for i := range net.nodes {
			waitSyncRecord(t, net.nodes[i], net.mems[i], 0)
		}
		stopped := net.apps[0].Head().Number.RefLow64() //wbft:low64 HH-60
		for _, a := range net.apps {
			stopped = max(stopped, a.Head().Number.RefLow64()) //wbft:low64 HH-60
		}
		if !on {
			time.Sleep(5 * limit)
			for i, a := range net.apps {
				if h := a.Head().Number; net.nodes[i].Runner().Running() || h.CmpUint64(stopped) > 0 {
					t.Errorf("node %d: core running %v, head %s after the stop at %d", i, net.nodes[i].Runner().Running(), h, stopped)
				}
			}
			continue
		}
		for _, a := range net.apps {
			a.waitHead(t, stopped+3, 60*time.Second)
		}
		for num := uint64(1); num <= stopped+3; num++ {
			want := codec.BlockHash(net.apps[0].HeaderByNumber(num))
			for i, a := range net.apps {
				if codec.BlockHash(a.HeaderByNumber(num)) != want {
					t.Errorf("node %d: block %d differs", i, num)
				}
			}
		}
	}
}

// A node far behind finishes its synchronisation after the core started:
// the core follows the heads that the synchronisation stores, and the
// success counts as the first one.
func TestFirstSyncFinishesAfterLimit(t *testing.T) {
	for _, c := range []struct {
		improvements []string
		later        string // what a later synchronisation does
	}{
		{[]string{"limit_first_sync_stop"}, "none"},
		{[]string{"limit_first_sync_stop", "pause_on_resync"}, "stop"},
	} {
		n, a, fs := startSyncNode(t, c.improvements, 100*time.Millisecond)
		a.cons.OnSyncState(app.SyncState{Syncing: true, Gap: 64, GapKnown: true})
		r := waitSyncRecord(t, n, fs, 0)
		if r = waitSyncRecord(t, n, fs, r.Operation); r.Action != "start" || !r.RunningAfter {
			t.Fatalf("start after the limit: %+v", r)
		}
		for range 64 {
			a.cons.OnNewHead(app.NewHead{Header: addHead(t, a), Path: app.Synced})
		}
		target := a.Head().Number
		a.cons.OnSyncState(app.SyncState{Success: true})
		if r = waitSyncRecord(t, n, fs, r.Operation); !r.Success || r.FirstBefore || !r.FirstAfter || r.Action != "none" || !r.RunningAfter {
			t.Fatalf("success: %+v", r)
		}
		for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) {
			if s := n.Runner().Snapshot(); s != nil && s.Running && s.View.Sequence.Cmp(target) > 0 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("the core did not follow the synchronisation")
			}
		}
		a.cons.OnSyncState(app.SyncState{Syncing: true, Gap: 64, GapKnown: true})
		if r = waitSyncRecord(t, n, fs, r.Operation); !r.FirstBefore || r.Action != c.later {
			t.Errorf("%v: later synchronisation: %+v", c.improvements, r)
		}
	}
}
