package node

import (
	"context"
	"testing"
	"time"

	"github.com/0xmhha/wbft/app"
	"github.com/0xmhha/wbft/internal/fsys"
	"github.com/0xmhha/wbft/observe/journal"
)

// startManualSyncNode starts a validator whose sync loop is not woken by
// notifications: the test calls handleSync itself, so it decides which
// states arrive before the node handles them.
func startManualSyncNode(t *testing.T, improvements []string, stall time.Duration) (*Node, *testApp, fsys.FS) {
	t.Helper()
	key := testKey(0)
	cj, g := testGenesis(t, key)
	a, fs := newTestApp(cj, g), fsys.NewMem()
	n, err := New(Config{DataDir: "/data", Improvements: improvements, ResyncPauseMaxStall: stall}, Deps{App: a, Authority: a, fs: fs, key: key})
	if err != nil {
		t.Fatal(err)
	}
	n.syncWake = nil
	a.cons = n.Consensus()
	if err := n.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stop(t, n) })
	return n, a, fs
}

// processedSyncs returns the records of the handled sync states, once the
// journal holds all of them.
func processedSyncs(t *testing.T, n *Node, fs fsys.FS) []*journal.SyncRec {
	t.Helper()
	n.syncMu.Lock()
	want := int(n.syncOperations)
	n.syncMu.Unlock()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		if err := n.journal.Sync(); err != nil {
			t.Fatal(err)
		}
		records, err := journal.ReadAll(fs, "/data/"+journalDir)
		var out []*journal.SyncRec
		for _, record := range records {
			if r, ok := record.Body.(*journal.SyncRec); ok && r.Stage == "processed" {
				out = append(out, r)
			}
		}
		if err == nil && len(out) >= want {
			return out
		}
		if time.Now().After(deadline) {
			t.Fatalf("the journal holds %d of %d handled sync states: %v", len(out), want, err)
		}
	}
}

// The first successful synchronisation counts also when the next state
// arrives before the node handled the success: the core runs again and
// later synchronisations do not stop it, as when each state is handled in
// time.
func TestSyncSuccessIsKeptWhenSuperseded(t *testing.T) {
	for _, c := range []struct {
		name string
		next []app.SyncState // arrive directly after the success
	}{
		{"start", []app.SyncState{{Syncing: true}}},
		{"start and failure", []app.SyncState{{Syncing: true}, {}}},
		{"start, success and start", []app.SyncState{{Syncing: true}, {Success: true}, {Syncing: true}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			n, a, fs := startManualSyncNode(t, nil, 0)
			a.cons.OnSyncState(app.SyncState{Syncing: true})
			n.handleSync()
			if n.Runner().Running() {
				t.Fatal("the first synchronisation did not stop the core")
			}
			a.cons.OnSyncState(app.SyncState{Success: true})
			for _, st := range c.next {
				a.cons.OnSyncState(st)
			}
			n.handleSync()
			if !n.Runner().Running() {
				t.Error("the core does not run after the first successful synchronisation")
			}
			a.cons.OnSyncState(app.SyncState{})
			n.handleSync()
			a.cons.OnSyncState(app.SyncState{Syncing: true})
			n.handleSync()
			if !n.Runner().Running() {
				t.Error("a later synchronisation stopped the core")
			}
			// The success is handled as its own request, before the state
			// that followed it.
			recs := processedSyncs(t, n, fs)
			for i := 1; i < len(recs); i++ {
				if recs[i].Request <= recs[i-1].Request || recs[i].FirstBefore != recs[i-1].FirstAfter {
					t.Errorf("handled out of order: %+v after %+v", recs[i], recs[i-1])
				}
			}
			if len(recs) != 5 || !recs[1].Success || recs[1].Action != "start" || recs[1].FirstBefore || !recs[1].FirstAfter {
				t.Errorf("handled %d states, want the stop, the success, the state after it, a failure and a start", len(recs))
			}
		})
	}
}

// With pause_on_resync a synchronisation that starts directly after the
// first success pauses the core as any later one does, and its stall limit
// ends the pause.
func TestSyncSuccessSupersededByResyncPause(t *testing.T) {
	n, a, fs := startManualSyncNode(t, []string{"pause_on_resync"}, 200*time.Millisecond)
	a.cons.OnSyncState(app.SyncState{Syncing: true})
	n.handleSync()
	a.cons.OnSyncState(app.SyncState{Success: true})
	a.cons.OnSyncState(app.SyncState{Syncing: true, Gap: 64, GapKnown: true})
	n.handleSync()
	recs := processedSyncs(t, n, fs)
	if last := recs[len(recs)-1]; last.Action != "stop" || last.Reason != "resync_gap" || !last.FirstBefore {
		t.Errorf("pause: %+v", last)
	}
	for deadline := time.Now().Add(5 * time.Second); !n.Runner().Running(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the stall limit did not start the core")
		}
	}
}
