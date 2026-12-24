package node

import (
	"errors"
	"time"

	"github.com/0xmhha/wbft/app"
	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/consensus"
	"github.com/0xmhha/wbft/consensus/runner"
	"github.com/0xmhha/wbft/observe/event"
	"github.com/0xmhha/wbft/observe/journal"
	"github.com/0xmhha/wbft/types"
)

// Default limits of the improvement pause_on_resync.
const (
	defaultResyncPauseMinGap   = 32
	defaultResyncPauseMaxStall = 30 * time.Second
)

// The caller holds syncMu. Exhaustion never aliases an earlier identity.
func nextSyncSequence(last *uint64) uint64 {
	if *last == ^uint64(0) {
		return 0
	}
	*last++
	return *last
}

func (n *Node) recordSync(rec *journal.SyncRec) {
	n.mu.Lock()
	w := n.journal
	n.mu.Unlock()
	if w == nil {
		return
	}
	rec.Mono, rec.WallNs = n.clock.Mono(), n.clock.Now().UnixNano()
	w.Put(journal.Record{Body: rec})
}

// syncTrace is the sync trace the node declares in its journal: the gap
// fields are written only with pause_on_resync.
func (n *Node) syncTrace() uint64 {
	if n.coreImprovements.Has(consensus.PauseOnResync) {
		return journal.SyncTraceGapVersion
	}
	return journal.SyncTraceVersion
}

// resyncLimits are the minimum gap and the stall limit of pause_on_resync.
func (n *Node) resyncLimits() (uint64, time.Duration) {
	minGap, maxStall := n.cfg.ResyncPauseMinGap, n.cfg.ResyncPauseMaxStall
	if minGap == 0 {
		minGap = defaultResyncPauseMinGap
	}
	if maxStall <= 0 {
		maxStall = defaultResyncPauseMaxStall
	}
	return minGap, maxStall
}

// armResyncStall starts the stall timer of a pause; the caller holds syncMu.
func (n *Node) armResyncStall(d time.Duration) {
	if n.resyncStall != nil {
		n.resyncStall.Stop()
	}
	n.resyncStall = n.clock.AfterFunc(d, func() {
		select {
		case n.resyncWake <- struct{}{}:
		default:
		}
	})
}

// endResyncPause clears a pause and its timer; the caller holds syncMu.
func (n *Node) endResyncPause() {
	n.resyncPaused = false
	if n.resyncStall != nil {
		n.resyncStall.Stop()
		n.resyncStall = nil
	}
}

// handleSync handles the latest sync state: requests may be superseded, and
// multiple wakes can handle the same request. The latest success that a later
// state superseded is handled first, because it changes how that state and
// every later one are handled: after the first success a synchronisation no
// longer stops the core.
func (n *Node) handleSync() {
	n.syncMu.Lock()
	latest, request := n.syncLatest, n.syncRequest
	success, successRequest := n.syncSuccess, n.syncSuccessRequest
	n.syncSuccess = nil
	n.syncMu.Unlock()
	if latest == nil {
		return
	}
	if success != nil && success != latest {
		n.applySync(success, successRequest)
	}
	n.applySync(latest, request)
}

// applySync stops or starts the core for one sync state and records it. Only
// actual control calls get event cursors; timestamps never establish a
// control boundary.
//
// With pause_on_resync, a synchronisation after the first one that reports
// a gap of at least the minimum also stops the core, unless a stall already
// started the core during that synchronisation.
func (n *Node) applySync(s *app.SyncState, request uint64) {
	pauseOn := n.coreImprovements.Has(consensus.PauseOnResync)
	minGap, maxStall := n.resyncLimits()
	n.syncMu.Lock()
	first := n.firstSync
	if !s.Syncing && s.Success {
		n.firstSync = true
	}
	pause := pauseOn && s.Syncing && first && s.GapKnown && s.Gap >= minGap && !n.resyncStallUsed
	if !s.Syncing {
		n.resyncStallUsed = false
	}
	rec := &journal.SyncRec{Stage: "processed", Request: request, Operation: nextSyncSequence(&n.syncOperations),
		Syncing: s.Syncing, Success: s.Success, FirstBefore: first, FirstAfter: n.firstSync, Action: "none"}
	if pauseOn {
		rec.Gap, rec.GapKnown = s.Gap, s.GapKnown
	}
	n.syncMu.Unlock()
	rec.SequenceExhausted = rec.Request == 0 || rec.Operation == 0
	n.mu.Lock()
	ev := n.ev
	n.mu.Unlock()
	rec.RunningBefore = n.r.Running()
	before := func(action string) {
		rec.Action = action
		if ev != nil {
			rec.EventBefore, rec.EventsAvailable = ev.Seq(), true
		}
	}
	switch {
	case pause && n.r.Running():
		before("stop")
		rec.Reason, rec.MinGap, rec.MaxStallMs = "resync_gap", minGap, uint64(maxStall/time.Millisecond)
		if err := n.r.Stop(); err != nil {
			rec.Failed = true
			n.log.Warn("stop the core for a resynchronisation", "err", err)
			break
		}
		head := n.d.App.Head()
		n.syncMu.Lock()
		n.resyncPaused, n.resyncHead, n.resyncSynced = true, head.Number, false
		n.armResyncStall(maxStall)
		n.syncMu.Unlock()
	case s.Syncing && !first && n.r.Running():
		before("stop")
		if err := n.r.Stop(); err != nil {
			rec.Failed = true
			n.log.Warn("stop the core for synchronisation", "err", err)
		}
	case !s.Syncing && !n.r.Running():
		head := n.d.App.Head()
		before("start")
		n.syncMu.Lock()
		n.endResyncPause()
		n.syncMu.Unlock()
		if err := n.r.Start(n.ctx, head.Number.AddUint64(1)); err != nil {
			rec.Failed = true
			n.log.Warn("start the core after synchronisation", "err", err)
		}
	}
	n.finishSync(rec, ev)
}

// noteSyncedHead notes a head the synchronisation stored, the progress that
// keeps a pause of pause_on_resync.
func (n *Node) noteSyncedHead() {
	if !n.coreImprovements.Has(consensus.PauseOnResync) {
		return
	}
	n.syncMu.Lock()
	n.resyncSynced = true
	n.syncMu.Unlock()
}

// resyncAdvanced reports whether the synchronisation stored a head since
// the pause or the last check. A block that arrived by propagation is not
// its progress. A new head that no path reported yet counts as progress:
// the application reports a batch of the synchronisation when it is
// complete, and a batch can take longer than the stall limit. The caller
// holds syncMu.
func (n *Node) resyncAdvanced(head *types.Header) bool {
	if n.resyncSynced {
		return true
	}
	if head.Number.Cmp(n.resyncHead) == 0 {
		return false
	}
	_, reported := n.paths.get(codec.BlockHash(head))
	return !reported
}

// startAtHead starts the core at the application's head. Blocks can arrive
// while the core is stopped, so a start that is refused because the head
// moved since it was read is tried again.
func (n *Node) startAtHead() error {
	const attempts = 3
	var err error
	for range attempts {
		if err = n.r.Start(n.ctx, n.d.App.Head().Number.AddUint64(1)); !errors.Is(err, runner.ErrStartPoint) {
			break
		}
	}
	return err
}

// handleResyncStall checks a pause of pause_on_resync when its stall timer
// fires: progress of the synchronisation since the pause or the last check
// re-arms the timer; without it the core starts, and the synchronisation
// does not stop it again. The peer's claimed gap is not verified, so the
// stall limit bounds a pause that a false claim caused.
func (n *Node) handleResyncStall() {
	minGap, maxStall := n.resyncLimits()
	// Read before syncMu is taken: the application can report a head
	// (OnNewHead takes syncMu) while it holds the lock of its head.
	head := n.d.App.Head()
	n.syncMu.Lock()
	if !n.resyncPaused {
		n.syncMu.Unlock()
		return
	}
	if n.resyncAdvanced(head) {
		n.resyncHead, n.resyncSynced = head.Number, false
		n.armResyncStall(maxStall)
		n.syncMu.Unlock()
		return
	}
	n.endResyncPause()
	n.resyncStallUsed = true
	if n.r.Running() {
		n.syncMu.Unlock()
		return
	}
	rec := &journal.SyncRec{Stage: "processed", Request: n.syncRequest, Operation: nextSyncSequence(&n.syncOperations),
		FirstBefore: n.firstSync, FirstAfter: n.firstSync, Action: "start",
		Reason: "resync_stall", MinGap: minGap, MaxStallMs: uint64(maxStall / time.Millisecond)}
	if s := n.syncLatest; s != nil {
		rec.Syncing, rec.Success, rec.Gap, rec.GapKnown = s.Syncing, s.Success, s.Gap, s.GapKnown
	}
	n.syncMu.Unlock()
	rec.SequenceExhausted = rec.Request == 0 || rec.Operation == 0
	n.mu.Lock()
	ev := n.ev
	n.mu.Unlock()
	rec.RunningBefore = false
	if ev != nil {
		rec.EventBefore, rec.EventsAvailable = ev.Seq(), true
	}
	if err := n.startAtHead(); err != nil {
		rec.Failed = true
		n.log.Warn("start the core after a stalled resynchronisation", "err", err)
	}
	n.finishSync(rec, ev)
}

// finishSync completes and records a processed sync control.
func (n *Node) finishSync(rec *journal.SyncRec, ev *event.Writer) {
	if rec.EventsAvailable {
		rec.EventAfter = ev.Seq()
		if rec.EventAfter < rec.EventBefore {
			rec.EventsAvailable = false
		}
	}
	rec.RunningAfter = n.r.Running()
	n.recordSync(rec)
}
