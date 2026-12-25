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

// Default limits of the improvements pause_on_resync and, for the stall,
// limit_first_sync_stop.
const (
	defaultResyncPauseMinGap   = 32
	defaultResyncPauseMaxStall = 30 * time.Second
	// maxFailedStops is the number of stops by synchronisations without
	// result after which the limit is used, however short the stops were.
	maxFailedStops = 10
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

// limitsSyncStops reports whether an improvement that ends a stop of the
// core after a stall is on: pause_on_resync or limit_first_sync_stop.
func (n *Node) limitsSyncStops() bool {
	return n.coreImprovements.Has(consensus.PauseOnResync) || n.coreImprovements.Has(consensus.LimitFirstSyncStop)
}

// syncTrace is the sync trace the node declares in its journal: the gap
// fields are written only with pause_on_resync or limit_first_sync_stop.
func (n *Node) syncTrace() uint64 {
	if n.limitsSyncStops() {
		return journal.SyncTraceGapVersion
	}
	return journal.SyncTraceVersion
}

// resyncLimits are the minimum gap of pause_on_resync and the stall limit,
// which limit_first_sync_stop shares.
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

// beginResyncPause notes a pause at the head, which ends after d without
// progress of the synchronisation; the caller holds syncMu.
func (n *Node) beginResyncPause(head types.Height, d time.Duration) {
	n.resyncPaused, n.resyncHead, n.resyncSynced, n.resyncSince = true, head, false, n.clock.Mono()
	n.armResyncStall(d)
}

// armResyncStall starts the stall timer of a pause; the caller holds syncMu.
func (n *Node) armResyncStall(d time.Duration) {
	if n.resyncStall != nil {
		n.resyncStall.Stop()
	}
	n.resyncDue = n.clock.Mono() + d
	n.resyncStall = n.clock.AfterFunc(d, func() {
		select {
		case n.resyncWake <- struct{}{}:
		default:
		}
	})
}

// noteSyncEnd accounts for a synchronisation that ended with the
// application at head. The stops by synchronisations that end without
// success and without progress share one limit; success and progress renew
// it. After the limit was used, success lets a synchronisation stop the core
// again, and after the first success progress does too.
//
// A stop without result counts as at least a maxFailedStops-th of the limit. A
// synchronisation can fail at once every time, for example while this node
// cannot check headers. Its stops take no time, but each one arms the round
// timer again with the full duration, so a round that is longer than the time
// between two stops would never end. The caller holds syncMu.
func (n *Node) noteSyncEnd(success bool, head *types.Header, maxStall time.Duration) {
	progress := n.resyncSynced
	if n.resyncPaused {
		if progress = n.resyncAdvanced(head); !progress {
			n.resyncSpent += max(n.clock.Mono()-n.resyncSince, maxStall/maxFailedStops)
		}
		n.endResyncPause()
	}
	n.resyncSynced = false
	if success || progress {
		n.resyncSpent = 0
	}
	if success || progress && n.firstSync {
		n.resyncStallUsed = false
	}
	if n.resyncSpent >= maxStall {
		n.resyncStallUsed = true
	}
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
// longer stops the core. So is an end whose start was refused (keepSyncEnd).
func (n *Node) handleSync() {
	n.syncMu.Lock()
	latest, request := n.syncLatest, n.syncRequest
	earlier, earlierRequest := n.syncEarlier, n.syncEarlierRequest
	n.syncEarlier = nil
	n.syncMu.Unlock()
	if latest == nil {
		return
	}
	if earlier != nil && earlier != latest {
		n.applySync(earlier, earlierRequest)
	}
	n.applySync(latest, request)
}

// keepSyncEnd has the end of a synchronisation handled again whose start was
// refused at every attempt: nothing else starts the core until the next end.
// A synchronisation that begins in the meantime must not hide the end: after
// the first success it leaves the core as it is, and with a limit of its
// stop the limit counts from the stop. Without a limit, one before the first
// success stops the core anyway, so an end without success is not kept then.
func (n *Node) keepSyncEnd(s *app.SyncState, request uint64) {
	n.syncMu.Lock()
	if n.syncEarlier == nil && (s.Success || n.limitsSyncStops()) {
		n.syncEarlier, n.syncEarlierRequest = s, request
	}
	n.syncMu.Unlock()
	select {
	case n.syncWake <- struct{}{}:
	default:
	}
}

// applySync stops or starts the core for one sync state and records it. Only
// actual control calls get event cursors; timestamps never establish a
// control boundary.
//
// With pause_on_resync, a synchronisation after the first one that reports
// a gap of at least the minimum also stops the core. With
// limit_first_sync_stop a stall also ends the stop before the first success.
// After a stall used the limit no synchronisation stops the core (see
// noteSyncEnd).
func (n *Node) applySync(s *app.SyncState, request uint64) {
	pauseOn, limitFirst := n.coreImprovements.Has(consensus.PauseOnResync), n.coreImprovements.Has(consensus.LimitFirstSyncStop)
	minGap, maxStall := n.resyncLimits()
	var ended *types.Header // the head at the end, for the shared limit
	if !s.Syncing && n.limitsSyncStops() {
		// Read before syncMu is taken, as in handleResyncStall.
		ended = n.d.App.Head()
	}
	n.syncMu.Lock()
	first := n.firstSync
	if !s.Syncing && s.Success {
		n.firstSync = true
	}
	pause := pauseOn && s.Syncing && first && s.GapKnown && s.Gap >= minGap && !n.resyncStallUsed
	stopFirst := s.Syncing && !first && !n.resyncStallUsed
	if ended != nil {
		n.noteSyncEnd(s.Success, ended, maxStall)
	}
	rec := &journal.SyncRec{Stage: "processed", Request: request, Operation: nextSyncSequence(&n.syncOperations),
		Syncing: s.Syncing, Success: s.Success, FirstBefore: first, FirstAfter: n.firstSync, Action: "none"}
	if n.limitsSyncStops() {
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
		n.beginResyncPause(head.Number, maxStall-n.resyncSpent)
		n.syncMu.Unlock()
	case stopFirst && n.r.Running():
		before("stop")
		if limitFirst {
			rec.MaxStallMs = uint64(maxStall / time.Millisecond)
		}
		if err := n.r.Stop(); err != nil {
			rec.Failed = true
			n.log.Warn("stop the core for synchronisation", "err", err)
			break
		}
		if limitFirst {
			head := n.d.App.Head()
			n.syncMu.Lock()
			n.beginResyncPause(head.Number, maxStall-n.resyncSpent)
			n.syncMu.Unlock()
		}
	case !s.Syncing && !n.r.Running():
		before("start")
		if err := n.startAtHead(); err != nil {
			rec.Failed = true
			n.log.Warn("start the core after synchronisation", "err", err)
			if errors.Is(err, runner.ErrStartPoint) {
				n.keepSyncEnd(s, request)
			}
		}
	}
	n.finishSync(rec, ev)
}

// noteSyncedHead notes a head the synchronisation stored, the progress that
// keeps a pause.
func (n *Node) noteSyncedHead() {
	if !n.limitsSyncStops() {
		return
	}
	n.syncMu.Lock()
	n.resyncSynced = true
	n.syncMu.Unlock()
}

// resyncAdvanced reports whether the synchronisation stored a head since
// the pause or the last check. A block that arrived by propagation is not
// its progress, and neither is a rewind. A higher head that no path reported
// yet counts as progress: the application reports a batch of the
// synchronisation when it is complete, and a batch can take longer than the
// stall limit. The caller holds syncMu.
func (n *Node) resyncAdvanced(head *types.Header) bool {
	if n.resyncSynced {
		return true
	}
	if head.Number.Cmp(n.resyncHead) <= 0 {
		return false
	}
	_, reported := n.paths.get(codec.BlockHash(head))
	return !reported
}

// startAtHead starts the core at the application's head. Blocks can arrive
// while the core is stopped, so a start that is refused because the head
// moved since it was read is tried again. It returns runner.ErrStartPoint
// when the head moved at every attempt; the caller then arranges for a
// later start.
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

// handleResyncStall checks a pause of pause_on_resync, or a stop that
// limit_first_sync_stop limits, when its stall timer fires: progress of the
// synchronisation since the pause or the last check re-arms the timer;
// without it the core starts, and no synchronisation stops it until the
// limit is renewed (see noteSyncEnd). A signal that is handled before the
// timer is due comes from an earlier pause, which ended before the node
// handled it; the timer of this pause still signals. The peer's claimed gap
// is not verified, so the stall limit bounds a pause that a false claim
// caused.
func (n *Node) handleResyncStall() {
	minGap, maxStall := n.resyncLimits()
	// Read before syncMu is taken: the application can report a head
	// (OnNewHead takes syncMu) while it holds the lock of its head.
	head := n.d.App.Head()
	n.syncMu.Lock()
	if !n.resyncPaused || n.clock.Mono() < n.resyncDue {
		n.syncMu.Unlock()
		return
	}
	// A pause whose limit was used is one whose start was refused: the start
	// is due, whatever the head did since.
	if !n.resyncStallUsed && n.resyncAdvanced(head) {
		n.resyncSpent = 0
		n.beginResyncPause(head.Number, maxStall)
		n.syncMu.Unlock()
		return
	}
	n.endResyncPause()
	n.resyncStallUsed = true
	if !n.firstSync {
		minGap = 0 // the gap plays no part in this stop
	}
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
		n.log.Warn("start the core after a stalled synchronisation", "err", err)
		if errors.Is(err, runner.ErrStartPoint) {
			// The synchronisation may run on for long: try again at once.
			n.syncMu.Lock()
			n.beginResyncPause(head.Number, 0)
			n.syncMu.Unlock()
		}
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
