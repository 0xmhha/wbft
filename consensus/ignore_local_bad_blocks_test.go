package consensus

import (
	"errors"
	"testing"

	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/observe/event"
)

func TestIgnoreLocalBadBlocksRegistration(t *testing.T) {
	if IgnoreLocalBadBlocks != RequireCanonicalRoundChanges+1 || !KnownImprovements().Has(IgnoreLocalBadBlocks) || RestartSafety.Has(IgnoreLocalBadBlocks) || NodeDefaults.Has(IgnoreLocalBadBlocks) {
		t.Fatal("selection changed existing defaults or bit order")
	}
	if k, ok := ParseImprovement("ignore_local_bad_blocks"); !ok || k != IgnoreLocalBadBlocks {
		t.Fatal("ignore_local_bad_blocks is not named")
	}
}

// With ignore_local_bad_blocks the environment answers IsBadBlock without
// the records of local causes, so a decided block whose import failed for a
// local reason is not bad to the core. The commit watchdog must not wait
// for a bad-block result that will not come: after the failed import, the
// next round timeout starts round r+1 with its ROUND-CHANGE, as the round
// timeout of the reference does, and the lock on the block is kept.
func TestIgnoreLocalBadBlocksWatchdogFailedImport(t *testing.T) {
	flags := ImprovementSet(0).With(WatchCommittedImport).With(IgnoreLocalBadBlocks)
	h, b := importHarness(t, flags)

	// While the import is pending the watchdog waits, as without the
	// option for a block that is not bad.
	for range 2 {
		h.roundTimeout()
		h.wantView(10, 0, Committed)
		if len(h.broadcasts()) != 0 || len(outputsOf[ArmTimer](h.out)) != 1 {
			t.Fatal("pending import did not renew the monitor", h.out)
		}
	}

	if out := h.step(boundImportResult(b, errors.New("local import failure"))); len(out) != 0 {
		t.Fatal("failed import acted before the round timeout", out)
	}
	h.wantView(10, 0, Committed)

	h.roundTimeout()
	h.wantView(10, 1, AcceptRequest)
	if bs := h.broadcasts(); len(bs) != 1 || bs[0].Msg.Code != codec.CodeRoundChange {
		t.Fatal("no ROUND-CHANGE after the failed import", bs)
	}
	if v := h.vars(); v.LockedBlock == nil || *v.LockedBlock != blockHash(b) {
		t.Fatal("the lock on a block that is not bad was released")
	}
	timeout := false
	for _, e := range outputsOf[Event](h.out) {
		if e.Record.Kind == event.RoundEnter && e.Record.Fields["cause"] == event.CauseTimeout {
			timeout = true
		}
	}
	if !timeout {
		t.Fatal("round r+1 was not entered by the round timeout")
	}
}

// The guard changes nothing else: without the option a failed import of a
// block that is not bad keeps the watchdog waiting (the head may still
// arrive by synchronisation), a bad block is released as before, and a
// successful import cancels the monitor.
func TestIgnoreLocalBadBlocksWatchdogUnchanged(t *testing.T) {
	h, b := importHarness(t, ImprovementSet(0).With(WatchCommittedImport))
	h.step(boundImportResult(b, errors.New("import failure")))
	for range 2 {
		h.roundTimeout()
		h.wantView(10, 0, Committed)
		if len(h.broadcasts()) != 0 {
			t.Fatal("watchdog without the option left the decided view")
		}
	}

	for _, flags := range []ImprovementSet{ImprovementSet(0).With(WatchCommittedImport), ImprovementSet(0).With(WatchCommittedImport).With(IgnoreLocalBadBlocks)} {
		for _, result := range []bool{false, true} {
			h, b := importHarness(t, flags)
			h.env.bad[blockHash(b)] = true
			if result {
				h.step(boundImportResult(b, errors.New("import failure")))
			}
			h.roundTimeout()
			h.wantView(10, 1, AcceptRequest)
			if h.vars().LockedBlock != nil || len(h.broadcasts()) != 1 {
				t.Fatal("bad block not released", flags.Names(), result)
			}
		}

		h, b := importHarness(t, flags)
		gen := h.s.gen[RoundTimer]
		h.step(boundImportResult(b, nil))
		if h.s.roundLive {
			t.Fatal("success did not cancel the monitor")
		}
		if len(h.step(Timeout{Kind: RoundTimer, Gen: gen})) != 0 {
			t.Fatal("queued timer changed a completed import")
		}
		h.wantView(10, 0, Committed)
	}
}
