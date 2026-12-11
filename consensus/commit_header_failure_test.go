package consensus

import (
	"testing"

	"github.com/0xmhha/wbft/types"
)

// commitHeaderFailure decides block b in view (10, 0) with a CommitHeader
// that fails, on a node with the improvements set.
func commitHeaderFailure(t *testing.T, set ImprovementSet) *harness {
	t.Helper()
	h := newHarness(t, 4, 1)
	h.s = NewState(Options{Config: h.cfg, Self: h.addrs[1], Improvements: set})
	h.env.finalizeFail = true
	h.start()
	b := h.proposal(1)
	h.reachPrepared(b)
	h.selfDeliver(h.broadcasts()[0])
	h.deliver(0, h.commit(0, view(10, 0), b))
	h.deliver(2, h.commit(2, view(10, 0), b))
	h.expect(Process, rowCommitFinalFail, true)
	return h
}

// With advance_on_commit_header_failure, a decided header that cannot be
// assembled moves the node to the next round, as a round timeout does: it
// sends ROUND-CHANGE (h, r+1) and the retry repeats that ROUND-CHANGE, with
// the prepared round below its round.
func TestAdvanceOnCommitHeaderFailureMovesRound(t *testing.T) {
	h := commitHeaderFailure(t, ImprovementSet(0).With(AdvanceOnCommitHeaderFailure))
	h.wantView(10, 1, AcceptRequest)
	bs := h.broadcasts()
	if len(bs) != 1 || bs[0].Msg.View.Cmp(view(10, 1)) != 0 {
		t.Fatalf("round change %+v", bs)
	}
	var retry ArmTimer
	for _, a := range outputsOf[ArmTimer](h.out) {
		if a.Kind == RetryTimer {
			retry = a
		}
	}
	if retry.Kind != RetryTimer || retry.Round.Cmp(types.RoundFromUint64(1)) != 0 {
		t.Fatalf("retry %+v", retry)
	}
	h.step(Timeout{Kind: RetryTimer, Round: retry.Round, Gen: retry.Gen})
	bs = h.broadcasts()
	if len(bs) != 1 || bs[0].Msg.View.Cmp(view(10, 1)) != 0 || bs[0].Msg.PreparedRound == nil || !bs[0].Msg.PreparedRound.IsZero() {
		t.Fatalf("retry round change %+v", bs)
	}
}

// Without the option the reference behavior stays: ROUND-CHANGE (h, r+1)
// from view (h, r) in Committed, also with advance_on_commit_failure, which
// covers only a failed import.
func TestAdvanceOnCommitHeaderFailureOffKeepsReference(t *testing.T) {
	for _, set := range []ImprovementSet{0, ImprovementSet(0).With(AdvanceOnCommitFailure).With(WatchCommittedImport)} {
		h := commitHeaderFailure(t, set)
		h.wantView(10, 0, Committed)
		if bs := h.broadcasts(); len(bs) != 1 || bs[0].Msg.View.Cmp(view(10, 1)) != 0 {
			t.Fatalf("%v: round change %+v", set.Names(), bs)
		}
	}
}

func TestAdvanceOnCommitHeaderFailureRegistration(t *testing.T) {
	if AdvanceOnCommitHeaderFailure != Allow32ByteVanity+1 || !KnownImprovements().Has(AdvanceOnCommitHeaderFailure) || RestartSafety.Has(AdvanceOnCommitHeaderFailure) {
		t.Fatal("selection changed existing defaults or bit order")
	}
	if k, ok := ParseImprovement("advance_on_commit_header_failure"); !ok || k != AdvanceOnCommitHeaderFailure {
		t.Fatal("advance_on_commit_header_failure is not named")
	}
}
