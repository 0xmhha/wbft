package sim

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/consensus"
	"github.com/0xmhha/wbft/consensus/inputlog"
	"github.com/0xmhha/wbft/consensus/runner"
	"github.com/0xmhha/wbft/types"
)

// earlyRoundChange returns how long four validators take for height 4 after
// height 3 took round rounds. The last validator decides height 3 alone and is
// away until the others wait in that round. The first slow of them need as long
// for the new head as the retry timer runs. So its expiry is queued before the
// head, and without CancelStaleRetries it sends a ROUND-CHANGE for that round
// of height 4. With away the last validator is away again after it gave the
// block to the others.
func earlyRoundChange(t *testing.T, round, limit uint64, slow int, away, cancel bool) (time.Duration, *Result) {
	t.Helper()
	sc := Scenario{Name: "early_round_change", Seed: 1, Validators: testValidators(t, 4), Until: Stop{Duration: 3 * time.Hour},
		DefaultLink: Link{Delay: []time.Duration{20 * time.Millisecond}}}
	if limit > 0 {
		sc.Params.MaxRequestTimeoutSeconds = &limit
	}
	for i := range sc.Validators {
		spec := DefaultNode()
		if cancel {
			spec.Options.Improvements = spec.Options.Improvements.With(consensus.CancelStaleRetries)
		}
		if i < slow {
			spec.Processing = &ProcessingProfile{Workers: 1, Costs: []ProcessingCost{
				{Phase: runner.ProcessingCore, Kind: inputlog.KindNewHead, Samples: []time.Duration{2 * time.Second}}}}
		}
		sc.Nodes = append(sc.Nodes, spec)
	}
	s, err := newSimulation(sc)
	if err != nil {
		t.Fatal(err)
	}
	last, others := s.nodes[3], s.nodes[:3]
	stored := func(h uint64) bool {
		for _, n := range others {
			if n.head() < h {
				return false
			}
		}
		return true
	}
	alone := true
	s.probe.lostMessage = func(dst *node, code uint64, _ []byte) bool {
		return alone && code == uint64(codec.CodeCommit) && dst != last && dst.head() == 2
	}
	s.probe.lostBlock = func(_, dst *node, b *types.Block) bool { return alone && dst != last && index(b.Header) == 3 }
	var begin time.Duration
	steps := []func() bool{
		func() bool {
			if last.head() < 3 {
				return false
			}
			last.stop()
			var cut [][2]types.Address
			for i, a := range others {
				for _, b := range others[i+1:] {
					cut = append(cut, [2]types.Address{a.v.address, b.v.address})
				}
			}
			s.sc.Partitions = []Partition{{From: s.l.c.Mono(), To: sc.Until.Duration, Cut: cut}}
			return true
		},
		func() bool {
			for _, n := range others {
				if n.head() != 2 || n.r.Vars().View.Round.Cmp(types.RoundFromUint64(round)) != 0 {
					return false
				}
			}
			alone = false
			last.start()
			return true
		},
		func() bool {
			if !stored(3) {
				return false
			}
			s.sc.Partitions = nil
			if away {
				last.stop()
			}
			begin = s.l.c.Mono()
			return true
		},
		func() bool { return stored(4) },
	}
	s.probe.finished = func() bool {
		for len(steps) > 0 && steps[0]() {
			steps = steps[1:]
		}
		return len(steps) == 0
	}
	if err := s.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(steps) > 0 {
		t.Fatalf("%d steps of the scenario did not happen", len(steps))
	}
	res := s.result()
	for _, v := range res.Violations {
		t.Errorf("violation: %s", v)
	}
	return s.l.c.Mono() - begin, res
}

// Validators that have sent a ROUND-CHANGE for the round of the last height at
// the start of a height vote from that round on. The others follow F+1 of
// them, but drop a ROUND-CHANGE for a round that is more than ten ahead. Then
// the height waits until the round timers reach the round.
func TestEarlyRoundChange(t *testing.T) {
	for _, tt := range []struct {
		round  uint64
		cancel bool
		waits  bool
	}{{10, false, false}, {11, false, true}, {11, true, false}} {
		t.Run(fmt.Sprintf("round %d, stale retries cancelled %t", tt.round, tt.cancel), func(t *testing.T) {
			took, res := earlyRoundChange(t, tt.round, 10, 3, false, tt.cancel)
			if waits := took > time.Minute; waits != tt.waits || !waits && took > 5*time.Second {
				t.Errorf("height 4 took %s", took)
			}
			want := tt.round
			if tt.cancel {
				want = 0
			}
			if res.Rounds[4] != want {
				t.Errorf("height 4 decided in round %d, want %d", res.Rounds[4], want)
			}
			t.Logf("height 4 took %s, refusals %d", took, res.Refusals)
		})
	}
}
