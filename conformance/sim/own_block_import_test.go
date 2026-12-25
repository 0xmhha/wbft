package sim

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/0xmhha/wbft/consensus"
	"github.com/0xmhha/wbft/types"
)

// A decided block fails import at every node. The nodes that did not build it
// record it as bad and release their lock. The test compares two applications:
// one records the block at its proposer too, the other does not, because the
// proposer writes the block it built without executing it again.
//
// With the record the height is decided in round 1, also with one of the four
// validators offline. Without it the proposer alone stays locked on the block
// and names it in every ROUND-CHANGE. With one validator offline every quorum
// needs the proposer, so every later round proposes the refused block again and
// the height makes no progress. The local options do not change this. It is why
// app.Application asks for the record on every import path. A change of this
// boundary must update this test.
func TestFailedImportOfOwnBlock(t *testing.T) {
	if testing.Short() {
		// The race-enabled short run of this package is near its time limit;
		// the simulation job runs this test without -short.
		t.Skip("simulation runs without -short")
	}
	vs := testValidators(t, 4)
	first, proposer := round0Proposer(t, vs, 1), round0Proposer(t, vs, 2)
	var offline types.Address
	for _, v := range vs {
		if a := addrOf(v); a != first && a != proposer {
			offline = a
		}
	}
	for _, flags := range []consensus.ImprovementSet{
		0,
		consensus.ImprovementSet(0).With(consensus.WatchCommittedImport).With(consensus.IgnoreLocalBadBlocks),
	} {
		for _, tt := range []struct {
			name              string
			offline, noRecord bool
			progress          bool
		}{
			{"recorded", false, false, true},
			{"recorded, one offline", true, false, true},
			{"not recorded", false, true, true},
			{"not recorded, one offline", true, true, false},
		} {
			t.Run(strings.Join(append([]string{"default"}, flags.Names()...), "+")+"/"+tt.name, func(t *testing.T) {
				sc := Scenario{Name: "own_block_import", Seed: 1, Validators: vs, Until: Stop{Height: 4, Duration: 5 * time.Minute},
					App: AppModel{FailedImports: []FailedImport{{Height: 2, Proposer: proposer, NoRecordAtProposer: tt.noRecord}}}}
				enableOnAll(&sc, flags)
				if tt.offline {
					sc.Schedule = []NodeEvent{{Node: offline, Action: ActionStop}}
				}
				res, err := Run(context.Background(), sc, Output{})
				if err != nil {
					t.Fatal(err)
				}
				for _, v := range res.Violations {
					if v.Kind != "progress" {
						t.Errorf("violation %v", v)
					}
				}
				for i, head := range res.Heads {
					if tt.offline && addrOf(vs[i]) == offline {
						continue
					}
					if tt.progress && head < sc.Until.Height || !tt.progress && head != 1 {
						t.Fatalf("heads %v, want progress %v", res.Heads, tt.progress)
					}
				}
				if tt.progress && !tt.noRecord && res.Rounds[2] != 1 {
					t.Errorf("height 2 decided in round %d, want 1", res.Rounds[2])
				}
				if tt.progress && res.Chain[2].Header.Coinbase == proposer {
					t.Error("the block that failed import was decided again")
				}
			})
		}
	}
}
