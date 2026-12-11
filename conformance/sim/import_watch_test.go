package sim

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/0xmhha/wbft/consensus"
	"github.com/0xmhha/wbft/observe/event"
)

func TestImportWatchdogNormalSimulation(t *testing.T) {
	for _, configuration := range []string{"legacy", "all", "mixed"} {
		for _, delayed := range []bool{false, true} {
			t.Run(configuration+map[bool]string{false: "_normal", true: "_bounded_import_delay"}[delayed], func(t *testing.T) {
				sc := timingCompatibilityScenario(t, 7)
				sc.Schedule = nil
				sc.Until.Duration = 2 * time.Minute
				if delayed {
					sc.App.ImportDelay = []time.Duration{time.Second}
				}
				for i := range sc.Nodes {
					if configuration == "all" || configuration == "mixed" && i%2 == 0 {
						sc.Nodes[i].Options.Improvements = sc.Nodes[i].Options.Improvements.With(consensus.WatchCommittedImport).With(consensus.AdvanceOnCommitFailure)
					}
				}
				result, err := Run(context.Background(), sc, Output{})
				if err != nil || len(result.Violations) != 0 {
					t.Fatal(err, result.Violations)
				}
				for _, head := range result.Heads {
					if head < sc.Until.Height {
						t.Fatal("ordinary delayed import did not progress", result.Heads)
					}
				}
			})
		}
	}
}

// This larger delay pins a known progress boundary separately from the
// normal progress cases. Partial deployment does not close that boundary.
func TestImportWatchdogSlowImportBoundary(t *testing.T) {
	for _, configuration := range []string{"legacy", "all", "mixed"} {
		t.Run(configuration, func(t *testing.T) {
			sc := timingCompatibilityScenario(t, 7)
			sc.Schedule = nil
			sc.App.ImportDelay = []time.Duration{3 * time.Second}
			sc.Until.Duration = 2 * time.Minute
			for i := range sc.Nodes {
				if configuration == "all" || configuration == "mixed" && i%2 == 0 {
					sc.Nodes[i].Options.Improvements = sc.Nodes[i].Options.Improvements.With(consensus.WatchCommittedImport).With(consensus.AdvanceOnCommitFailure)
				}
			}
			result, err := Run(context.Background(), sc, Output{})
			if err != nil {
				t.Fatal(err)
			}
			if configuration == "all" {
				if len(result.Violations) != 0 {
					t.Fatal(result.Violations)
				}
				for _, head := range result.Heads {
					if head < sc.Until.Height {
						t.Fatal("enabled monitor did not progress", result.Heads)
					}
				}
				return
			}
			if len(result.Violations) != len(sc.Nodes) {
				t.Fatal("known boundary changed", result.Violations)
			}
			for _, violation := range result.Violations {
				if violation.Kind != "progress" {
					t.Fatal("unexpected non-progress violation", violation)
				}
			}
			for _, head := range result.Heads {
				if head != 1 {
					t.Fatal("known baseline progress changed", result.Heads)
				}
			}
			t.Logf("known progress boundary retained: configuration=%s heads=%v; not a liveness acceptance", configuration, result.Heads)
		})
	}
}

// enableOnAll adds flags to every node of the scenario and keeps the node
// specifications the scenario already has.
func enableOnAll(sc *Scenario, flags consensus.ImprovementSet) {
	for i := range sc.Validators {
		if i == len(sc.Nodes) {
			sc.Nodes = append(sc.Nodes, DefaultNode())
		}
		sc.Nodes[i].Options.Improvements |= flags
	}
}

// failedCommitResults counts the COMMIT_RESULT events that report a failed
// import to the core.
func failedCommitResults(t *testing.T, res *Result) int {
	t.Helper()
	failed := 0
	for _, raw := range res.Events {
		for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			var r struct {
				Kind event.Kind `json:"kind"`
				OK   *bool      `json:"ok"`
			}
			if err := json.Unmarshal([]byte(line), &r); err != nil {
				t.Fatal(err)
			}
			if r.Kind == event.CommitResult && r.OK != nil && !*r.OK {
				failed++
			}
		}
	}
	return failed
}

// A decided block whose import fails after the commit call must not stall
// nodes that watch the committed import. The commit result reaches the core
// only when the import completes, as from the commit goroutine of a node, so
// the core learns of the failure and leaves the decided view.
func TestImportWatchdogFailedImportAfterCommit(t *testing.T) {
	if testing.Short() {
		// The race-enabled short run of this package is near its time limit;
		// the simulation job runs this test without -short.
		t.Skip("simulation runs without -short")
	}
	vs := testValidators(t, 4)
	p := round0Proposer(t, vs, 2)
	for _, flags := range []consensus.ImprovementSet{
		consensus.ImprovementSet(0).With(consensus.WatchCommittedImport),
		consensus.ImprovementSet(0).With(consensus.WatchCommittedImport).With(consensus.AdvanceOnCommitFailure),
	} {
		for _, delay := range []time.Duration{0, 4 * time.Second} {
			t.Run(strings.Join(flags.Names(), "+")+"/"+delay.String(), func(t *testing.T) {
				sc := Scenario{Name: "bad_block_after_commit", Seed: 1, Validators: vs, Until: Stop{Height: 4, Duration: 2 * time.Minute},
					App: AppModel{FailedImports: []FailedImport{{Height: 2, Proposer: p, Delay: delay}}}}
				enableOnAll(&sc, flags)
				res, err := Run(context.Background(), sc, Output{})
				if err != nil {
					t.Fatal(err)
				}
				if failedCommitResults(t, res) == 0 {
					t.Error("no core was told that the import failed")
				}
				if len(res.Violations) != 0 {
					t.Fatalf("violations %v (heads %v, rounds %v)", res.Violations, res.Heads, res.Rounds)
				}
				if res.Chain[2].Header.Coinbase == p {
					t.Error("the block that failed import was decided again")
				}
			})
		}
	}
}

// The bundle's bad_block_after_commit scenario progresses for every seed when
// every node watches the committed import.
func TestImportWatchdogBadBlockAfterCommitSeeds(t *testing.T) {
	if testing.Short() {
		// The race-enabled short run of this package is near its time limit;
		// the simulation job runs this test without -short.
		t.Skip("simulation runs without -short")
	}
	keys := testValidators(t, 7)
	for seed := int64(0); seed < int64(seedCount(t, 8)); seed++ {
		sc := badBlockAfterCommit(seed, keys)
		enableOnAll(&sc, consensus.ImprovementSet(0).With(consensus.WatchCommittedImport))
		res, err := Run(context.Background(), sc, Output{})
		if err != nil {
			t.Fatalf("seed %d: %v", seed, err)
		}
		if len(res.Violations) != 0 {
			t.Fatalf("seed %d: violations %v (heads %v)", seed, res.Violations, res.Heads)
		}
	}
}
