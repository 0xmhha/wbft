package sim

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/0xmhha/wbft/consensus"
)

// A decided block whose first import fails at every node for a local
// reason: every node records it as bad, and a later import would succeed.
// The height progresses with every configuration. Without
// ignore_local_bad_blocks the record releases the lock and another block is
// decided at the height; with it the lock is kept and the same block is
// decided again in a later round. With commit_watchdog as well, the failed
// import ends the watchdog's wait at the next round timeout.
func TestIgnoreLocalBadBlocksLocalImportFailure(t *testing.T) {
	if testing.Short() {
		// The race-enabled short run of this package is near its time limit;
		// the simulation job runs this test without -short.
		t.Skip("simulation runs without -short")
	}
	vs := testValidators(t, 4)
	p := round0Proposer(t, vs, 2)
	for _, flags := range []consensus.ImprovementSet{
		0,
		consensus.ImprovementSet(0).With(consensus.WatchCommittedImport),
		consensus.ImprovementSet(0).With(consensus.IgnoreLocalBadBlocks),
		consensus.ImprovementSet(0).With(consensus.WatchCommittedImport).With(consensus.IgnoreLocalBadBlocks),
	} {
		t.Run(strings.Join(append([]string{"default"}, flags.Names()...), "+"), func(t *testing.T) {
			sc := Scenario{Name: "local_import_failure", Seed: 1, Validators: vs, Until: Stop{Height: 4, Duration: 2 * time.Minute},
				App: AppModel{LocalFailedImports: []LocalFailedImport{{Height: 2, Proposer: p}}}}
			enableOnAll(&sc, flags)
			res, err := Run(context.Background(), sc, Output{})
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Violations) != 0 {
				t.Fatalf("violations %v (heads %v)", res.Violations, res.Heads)
			}
			for _, head := range res.Heads {
				if head < sc.Until.Height {
					t.Fatalf("no progress: heads %v", res.Heads)
				}
			}
			if failedCommitResults(t, res) == 0 && flags.Has(consensus.WatchCommittedImport) {
				t.Error("no core was told that the import failed")
			}
			again := hasTx(res.Chain[2].Body, localImportFail)
			if res.Rounds[2] == 0 || again != flags.Has(consensus.IgnoreLocalBadBlocks) {
				t.Fatalf("height 2: round %d, the failed block decided again %v", res.Rounds[2], again)
			}
		})
	}
}
