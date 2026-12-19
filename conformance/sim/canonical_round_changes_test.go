package sim

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/consensus"
	"github.com/0xmhha/wbft/internal/fsys"
	"github.com/0xmhha/wbft/observe/journal"
)

// Honest nodes send only canonical ROUND-CHANGEs: in scenarios with round
// changes, prepared blocks, bad blocks and restarts, every received
// ROUND-CHANGE frame passes the rule, and a network whose nodes all run
// require_canonical_round_changes ignores none of them and decides the same
// chain in the same rounds as without the option.
func TestRequireCanonicalRoundChangesHonestNetwork(t *testing.T) {
	keys := testValidators(t, 7)
	// Seed 3 of partition_heal and seed 2 of bad_block_after_commit send
	// ROUND-CHANGEs with a prepared block; -short runs only those.
	seeds := map[string][]int64{"partition_heal": {3}, "bad_block_after_commit": {2}}
	if !testing.Short() {
		seeds = map[string][]int64{"proposer_stop": {0, 1}, "two_proposers_stop": {0, 1}, "partition_heal": {0, 1, 2, 3}, "bad_block": {0, 1}, "bad_block_after_commit": {0, 1, 2, 3}}
	}
	received, frames, prepared := 0, 0, 0
	// roundChangeFrames checks every received ROUND-CHANGE frame of the
	// journals against the rule directly and counts those with a prepared
	// block.
	roundChangeFrames := func(name string, res *Result) {
		for _, files := range res.Journals {
			fs := fsys.NewMem()
			_ = fs.MkdirAll("/j", 0o700)
			for file, data := range files {
				f, _ := fs.OpenFile(filepath.Join("/j", file), os.O_WRONLY|os.O_CREATE, 0o600)
				_, _ = f.Write(data)
				_ = f.Close()
			}
			recs, err := journal.ReadAll(fs, "/j")
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range recs {
				m, ok := r.Body.(*journal.MsgRec)
				if !ok || m.Dir != journal.In || m.Code != uint64(codec.CodeRoundChange) {
					continue
				}
				rc, err := codec.DecodeMessage(codec.CodeRoundChange, m.Payload)
				if err != nil {
					continue
				}
				frames++
				if rc.PreparedBlock != nil {
					prepared++
				}
				if reason, ok := consensus.CheckInboundEncoding(consensus.ImprovementSet(0).With(consensus.RequireCanonicalRoundChanges), m.Payload, rc); !ok {
					t.Fatal(name, "received honest ROUND-CHANGE fails the rule", reason)
				}
			}
		}
	}
	for _, tpl := range Bundle() {
		for _, seed := range seeds[tpl.Name] {
			var baseline *Result
			for _, on := range []bool{false, true} {
				sc := tpl.Make(seed, keys)
				if on {
					for len(sc.Nodes) < len(sc.Validators) {
						sc.Nodes = append(sc.Nodes, DefaultNode())
					}
					for i := range sc.Nodes {
						sc.Nodes[i].Options.Improvements = sc.Nodes[i].Options.Improvements.With(consensus.RequireCanonicalRoundChanges)
					}
				}
				result, err := Run(context.Background(), sc, Output{})
				if err != nil || len(result.Violations) != 0 {
					t.Fatal(tpl.Name, seed, on, err, result.Violations)
				}
				roundChanges, ignored := 0, 0
				for _, raw := range result.Events {
					for _, line := range bytes.Split(raw, []byte("\n")) {
						if bytes.Contains(line, []byte(`"kind":"MSG_OUTCOME"`)) && bytes.Contains(line, []byte(`"code":21`)) {
							roundChanges++
						}
						if bytes.Contains(line, []byte(`"reason":"noncanonical"`)) {
							ignored++
						}
					}
				}
				if !on {
					baseline = result
					received += roundChanges
					roundChangeFrames(tpl.Name, result)
					t.Log(tpl.Name, seed, "ROUND-CHANGE outcomes", roundChanges)
					continue
				}
				if ignored != 0 || len(result.Chain) != len(baseline.Chain) || len(result.Rounds) != len(baseline.Rounds) {
					t.Fatal(tpl.Name, seed, "honest ROUND-CHANGEs ignored or chain changed", ignored, len(result.Chain), len(baseline.Chain))
				}
				for h, r := range baseline.Rounds {
					if result.Rounds[h] != r {
						t.Fatal(tpl.Name, seed, "round of height changed", h, r, result.Rounds[h])
					}
				}
				for i, b := range result.Chain {
					got, err := codec.EncodeBlock(b)
					if err != nil {
						t.Fatal(err)
					}
					want, err := codec.EncodeBlock(baseline.Chain[i])
					if err != nil {
						t.Fatal(err)
					}
					if !bytes.Equal(got, want) {
						t.Fatal(tpl.Name, seed, "block changed", i)
					}
				}
			}
		}
	}
	t.Log("ROUND-CHANGE outcomes", received, "frames", frames, "with a prepared block", prepared)
	if received == 0 || prepared == 0 {
		t.Fatal("no ROUND-CHANGE, or none with a prepared block, received", received, prepared)
	}
}
