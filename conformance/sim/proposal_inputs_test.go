package sim

import (
	"context"
	"testing"

	"github.com/0xmhha/wbft/consensus"
	"github.com/0xmhha/wbft/types"
)

// A node that selects the merged previous-seal check builds its proposals
// with that check, as a node built from the node package does; other nodes
// keep the unchecked merge.
func TestProposalInputsSelectMergedPrevSealCheck(t *testing.T) {
	for _, flags := range []consensus.ImprovementSet{0, consensus.RestartSafety, consensus.RestartSafety.With(consensus.VerifyMergedPrevSeals)} {
		a := &app{n: &node{spec: NodeSpec{Options: consensus.Options{Improvements: flags}}}}
		in := a.proposalInputs(types.HeightFromUint64(2), nil, nil)
		if in.VerifyMergedPrevSeals != flags.Has(consensus.VerifyMergedPrevSeals) {
			t.Errorf("improvements %v: VerifyMergedPrevSeals = %v", flags.Names(), in.VerifyMergedPrevSeals)
		}
	}
}

// Nodes that check the merged previous seals decide every height of the
// normal and epoch-change scenarios, alone and mixed with nodes that do not.
func TestMergedPrevSealCheckSimulation(t *testing.T) {
	if testing.Short() {
		// The race-enabled short run of this package is near its time limit;
		// the simulation job runs this test without -short.
		t.Skip("simulation sweep runs without -short")
	}
	keys := testValidators(t, 7)
	for _, tpl := range []Template{{"normal", 4, normal}, {"epoch_change", 6, epochChange}} {
		for _, mixed := range []bool{false, true} {
			for seed := int64(0); seed < int64(2); seed++ {
				sc := tpl.Make(seed, keys)
				for i := range sc.Validators {
					spec := DefaultNode()
					if i < len(sc.Nodes) {
						spec = sc.Nodes[i]
					}
					if !mixed || i%2 == 0 {
						spec.Options.Improvements = spec.Options.Improvements.With(consensus.VerifyMergedPrevSeals)
					}
					if i < len(sc.Nodes) {
						sc.Nodes[i] = spec
					} else {
						sc.Nodes = append(sc.Nodes, spec)
					}
				}
				res, err := Run(context.Background(), sc, Output{})
				if err != nil || len(res.Violations) != 0 {
					t.Fatalf("%s mixed=%v seed %d: %v %v", tpl.Name, mixed, seed, err, res.Violations)
				}
			}
		}
	}
}
