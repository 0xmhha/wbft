package sim

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/0xmhha/wbft/chain/validator"
	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/types"
)

// Builders that assemble their block during the core step that asks for it
// propose valid blocks at every height, also where the order of the validators
// has just changed: every height is decided in round 0 and no node refuses a
// proposal. The blocks still carry late votes for their parents.
func TestEagerBuildersOverEpochs(t *testing.T) {
	if testing.Short() {
		// The race-enabled short run of this package is near its time limit;
		// the simulation job runs this test without -short.
		t.Skip("simulation runs without -short")
	}
	var delays []time.Duration
	for ms := 5; ms < 125; ms += 3 {
		delays = append(delays, time.Duration(ms)*time.Millisecond)
	}
	for _, domain := range []bool{false, true} {
		t.Run(map[bool]string{false: "plain", true: "round-change domain"}[domain], func(t *testing.T) {
			// Blocks 4 and 8 change the order; blocks 6 and 10 are the first
			// whose parent has the new order.
			sc := Scenario{Name: "eager-build", Seed: 1, Validators: addressedValidators(t, 7), DefaultLink: Link{Delay: delays},
				Params: Params{RequestTimeoutSeconds: 2, BlockPeriodSeconds: 1, EpochLength: 4}, Until: Stop{Height: 11, Duration: time.Minute}}
			if domain {
				sc.Params.RuleActivations = map[types.RuleName]string{types.RoundChangeDomainRule: "3"}
			}
			s, err := newSimulation(sc)
			if err != nil {
				t.Fatal(err)
			}
			s.probe.eagerBuild = true
			if err := s.run(context.Background()); err != nil {
				t.Fatal(err)
			}
			res := s.result()
			if len(res.Violations) != 0 {
				t.Fatal(res.Violations)
			}
			for a, files := range res.Rejections {
				for _, b := range files {
					if len(b) != 0 {
						t.Errorf("node %x refused a proposal: %s", a[:4], b)
					}
				}
			}
			for h, round := range res.Rounds {
				if round != 0 {
					t.Errorf("height %d was decided in round %d", h, round)
				}
			}
			chain, late, changes := s.nodes[0].app.chain, 0, 0
			var before []types.Address
			for _, b := range res.Chain[1:] {
				h := b.Header
				x, err := codec.DecodeConsensusExtra(h)
				if err != nil {
					t.Fatal(err)
				}
				parent, err := codec.DecodeConsensusExtra(chain.HeaderByHash(h.ParentHash))
				if err != nil {
					t.Fatal(err)
				}
				if parent.CommittedSeal != nil {
					late += len(x.PrevCommittedSeal.Sealers.Sealers()) - len(parent.CommittedSeal.Sealers.Sealers())
				}
				set, err := validator.ValidatorsAt(chain, s.nodes[0].cfg, h.Number, h.ParentHash, nil)
				if err != nil {
					t.Fatal(err)
				}
				if before != nil && !slices.Equal(set.Addresses(), before) {
					changes++
				}
				before = set.Addresses()
			}
			if late == 0 || changes != 2 {
				t.Errorf("%d late votes in the blocks, %d changes of the order", late, changes)
			}
		})
	}
}
