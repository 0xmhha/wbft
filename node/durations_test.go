package node

import (
	"errors"
	"math/big"
	"testing"

	"github.com/0xmhha/wbft/types"
)

// A start refuses time settings that cannot be converted to a duration
// (above 2^63 - 1 nanoseconds), in the base configuration and in a
// transition, and accepts the largest values that can. A request timeout
// whose conversion to milliseconds wraps is refused, and so is a future
// block allowance above the longest duration in seconds.
func TestStartRefusesUntimeableDurations(t *testing.T) {
	const maxSeconds, maxMs = uint64(9_223_372_036), uint64(9_223_372_036_854)
	u := func(v uint64) *uint64 { return &v }
	transition := func(w types.WBFTParams) []types.Transition {
		return []types.Transition{{Block: big.NewInt(6), WBFT: &w}}
	}
	for _, c := range []struct {
		name    string
		base    types.WBFTParams
		changes []types.Transition
		refuse  bool
	}{
		{"ordinary", types.WBFTParams{RequestTimeoutSeconds: 2, BlockPeriodSeconds: 1}, nil, false},
		{"largest-period", types.WBFTParams{BlockPeriodSeconds: maxSeconds}, nil, false},
		{"period", types.WBFTParams{BlockPeriodSeconds: maxSeconds + 1}, nil, true},
		{"largest-timeout", types.WBFTParams{RequestTimeoutSeconds: maxMs / 1000}, nil, false},
		{"timeout", types.WBFTParams{RequestTimeoutSeconds: maxMs/1000 + 1}, nil, true},
		{"wrapped-timeout", types.WBFTParams{RequestTimeoutSeconds: (1<<64-1)/1000 + 1}, nil, true},
		{"wrapped-to-zero-timeout", types.WBFTParams{RequestTimeoutSeconds: 1 << 61}, nil, true},
		{"largest-future-allowance", types.WBFTParams{AllowedFutureBlockTime: maxSeconds}, nil, false},
		{"future-allowance", types.WBFTParams{AllowedFutureBlockTime: maxSeconds + 1}, nil, true},
		{"halting-future-allowance", types.WBFTParams{AllowedFutureBlockTime: 18_446_744_000}, nil, true},
		{"largest-cap", types.WBFTParams{MaxRequestTimeoutSeconds: u(maxSeconds)}, nil, false},
		{"cap", types.WBFTParams{MaxRequestTimeoutSeconds: u(maxSeconds + 1)}, nil, true},
		{"transition-period", types.WBFTParams{}, transition(types.WBFTParams{BlockPeriodSeconds: maxSeconds + 1}), true},
		{"transition-timeout", types.WBFTParams{}, transition(types.WBFTParams{RequestTimeoutSeconds: maxMs/1000 + 1}), true},
		{"transition-wrapped-timeout", types.WBFTParams{}, transition(types.WBFTParams{RequestTimeoutSeconds: 2 << 61}), true},
		{"transition-cap", types.WBFTParams{}, transition(types.WBFTParams{MaxRequestTimeoutSeconds: u(maxSeconds + 1)}), true},
		{"transition-largest", types.WBFTParams{}, transition(types.WBFTParams{BlockPeriodSeconds: maxSeconds, RequestTimeoutSeconds: maxMs / 1000, MaxRequestTimeoutSeconds: u(maxSeconds)}), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			policy := uint64(0)
			base := c.base
			base.EpochLength, base.ProposerPolicy = 4, &policy
			for i := range c.changes {
				c.changes[i].WBFT.EpochLength = 0
			}
			cfg := types.NewConfig(base, c.changes, types.GenesisInit{Validators: []types.Address{{1}}, BLSPublicKeys: [][]byte{{1}}}, nil)
			err := checkChainConfig(cfg)
			if (err != nil) != c.refuse || err != nil && !errors.Is(err, ErrStartRefused) {
				t.Fatalf("refused %v, want %v", err, c.refuse)
			}
		})
	}
}
