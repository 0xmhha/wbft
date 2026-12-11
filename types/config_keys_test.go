package types

import (
	"slices"
	"testing"
)

// TestUnusedChainConfigKeys reports the consensus-looking keys of a chain
// configuration that no node reads, and not the keys it reads in any case,
// nor the execution layer's keys.
func TestUnusedChainConfigKeys(t *testing.T) {
	for _, c := range []struct {
		raw  string
		want []string
	}{
		{`{"chainId":1,"londonBlock":0,"anzeon":{"wbft":{"requestTimeoutSeconds":2,"blockPeriodSeconds":1,"epochLength":10,"proposerPolicy":0},"init":{},"systemContracts":{}},"transitions":[{"block":5,"blockPeriodSeconds":2}],"wbftRules":{}}`, nil},
		{`{"anzeon":{"wbft":{"BlockPeriodSeconds":1,"REQUESTTIMEOUTSECONDS":2}},"Transitions":[{"Block":5,"EpochLength":4}]}`, nil},
		{`{"qbft":{},"Istanbul":{},"anzeon":{"wbft":{"blockPeriodSeconds":1,"emptyBlockPeriodSeconds":5},"extra":1},
			"transitions":[{"block":5,"ceil2Nby3Block":0},{"block":6,"2FPlus1Enabled":true,"validatorselectionmode":"x","blockPeriodSeconds":2}]}`,
			[]string{"Istanbul", "qbft", "anzeon.extra", "anzeon.wbft.emptyBlockPeriodSeconds", "transitions[0].ceil2Nby3Block",
				"transitions[1].2FPlus1Enabled", "transitions[1].validatorselectionmode"}},
		{`{"anzeon":1,"transitions":{"block":1}}`, nil},
	} {
		got, err := UnusedChainConfigKeys([]byte(c.raw))
		if err != nil || !slices.Equal(got, c.want) {
			t.Errorf("%s:\n got %q %v\nwant %q", c.raw, got, err, c.want)
		}
	}
	if _, err := UnusedChainConfigKeys([]byte(`[`)); err == nil {
		t.Error("malformed configuration accepted")
	}
}
