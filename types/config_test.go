package types

import (
	"errors"
	"math/big"
	"strings"
	"testing"
)

func TestCheckConsensusRules(t *testing.T) {
	for _, c := range []struct {
		cfg string
		ok  bool
	}{
		{`{"chainId":1}`, true},
		{`{"wbftRules":null}`, true},
		{`{"wbftRules":{"consensusRules":{},"featureRules":null,"govRules":{"x":1}}}`, true},
		{`{"wbftRules":{"consensusRules":{"rejectNumberJump":100}}}`, true},
		{`{"wbftRules":{"consensusRules":{"rejectNumberJump":null}}}`, true},
		{`{"wbftRules":{"consensusRules":{"rejectNumberJump":-1}}}`, false},
		{`{"wbftRules":{"consensusRules":{"rejectNumberJump":1.5}}}`, false},
		{`{"wbftRules":{"consensusRules":{"rejectNumberJump":"1"}}}`, false},
		{`{"wbftRules":{"consensusRules":{"rejectNumberJump":1e2}}}`, false},
		{`{"wbftRules":{"consensusRules":{"unknown":null}}}`, false},
		{`{"wbftRules":{"featureRules":{"anything":null}}}`, false},
		{`{"wbftRules":{"consensusRules":[1]}}`, false},
	} {
		if err := CheckConsensusRules([]byte(c.cfg)); (err == nil) != c.ok {
			t.Errorf("%s: %v, want ok=%v", c.cfg, err, c.ok)
		}
	}
}

// TestCheckDurations accepts the largest time settings a node can convert to
// a duration and refuses the next value, in the base and in transitions. A
// request timeout whose conversion to milliseconds wraps modulo 2^64 is
// refused by its value in seconds, also when the wrapped product is 0 or
// small.
func TestCheckDurations(t *testing.T) {
	u := func(v uint64) *uint64 { return &v }
	if MaxDurationSeconds != 9_223_372_036 || MaxDurationMs != 9_223_372_036_854 {
		t.Fatalf("bounds %d %d", MaxDurationSeconds, MaxDurationMs)
	}
	for _, c := range []struct {
		base  WBFTParams
		tr    *WBFTParams
		field string
	}{
		{WBFTParams{RequestTimeoutSeconds: MaxDurationMs / 1000, BlockPeriodSeconds: MaxDurationSeconds, MaxRequestTimeoutSeconds: u(MaxDurationSeconds)}, nil, ""},
		{WBFTParams{RequestTimeoutSeconds: MaxDurationMs/1000 + 1}, nil, "anzeon.wbft.requestTimeoutSeconds"},
		{WBFTParams{BlockPeriodSeconds: MaxDurationSeconds + 1}, nil, "anzeon.wbft.blockPeriodSeconds"},
		{WBFTParams{MaxRequestTimeoutSeconds: u(MaxDurationSeconds + 1)}, nil, "anzeon.wbft.maxRequestTimeoutSeconds"},
		{WBFTParams{RequestTimeoutSeconds: (1<<64-1)/1000 + 1}, nil, "anzeon.wbft.requestTimeoutSeconds"}, // wraps to 384 ms
		{WBFTParams{RequestTimeoutSeconds: 1 << 61}, nil, "anzeon.wbft.requestTimeoutSeconds"},            // wraps to 0 ms
		{WBFTParams{RequestTimeoutSeconds: 7 << 61}, nil, "anzeon.wbft.requestTimeoutSeconds"},            // wraps to 0 ms
		{WBFTParams{AllowedFutureBlockTime: MaxDurationSeconds}, nil, ""},
		{WBFTParams{AllowedFutureBlockTime: MaxDurationSeconds + 1}, nil, "anzeon.wbft.allowedFutureBlockTime"},
		{WBFTParams{AllowedFutureBlockTime: 18_446_744_000}, nil, "anzeon.wbft.allowedFutureBlockTime"},
		{WBFTParams{}, &WBFTParams{RequestTimeoutSeconds: MaxDurationMs/1000 + 1}, "transitions[0].requestTimeoutSeconds"},
		{WBFTParams{}, &WBFTParams{RequestTimeoutSeconds: 2 << 61}, "transitions[0].requestTimeoutSeconds"}, // wraps to 0 ms
		{WBFTParams{}, &WBFTParams{RequestTimeoutSeconds: (1<<64-1)/1000 + 1}, "transitions[0].requestTimeoutSeconds"},
		{WBFTParams{}, &WBFTParams{BlockPeriodSeconds: MaxDurationSeconds + 1}, "transitions[0].blockPeriodSeconds"},
		{WBFTParams{}, &WBFTParams{MaxRequestTimeoutSeconds: u(MaxDurationSeconds + 1)}, "transitions[0].maxRequestTimeoutSeconds"},
		{WBFTParams{}, &WBFTParams{BlockPeriodSeconds: MaxDurationSeconds}, ""},
	} {
		var ts []Transition
		if c.tr != nil {
			ts = []Transition{{Block: big.NewInt(3), WBFT: c.tr}}
		}
		err := NewConfig(c.base, ts, GenesisInit{}, nil).CheckDurations()
		var ce *ErrConfig
		if c.field == "" && err != nil || c.field != "" && (!errors.As(err, &ce) || ce.Field != c.field || !strings.Contains(err.Error(), c.field)) {
			t.Errorf("%+v %+v: %v, want field %q", c.base, c.tr, err, c.field)
		}
	}
}
