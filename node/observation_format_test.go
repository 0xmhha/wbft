package node

import (
	"errors"
	"testing"
	"time"

	"github.com/0xmhha/wbft/chain/header"
	"github.com/0xmhha/wbft/chain/window"
	"github.com/0xmhha/wbft/codec"
	wire "github.com/0xmhha/wbft/codec/window"
	"github.com/0xmhha/wbft/types"
)

// The format check of observation mode fails with window.ErrHistory both
// when the parent is not stored and when the header's number does not
// follow its parent. Only the first also has the cause
// header.ErrAncestorNotStored; neither becomes ErrUnknownAncestor, and the
// text stays that of window.ErrHistory.
func TestObservationFormatMissingParent(t *testing.T) {
	raw, g := testGenesis(t, testKey(0))
	a := newTestApp(raw, g)
	rules, err := types.ParseChainConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	option := ObservationConfig{Policy: window.Config{ChainID: rules.ChainID, GenesisHash: codec.BlockHash(g.Header), Activation: types.HeightFromUint64(1), Window: 2, Codec: wire.Limits{ExtraBytes: 1 << 20, Proofs: 16, SettlementRows: 32, Validators: 32}, StateBytes: 1 << 20, CheckpointBytes: 2 << 20, AddressRows: 32}, Retention: types.HeightFromUint64(3), HistoryWalk: 128, ReplayHeaders: 128}
	engine, err := window.NewRecent(option.Policy, option.Retention)
	if err != nil {
		t.Fatal(err)
	}
	r := &observationRuntime{cfg: option, engine: engine, chain: a, rules: rules}
	env := &header.Env{Observation: r, Config: rules, Chain: a, Now: time.Now}

	missing := &types.Header{Number: types.HeightFromUint64(2), ParentHash: types.Hash{9}}
	for what, err := range map[string]error{"check": r.CheckFormat(missing, nil), "verify": verifyErr(env, missing)} {
		if !errors.Is(err, window.ErrHistory) || !errors.Is(err, header.ErrAncestorNotStored) || errors.Is(err, header.ErrUnknownAncestor) || err.Error() != window.ErrHistory.Error() {
			t.Fatalf("%s: missing parent: %v", what, err)
		}
	}
	// The parent is supplied in the batch: no failure of its lookup.
	parent := &types.Header{Number: types.HeightFromUint64(1), ParentHash: codec.BlockHash(g.Header)}
	child := &types.Header{Number: types.HeightFromUint64(5), ParentHash: codec.BlockHash(parent)}
	if err := r.CheckFormat(child, []*types.Header{parent}); errors.Is(err, header.ErrAncestorNotStored) || !errors.Is(err, window.ErrHistory) {
		t.Fatalf("supplied parent, wrong number: %v", err)
	}

	wrong := &types.Header{Number: types.HeightFromUint64(5), ParentHash: codec.BlockHash(g.Header)}
	for what, err := range map[string]error{"check": r.CheckFormat(wrong, nil), "verify": verifyErr(env, wrong)} {
		if !errors.Is(err, window.ErrHistory) || errors.Is(err, header.ErrAncestorNotStored) || err != window.ErrHistory {
			t.Fatalf("%s: wrong number: %v", what, err)
		}
	}
}

func verifyErr(env *header.Env, h *types.Header) error {
	_, _, err := header.ValidatorsForVerifying(env, h, nil)
	return err
}
