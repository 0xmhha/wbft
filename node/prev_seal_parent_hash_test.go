// SPDX-FileCopyrightText: 2026 The wbft authors
// SPDX-License-Identifier: LGPL-3.0-or-later

package node

import (
	"testing"
	"time"

	"github.com/0xmhha/wbft/chain/header"
	"github.com/0xmhha/wbft/chain/validator"
	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/consensus"
	"github.com/0xmhha/wbft/internal/fsys"
	"github.com/0xmhha/wbft/types"
)

// A node selecting prev_seal_by_parent_hash reports it and builds ordinary
// blocks whose previous seals verify against their parents.
func TestNodePrevSealByParentHash(t *testing.T) {
	key := testKey(0)
	raw, genesis := testGenesis(t, key)
	parsed, err := types.ParseChainConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	a := newTestApp(raw, genesis)
	n, err := New(Config{DataDir: "/data", TakeoverGuard: true, Improvements: []string{"prev_seal_by_parent_hash"}}, Deps{App: a, Authority: a, fs: fsys.NewMem(), key: key, Events: &syncBuffer{}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stop(t, n) })
	if !n.coreImprovements.Has(consensus.PrevSealByParentHash) {
		t.Fatal("selection not applied")
	}
	found := false
	for _, option := range (backend{n}).NodeInfo().Improvements {
		if option.Name == "prev_seal_by_parent_hash" && option.Source == "node" {
			found = true
		}
	}
	if !found {
		t.Fatal("nodeInfo does not report the selection")
	}
	a.cons = n.Consensus()
	if err := n.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	a.waitHead(t, 4, 20*time.Second)
	if err := n.Stop(); err != nil {
		t.Fatal(err)
	}
	for number := uint64(2); number <= 4; number++ {
		h := a.HeaderByNumber(number)
		parent := a.Header(h.ParentHash, number-1)
		x, err := codec.DecodeConsensusExtra(h)
		if err != nil {
			t.Fatal(err)
		}
		set, err := validator.ValidatorsAt(a, parsed, parent.Number, parent.ParentHash, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := header.VerifyAggregatedSeal(set, parent, x.PrevRound, x.PrevCommittedSeal, types.CommitSeal); err != nil {
			t.Fatalf("block %d: previous committed seal does not verify: %v", number, err)
		}
	}
}
