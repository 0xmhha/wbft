package node

import (
	"context"
	"errors"
	"math/big"
	"testing"

	"github.com/0xmhha/wbft/app"
	"github.com/0xmhha/wbft/chain/header"
	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/internal/fsys"
	"github.com/0xmhha/wbft/types"
)

// localBadApp is the test application with bad-block records: local is
// recorded for a reason local to the node, deterministic for a defect of
// the block. reports is its answer to ReportsLocalBadBlocks.
type localBadApp struct {
	*testApp
	reports              bool
	local, deterministic types.Hash
}

var _ app.LocalBadBlocks = (*localBadApp)(nil)

func (a *localBadApp) IsBadBlock(h types.Hash) bool { return h == a.local || h == a.deterministic }
func (a *localBadApp) ReportsLocalBadBlocks() bool  { return a.reports }
func (a *localBadApp) IsBadBlockExceptLocal(h types.Hash) bool {
	return h == a.deterministic
}

// A node with ignore_local_bad_blocks needs an application that reports
// which bad blocks failed for a local reason; without the option the
// application needs nothing more.
func TestIgnoreLocalBadBlocksNeedsApplicationSupport(t *testing.T) {
	key := testKey(0)
	cj, g := testGenesis(t, key)
	option := []string{"ignore_local_bad_blocks"}
	for _, tc := range []struct {
		name    string
		a       app.Application
		options []string
		ok      bool
	}{
		{"no extension", newTestApp(cj, g), option, false},
		{"extension without records", &localBadApp{testApp: newTestApp(cj, g)}, option, false},
		{"extension", &localBadApp{testApp: newTestApp(cj, g), reports: true}, option, true},
		{"no option", newTestApp(cj, g), nil, true},
	} {
		_, err := New(Config{DataDir: "/data", Improvements: tc.options}, Deps{App: tc.a, Authority: newTestApp(cj, g), fs: fsys.NewMem(), key: key})
		if tc.ok != (err == nil) || !tc.ok && !errors.Is(err, ErrConfig) {
			t.Fatalf("%s: %v", tc.name, err)
		}
	}
}

// With the option the node answers the core and the proposal check P2 from
// IsBadBlockExceptLocal; without it from IsBadBlock.
func TestIgnoreLocalBadBlocksAnswers(t *testing.T) {
	key := testKey(0)
	cj, g := testGenesis(t, key)
	other := &types.Header{ParentHash: codec.BlockHash(g.Header), UncleHash: types.EmptyUncleHash, Difficulty: big.NewInt(1),
		Number: types.HeightFromUint64(1), GasLimit: g.Header.GasLimit, Time: g.Header.Time + 1, BaseFee: big.NewInt(1)}
	for _, enabled := range []bool{false, true} {
		a := &localBadApp{testApp: newTestApp(cj, g), reports: true, local: codec.BlockHash(g.Header), deterministic: codec.BlockHash(other)}
		var options []string
		if enabled {
			options = []string{"ignore_local_bad_blocks"}
		}
		n, err := New(Config{DataDir: "/data", Improvements: options}, Deps{App: a, Authority: a.testApp, fs: fsys.NewMem(), key: key})
		if err != nil {
			t.Fatal(err)
		}
		a.cons = n.Consensus()
		if err := n.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		if n.view.IsBadBlock(a.local) == enabled || !n.view.IsBadBlock(a.deterministic) {
			t.Fatalf("option %v: core answers %v %v", enabled, n.view.IsBadBlock(a.local), n.view.IsBadBlock(a.deterministic))
		}
		_, err = header.VerifyProposal(n.view.env("preprepare"), &types.Block{Header: g.Header, Body: g.Body})
		if errors.Is(err, header.ErrBlacklistedHash) == enabled {
			t.Fatalf("option %v: P2 of the local record: %v", enabled, err)
		}
		_, err = header.VerifyProposal(n.view.env("preprepare"), &types.Block{Header: other, Body: g.Body})
		if !errors.Is(err, header.ErrBlacklistedHash) {
			t.Fatalf("option %v: P2 of the deterministic record: %v", enabled, err)
		}
		stop(t, n)
	}
}
