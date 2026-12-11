// SPDX-FileCopyrightText: 2026 The wbft authors
// SPDX-License-Identifier: LGPL-3.0-or-later

package node

import (
	"bytes"
	"log/slog"
	"math/big"
	"strings"
	"testing"

	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/types"
)

func epochInfoHead(t *testing.T, ei *types.EpochInfo) *types.Header {
	t.Helper()
	h := &types.Header{Number: types.HeightFromUint64(8), Difficulty: big.NewInt(1)}
	if err := codec.SetExtra(h, &types.WBFTExtra{GasTip: big.NewInt(1), EpochInfo: ei}); err != nil {
		t.Fatal(err)
	}
	return h
}

// A head whose EpochInfo lists validator indexes outside its candidates or
// more BLS keys than validators is accepted as before and reported in the
// node log; a regular EpochInfo, a head without one and an undecodable extra
// are not reported.
func TestWarnIrregularEpochInfo(t *testing.T) {
	cands := []types.Candidate{{Addr: types.Address{1}}, {Addr: types.Address{2}}}
	var logs bytes.Buffer
	n := &Node{log: slog.New(slog.NewJSONHandler(&logs, nil))}

	n.warnIrregularEpochInfo(epochInfoHead(t, &types.EpochInfo{Candidates: cands, Validators: []uint32{1, 0}, BLSPublicKeys: [][]byte{{1}, {2}}}))
	n.warnIrregularEpochInfo(epochInfoHead(t, nil))
	n.warnIrregularEpochInfo(&types.Header{Number: types.HeightFromUint64(9), Extra: []byte{1, 2, 3}})
	if logs.Len() != 0 {
		t.Fatalf("regular or absent EpochInfo reported: %s", logs.String())
	}

	n.warnIrregularEpochInfo(epochInfoHead(t, &types.EpochInfo{Candidates: cands, Validators: []uint32{1, 7, 0, 2}, BLSPublicKeys: [][]byte{{1}, {2}, {3}, {4}, {5}}}))
	out := logs.String()
	for _, want := range []string{`"level":"WARN"`, `"number":"8"`, `"outside_candidates":2`, `"surplus_bls_keys":1`} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %s in %s", want, out)
		}
	}
}
