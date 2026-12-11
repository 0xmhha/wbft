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
	"github.com/0xmhha/wbft/consensus/runner"
	"github.com/0xmhha/wbft/observe/event"
	"github.com/0xmhha/wbft/observe/metrics"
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

// Candidates of an epoch header that are not validators are reported as a
// HEALTH record and in the gauge; epoch information whose candidates are
// all validators sets the gauge to zero, and a head without epoch
// information or with an undecodable extra changes nothing. Indexes outside
// the candidates are not counted.
func TestReportExcludedCandidates(t *testing.T) {
	a, b, c := types.Address{0x0a}, types.Address{0x0b}, types.Address{0x0c}
	cands := []types.Candidate{{Addr: a}, {Addr: b}, {Addr: c}}
	var logs, events bytes.Buffer
	reg := metrics.NewRegistry()
	n := &Node{log: slog.New(slog.NewJSONHandler(&logs, nil)), ev: event.NewWriter(&events, types.Address{1}, "run"), clock: runner.SystemClock(),
		excluded: reg.Gauge("wbft_epoch_excluded_candidates", "")}
	gauge := func() float64 {
		for _, f := range reg.Gather() {
			for _, s := range f.Samples {
				return s.Value
			}
		}
		return -1
	}

	n.reportExcludedCandidates(epochInfoHead(t, &types.EpochInfo{Candidates: cands, Validators: []uint32{0, 2, 7}, BLSPublicKeys: [][]byte{{1}, {3}, {4}}}))
	if strings.Count(events.String(), "\n") != 1 || gauge() != 1 {
		t.Fatalf("gauge %v, records %s", gauge(), events.String())
	}
	s, err := eventSchema()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Validate(events.Bytes()); err != nil {
		t.Fatalf("%v: %s", err, events.String())
	}
	for _, want := range []string{`"kind":"HEALTH"`, `"what":"epoch_candidates_excluded"`, `"h":"8"`, `"addresses":["0x0b00`, `"reason":"no_bls_key"`} {
		if !strings.Contains(events.String(), want) {
			t.Fatalf("missing %s in %s", want, events.String())
		}
	}
	if !strings.Contains(logs.String(), `"level":"WARN"`) || !strings.Contains(logs.String(), `"count":1`) {
		t.Fatalf("no warning: %s", logs.String())
	}

	events.Reset()
	logs.Reset()
	n.reportExcludedCandidates(epochInfoHead(t, nil))
	n.reportExcludedCandidates(&types.Header{Number: types.HeightFromUint64(9), Extra: []byte{1, 2, 3}})
	if events.Len() != 0 || logs.Len() != 0 || gauge() != 1 {
		t.Fatalf("a head without usable epoch information changed the report: gauge %v %s %s", gauge(), events.String(), logs.String())
	}
	n.reportExcludedCandidates(epochInfoHead(t, &types.EpochInfo{Candidates: cands, Validators: []uint32{2, 0, 1}, BLSPublicKeys: [][]byte{{3}, {1}, {2}}}))
	if events.Len() != 0 || logs.Len() != 0 || gauge() != 0 {
		t.Fatalf("all candidates are validators: gauge %v %s %s", gauge(), events.String(), logs.String())
	}
}
