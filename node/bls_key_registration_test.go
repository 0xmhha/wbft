// SPDX-FileCopyrightText: 2026 The wbft authors
// SPDX-License-Identifier: LGPL-3.0-or-later

package node

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/0xmhha/wbft/consensus/privval"
	"github.com/0xmhha/wbft/internal/fsys"
	"github.com/0xmhha/wbft/types"
)

// A head whose epoch information gives this validator another BLS key, or
// gives this node's BLS key to another validator, is reported in the node
// log once per case; matching keys, a head without epoch information, an
// undecodable extra, a node without a signer and indexes outside the
// candidates are not reported.
func TestWarnBLSKeyRegistration(t *testing.T) {
	fs := fsys.NewMem()
	if err := fs.MkdirAll("/sign", 0700); err != nil {
		t.Fatal(err)
	}
	s, err := privval.NewKeySignerWithOptions(privval.Options{FS: fs}, testKey(0), "/sign/state")
	if err != nil {
		t.Fatal(err)
	}
	self, own := s.Address(), s.BLSPublicKey()
	other := bytes.Repeat([]byte{7}, len(own))
	peer := types.Address{0xbe, 0xef}
	cands := []types.Candidate{{Addr: self}, {Addr: peer}}
	var logs bytes.Buffer
	n := &Node{log: slog.New(slog.NewJSONHandler(&logs, nil))}

	n.warnBLSKeyRegistration(epochInfoHead(t, &types.EpochInfo{Candidates: cands, Validators: []uint32{0, 1}, BLSPublicKeys: [][]byte{own, other}}), s)
	n.warnBLSKeyRegistration(epochInfoHead(t, nil), s)
	n.warnBLSKeyRegistration(&types.Header{Number: types.HeightFromUint64(9), Extra: []byte{1, 2, 3}}, s)
	n.warnBLSKeyRegistration(epochInfoHead(t, &types.EpochInfo{Candidates: cands, Validators: []uint32{0, 1}, BLSPublicKeys: [][]byte{other, own}}), nil)
	n.warnBLSKeyRegistration(epochInfoHead(t, &types.EpochInfo{Candidates: cands, Validators: []uint32{5, 0}, BLSPublicKeys: [][]byte{other, own}}), s)
	n.warnBLSKeyRegistration(epochInfoHead(t, &types.EpochInfo{Candidates: cands, Validators: []uint32{0, 1}, BLSPublicKeys: [][]byte{own}}), s)
	if logs.Len() != 0 {
		t.Fatalf("matching keys or unusable epoch information reported: %s", logs.String())
	}

	n.warnBLSKeyRegistration(epochInfoHead(t, &types.EpochInfo{Candidates: cands, Validators: []uint32{0, 1}, BLSPublicKeys: [][]byte{other, other}}), s)
	out := logs.String()
	if c := strings.Count(out, `"level":"WARN"`); c != 1 {
		t.Fatalf("%d warnings for another key of this validator: %s", c, out)
	}
	for _, want := range []string{`"number":"8"`, `"index":0`, `"registered_bls_key":"0x0707`, `"own_bls_key":"0x`} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %s in %s", want, out)
		}
	}

	logs.Reset()
	n.warnBLSKeyRegistration(epochInfoHead(t, &types.EpochInfo{Candidates: cands, Validators: []uint32{0, 1, 1}, BLSPublicKeys: [][]byte{own, own, own}}), s)
	out = logs.String()
	if c := strings.Count(out, `"level":"WARN"`); c != 1 {
		t.Fatalf("%d warnings for this key under another validator: %s", c, out)
	}
	for _, want := range []string{`"index":1`, `"validator":"0xbeef`} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %s in %s", want, out)
		}
	}
}
