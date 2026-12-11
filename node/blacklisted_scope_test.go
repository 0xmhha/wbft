// SPDX-FileCopyrightText: 2026 The wbft authors
// SPDX-License-Identifier: LGPL-3.0-or-later

package node

import (
	"bytes"
	"log/slog"
	"math/big"
	"strings"
	"testing"

	"github.com/0xmhha/wbft/chain/validator/source"
	"github.com/0xmhha/wbft/types"
)

// Validators blacklisted in a head's state stay in its scope and cannot
// propose; the node logs them when the blacklisted set changes, not on
// every head, logs once when none remains, and logs nothing for a head
// without a snapshot.
func TestWarnBlacklistedScope(t *testing.T) {
	a, b, c := types.Address{0x0a}, types.Address{0x0b}, types.Address{0x0c}
	var logs bytes.Buffer
	n := &Node{log: slog.New(slog.NewJSONHandler(&logs, nil)), snaps: source.NewCache(8)}
	put := func(number uint64, blacklisted ...types.Address) (*types.Header, types.Hash) {
		t.Helper()
		h := &types.Header{Number: types.HeightFromUint64(number), Difficulty: big.NewInt(1)}
		hash := types.Hash{byte(number)}
		tip, err := source.GasTipFromBig(big.NewInt(1))
		if err != nil {
			t.Fatal(err)
		}
		s, err := source.NewAuthoritySnapshot(h.Number, hash, tip, []types.Address{a, b, c}, blacklisted, nil)
		if err != nil {
			t.Fatal(err)
		}
		n.snaps.Put(s)
		return h, hash
	}

	h, hash := put(1)
	n.warnBlacklistedScope(h, hash)
	n.warnBlacklistedScope(&types.Header{Number: types.HeightFromUint64(2)}, types.Hash{0xff})
	if logs.Len() != 0 {
		t.Fatalf("a head without blacklisted validators or without a snapshot reported: %s", logs.String())
	}

	h, hash = put(3, b)
	n.warnBlacklistedScope(h, hash)
	out := logs.String()
	if strings.Count(out, `"level":"WARN"`) != 1 || !strings.Contains(out, `"blacklisted":["0x0b00`) || !strings.Contains(out, `"number":"3"`) {
		t.Fatalf("blacklisted validator not reported once: %s", out)
	}
	h, hash = put(4, b)
	n.warnBlacklistedScope(h, hash)
	if logs.String() != out {
		t.Fatalf("the same blacklisted set reported again: %s", logs.String())
	}
	h, hash = put(5, b, c)
	n.warnBlacklistedScope(h, hash)
	if strings.Count(logs.String(), `"level":"WARN"`) != 2 {
		t.Fatalf("a changed blacklisted set not reported: %s", logs.String())
	}

	logs.Reset()
	h, hash = put(6)
	n.warnBlacklistedScope(h, hash)
	if out = logs.String(); strings.Count(out, `"level":"INFO"`) != 1 || !strings.Contains(out, `"number":"6"`) {
		t.Fatalf("the end of blacklisted validators not reported once: %s", out)
	}
	h, hash = put(7)
	n.warnBlacklistedScope(h, hash)
	if logs.String() != out {
		t.Fatalf("no blacklisted validator reported again: %s", logs.String())
	}
}
