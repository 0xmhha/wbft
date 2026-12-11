// SPDX-FileCopyrightText: 2026 The wbft authors
// SPDX-License-Identifier: LGPL-3.0-or-later

package node

import (
	"bytes"
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/internal/fsys"
	"github.com/0xmhha/wbft/types"
)

// The node passes allow_32_byte_vanity to proposal construction: a 32-byte
// builder vanity that does not decode fails without it and is kept with it.
func TestNodeAllow32ByteVanity(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		t.Run(fmt.Sprintf("enabled_%t", enabled), func(t *testing.T) {
			key := testKey(0)
			raw, genesis := testGenesis(t, key)
			a := newTestApp(raw, genesis)
			var names []string
			if enabled {
				names = []string{"allow_32_byte_vanity"}
			}
			n, err := New(Config{DataDir: "/data", TakeoverGuard: true, Improvements: names}, Deps{App: a, Authority: a, fs: fsys.NewMem(), key: key, Events: &syncBuffer{}})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { stop(t, n) })
			a.cons = n.Consensus()
			if err := n.Start(t.Context()); err != nil {
				t.Fatal(err)
			}
			a.waitHead(t, 1, 20*time.Second)
			head := a.Head()
			vanity := bytes.Repeat([]byte{0x01}, types.ExtraVanity)
			skel := &types.Header{ParentHash: codec.BlockHash(head), UncleHash: types.EmptyUncleHash, Number: head.Number.AddUint64(1),
				Root: head.Root, GasLimit: head.GasLimit, BaseFee: head.BaseFee, Extra: vanity}
			h, err := a.cons.PrepareConsensusFields(context.Background(), skel)
			if !enabled {
				if err == nil {
					t.Fatal("undecodable 32-byte vanity accepted without the option")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			x, err := codec.DecodeExtra(h)
			if err != nil || !bytes.Equal(x.VanityData, vanity) {
				t.Fatalf("vanity %x: %v", x.VanityData, err)
			}
		})
	}
}
