package runner

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/consensus/wal"
	"github.com/0xmhha/wbft/types"
)

// restartCore stops and starts the core in the same process, as a node does
// when it falls behind and catches up without a new block.
func (n *tnode) restartCore() {
	n.t.Helper()
	if err := n.r.Stop(); err != nil {
		n.t.Fatal(err)
	}
	if err := n.r.Start(context.Background(), n.chain.head.Number.AddUint64(1)); err != nil {
		n.t.Fatal(err)
	}
	n.r.Pump()
}

// importHead makes h the head of the application and reports it.
func (n *tnode) importHead(h *types.Header) {
	n.chain.head = h
	n.r.NewHead(h)
	n.r.Pump()
}

// The log keeps the records of the last heights however often the core
// started within them: an application that lost the last block starts the
// node one height back, and the replay restores the lock of that height.
func TestCoreStartsDoNotShortenTheKeptHeights(t *testing.T) {
	for name, c := range map[string]struct {
		options wal.Options
		starts  func(n *tnode)
	}{
		"core restarts":             {wal.Options{SegmentBytes: 4096}, func(n *tnode) { n.restartCore() }},
		"process and core restarts": {wal.Options{}, func(n *tnode) { n.crash(); n.boot(); n.restartCore() }},
		"process restarts only":     {wal.Options{}, func(n *tnode) { n.crash(); n.boot() }},
		"no restart":                {wal.Options{SegmentBytes: 4096}, func(*tnode) {}},
	} {
		t.Run(name, func(t *testing.T) {
			k := newKeys(t, 4)
			n := newTNode(t, k, 1)
			n.walOptions = c.options
			// Height 9 begins with a run start, height 10 with the end of 9.
			head := n.chain.head
			n.chain.head = block(t, 8, 0, k.addrs[2], types.Hash{}).Header
			n.boot()
			n.importHead(head)

			a := block(t, 10, 1, k.addrs[0], codec.BlockHash(head))
			reachPrepared(t, n, a)
			before := n.r.Vars()
			c.starts(n)
			// The other validators decided block 10; the node imports it.
			n.importHead(a.Header)

			n.crash()
			n.chain.head = head // the application lost block 10
			st, err := InspectWAL(n.fs, "/wal")
			if err != nil {
				t.Fatal(err)
			}
			sign, _ := n.signer.LastHeight()
			if act, _, err := Handshake(head.Number, st, &sign); act != StartAfterRollback || err != nil {
				t.Fatalf("handshake %v: %v", act, err)
			}
			n.net.sent = nil
			n.boot()
			if after := n.r.Vars(); after.LockedRound == nil || *after.LockedBlock != *before.LockedBlock || len(after.Certificate) != len(before.Certificate) {
				t.Errorf("lock after the restart: %v %v, want round %v of %v; replay %+v", after.LockedRound, after.LockedBlock, before.LockedRound, before.LockedBlock, n.r.LastReplay())
			}
			// The node takes part in the round changes of the height.
			n.advance(2 * time.Second)
			if rcs := n.net.own(codec.CodeRoundChange); len(rcs) != 1 {
				t.Errorf("ROUND-CHANGEs %d, want 1; refused codes %#x", len(rcs), n.refused)
			}
		})
	}
}

// After the end of every height the log starts with the segment that a replay
// of the oldest kept height starts in: starts of the core and of the process
// neither shorten nor lengthen what stays.
func TestPrunedLogStartsAtTheOldestKeptHeight(t *testing.T) {
	for _, keep := range []uint64{2, 4} {
		t.Run(fmt.Sprintf("keep %d", keep), func(t *testing.T) {
			k := newKeys(t, 4)
			n := newTNode(t, k, 1)
			n.walOptions = wal.Options{SegmentBytes: 2048, KeepHeights: int(keep)}
			n.boot()
			first := uint64(0)
			for number := uint64(10); number < 24; number++ {
				b := block(t, number, byte(number), k.addrs[(number-9)%4], codec.BlockHash(n.chain.head))
				// A core that has handled a message continues its height.
				n.deliver(0, codec.CodePrepare, k.vote(t, 0, codec.CodePrepare, view(number, 0), b))
				for range number % 4 {
					n.restartCore()
				}
				if number%3 == 0 {
					n.crash()
					n.boot()
				}
				n.importHead(b.Header)
				// The kept heights are the new one and those before it.
				oldest := max(10, number+2-keep)

				segments, err := wal.Segments(n.fs, "/wal")
				if err != nil {
					t.Fatal(err)
				}
				recs, positions, err := wal.ReadAll(n.fs, "/wal")
				if err != nil {
					t.Fatal(err)
				}
				start := -1
				for i, rec := range recs {
					if rec.Kind != walRunStart && rec.Kind != walEndHeight {
						continue
					}
					x, _, err := decodeRunnerBoundary(rec)
					if err != nil {
						t.Fatal(err)
					}
					if x.From.Cmp(types.HeightFromUint64(oldest)) == 0 && (rec.Kind == walEndHeight || !x.Replayed) {
						start = i
					}
				}
				if start < 0 {
					t.Fatalf("height %d: the log lost the start of height %d", number, oldest)
				}
				if got, want := segments[0].Index, positions[start].Segment; got != want {
					t.Errorf("height %d: the log starts at segment %d, height %d at segment %d", number, got, oldest, want)
				}
				first = segments[0].Index
			}
			if first == 0 {
				t.Fatal("no segment was removed")
			}
		})
	}
}
