package node

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/crypto/ecdsa"
	"github.com/0xmhha/wbft/internal/fsys"
	"github.com/0xmhha/wbft/observe/journal"
	"github.com/0xmhha/wbft/p2p/devnet"
	"github.com/0xmhha/wbft/p2p/transport"
	"github.com/0xmhha/wbft/rpc"
	"github.com/0xmhha/wbft/types"
)

// testNetwork is a running network of validators connected by the
// development transport.
type testNetwork struct {
	addrs []types.Address
	apps  []*testApp
	nodes []*Node
	mems  []*fsys.Mem
	trs   []*devnet.Transport
}

// startNetwork starts n validators with cfg, whose data directory is
// /data in the file system of each.
func startNetwork(t *testing.T, n int, cfg Config) testNetwork {
	t.Helper()
	cfg.DataDir = "/data"
	keys := make([][]byte, n)
	addrs := make([]types.Address, n)
	for i := range keys {
		keys[i] = testKey(i)
		pk, err := ecdsa.PrivateKeyFromBytes(keys[i])
		if err != nil {
			t.Fatal(err)
		}
		addrs[i] = ecdsa.Address(pk)
	}
	cj, g := testGenesis(t, keys...)

	trs := make([]*devnet.Transport, n)
	for i := range trs {
		tr, err := devnet.New(devnet.Config{Self: addrs[i], Listen: "127.0.0.1:0", Network: "node-test",
			RedialInterval: 50 * time.Millisecond})
		if err != nil {
			t.Fatal(err)
		}
		if err := tr.Listen(); err != nil {
			t.Fatal(err)
		}
		trs[i] = tr
	}
	for i, tr := range trs {
		var peers []devnet.Peer
		for j := range trs {
			if j != i {
				peers = append(peers, devnet.Peer{Addr: addrs[j], Endpoint: trs[j].Endpoint()})
			}
		}
		tr.SetPeers(peers)
	}

	apps := make([]*testApp, n)
	nodes := make([]*Node, n)
	mems := make([]*fsys.Mem, n)
	for i := range nodes {
		apps[i] = newTestApp(cj, g)
		mems[i] = fsys.NewMem()
		nd, err := New(cfg, Deps{App: apps[i], Authority: apps[i], Transport: trs[i], fs: mems[i], key: keys[i]})
		if err != nil {
			t.Fatal(err)
		}
		apps[i].cons = nd.Consensus()
		if err := nd.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		nodes[i] = nd
	}
	for _, tr := range trs {
		if err := tr.Start(); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		for i := range nodes {
			_ = nodes[i].Stop()
			_ = trs[i].Close()
		}
	})
	return testNetwork{addrs: addrs, apps: apps, nodes: nodes, mems: mems, trs: trs}
}

// TestFourValidators runs four validators connected by the development
// transport. They agree on every block, and the chain continues with one
// validator stopped (three of four are a quorum).
func TestFourValidators(t *testing.T) {
	if testing.Short() {
		t.Skip("network test")
	}
	const n = 4
	net := startNetwork(t, n, Config{})
	addrs, apps, nodes, mems, trs := net.addrs, net.apps, net.nodes, net.mems, net.trs

	// A subscription of node 1 to ROUND_ENTER of heights 2 and 3.
	var from, to rpc.HeightArg
	if json.Unmarshal([]byte("2"), &from) != nil || json.Unmarshal([]byte(`"0x3"`), &to) != nil {
		t.Fatal("heights")
	}
	sub, unsub, err := nodes[1].SubscribeEvents(&rpc.EventFilter{Kinds: []string{"ROUND_ENTER"}, FromHeight: &from, ToHeight: &to})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range apps {
		a.waitHead(t, 3, 60*time.Second)
	}
	unsub()
	heights := map[string]bool{}
	for rec := range sub {
		var e struct {
			Kind string
			View struct{ Seq string }
		}
		if json.Unmarshal(rec, &e) != nil || e.Kind != "ROUND_ENTER" || (e.View.Seq != "2" && e.View.Seq != "3") {
			t.Fatalf("subscription delivered %s", rec)
		}
		heights[e.View.Seq] = true
	}
	if !heights["2"] || !heights["3"] {
		t.Fatalf("subscription saw heights %v", heights)
	}
	// Stop the last validator; the other three continue.
	if err := nodes[n-1].Stop(); err != nil {
		t.Fatal(err)
	}
	_ = trs[n-1].Close()
	h := apps[0].Head().Number.RefLow64() //wbft:low64 HH-60
	for _, a := range apps[:n-1] {
		a.waitHead(t, h+3, 60*time.Second)
	}
	// Agreement: the same block at every height all nodes stored.
	for num := uint64(1); num <= h; num++ {
		want := codec.BlockHash(apps[0].HeaderByNumber(num))
		for i, a := range apps {
			if hd := a.HeaderByNumber(num); hd != nil && codec.BlockHash(hd) != want {
				t.Fatalf("node %d: block %d differs", i, num)
			}
		}
	}
	// NEW_HEAD carries the round and the sealers of the block's seals and
	// of the parent's seals in its extra (observe.md 2.1).
	var head2 map[string]any
	nodes[0].flushEvents()
	for _, rec := range nodes[0].ring.since(0, eventsKept) {
		var e map[string]any
		if json.Unmarshal(rec, &e) == nil && e["kind"] == "NEW_HEAD" && e["number"] == "2" {
			head2 = e
		}
	}
	for _, k := range []string{"prepared_sealers", "committed_sealers", "prev_prepared_sealers", "prev_committed_sealers"} {
		if l, ok := head2[k].([]any); !ok || len(l) < 3 {
			t.Fatalf("NEW_HEAD of block 2: %s %v (%v)", k, head2[k], head2)
		}
	}
	if _, ok := head2["round"].(string); !ok {
		t.Fatalf("NEW_HEAD of block 2 without a round: %v", head2)
	}
	// Gossip left relays out for peers that held them, and the receive
	// queue size is a metric.
	var text strings.Builder
	if err := nodes[0].Metrics().WriteText(&text); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text.String(), "wbft_send_suppressed_total{cause=") || !strings.Contains(text.String(), "wbft_peer_inbound_queue_bytes ") {
		t.Fatalf("network metrics:\n%s", text.String())
	}
	// Received copies hit the known cache, every phase of a view was
	// measured, and the journal reports its size and records.
	for _, want := range []string{`wbft_dedup_hits_total{cache="known"}`, "wbft_consensus_state ",
		`wbft_phase_seconds_count{phase="preprepare"}`, `wbft_phase_seconds_count{phase="prepare_quorum"}`,
		`wbft_phase_seconds_count{phase="commit_quorum"}`, `wbft_phase_seconds_count{phase="commit"}`,
		`wbft_phase_seconds_count{phase="import"}`, "wbft_journal_bytes ", `wbft_journal_records_total{kind="step"}`,
		`wbft_journal_records_total{kind="msg"}`} {
		if !strings.Contains(text.String(), want) {
			t.Fatalf("no %s in the network metrics:\n%s", want, text.String())
		}
	}
	if err := nodes[0].Stop(); err != nil {
		t.Fatal(err)
	}
	checkFrameJournal(t, mems[0], addrs[1:], addrs[n-1])
	checkParticipation(t, nodes[0], addrs[0], addrs[n-1], h)
}

// checkParticipation checks the participation records of a stopped node
// for the heights 1..h+2 (wbft_participation): the node's core saw each,
// its own commit is there, a quorum sealed each, and the validator stopped
// after h neither sent nor sealed at h+2.
func checkParticipation(t *testing.T, nd *Node, self, stopped types.Address, h uint64) {
	t.Helper()
	recs, err := (backend{nd}).Participation(new(big.Int).SetUint64(1), new(big.Int).SetUint64(h+2))
	if err != nil {
		t.Fatal(err)
	}
	hex := func(a types.Address) string { return "0x" + fmt.Sprintf("%x", a[:]) }
	for _, r := range recs {
		if r.Gap || r.Source != "local" {
			t.Fatalf("height %s: %+v", r.Height, r)
		}
		sealed, own := 0, false
		for _, v := range r.Validators {
			if v.Round != r.Round {
				continue
			}
			if v.SealedCommitted {
				sealed++
			}
			if v.Validator == hex(self) {
				own = v.Commit != nil && v.Commit.Via == "self"
			}
			if r.Height == new(big.Int).SetUint64(h+2).String() && v.Validator == hex(stopped) && (v.Prepare != nil || v.SealedCommitted) {
				t.Fatalf("height %s: the stopped validator took part: %+v", r.Height, v)
			}
		}
		if sealed < 3 || !own {
			t.Fatalf("height %s: %d committed sealers, own commit %v: %+v", r.Height, sealed, own, r.Validators)
		}
	}
}

// checkFrameJournal checks the msg and peer records of a node's journal:
// every peer was attached with its own index, the stopped peer was closed,
// messages were received and written with a cause, every msg record
// carries the dedup key of its payload, and received frames carry their
// dedup cache hits: some new, some already known (relayed copies).
func checkFrameJournal(t *testing.T, mem *fsys.Mem, peers []types.Address, stopped types.Address) {
	t.Helper()
	recs, err := journal.ReadAll(mem, "/data/journal")
	if err != nil {
		t.Fatal(err)
	}
	idx := map[uint32]types.Address{}
	closed := false
	count := map[string]int{}
	for _, r := range recs {
		switch b := r.Body.(type) {
		case *journal.PeerRec:
			if a, ok := idx[b.PeerIdx]; ok && a != b.Addr {
				t.Fatalf("peer index %d is %x and %x", b.PeerIdx, a, b.Addr)
			}
			idx[b.PeerIdx] = b.Addr
			closed = closed || (b.Event == "closed" && b.Addr == stopped)
		case *journal.MsgRec:
			if _, ok := idx[b.PeerIdx]; !ok && b.Write != transport.WriteNotAttached {
				t.Fatalf("msg record of peer %d before its peer record", b.PeerIdx)
			}
			if b.DedupKey != codec.DedupKey(b.Payload) || b.WireCode != b.Code || b.Mono <= 0 || b.WallNs <= 0 {
				t.Fatalf("msg record %+v", b)
			}
			count[b.Dir+" "+b.Offer+b.Write]++
			switch {
			case b.Dedup == nil:
			case b.Dir != journal.In || b.Offer != transport.OfferQueued:
				t.Fatalf("dedup hits on a frame the node did not check: %+v", b)
			case b.Dedup.Known:
				count["dedup known"]++
			default:
				count["dedup new"]++
			}
			if b.Dir == journal.Out {
				if b.Cause == "" {
					t.Fatalf("sent msg record without a cause: %+v", b)
				}
				count["cause "+string(b.Cause)]++
			}
		case *journal.SuppressedRec:
			count["suppressed "+string(b.Cause)]++
		}
	}
	for _, p := range peers {
		if !slices.Contains(slices.Collect(maps.Values(idx)), p) {
			t.Fatalf("no peer record of %x", p)
		}
	}
	if !closed {
		t.Fatal("no closed record of the stopped peer")
	}
	t.Logf("node 0 journal: %v", count)
	for _, k := range []string{"in queued", "out ok", "cause broadcast", "dedup new", "dedup known"} {
		if count[k] == 0 {
			t.Fatalf("no %q msg records: %v", k, count)
		}
	}
}
