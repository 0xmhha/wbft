package runner

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/codec/rlp"
	"github.com/0xmhha/wbft/consensus/wal"
	"github.com/0xmhha/wbft/observe/event"
	"github.com/0xmhha/wbft/observe/journal"
	"github.com/0xmhha/wbft/types"
)

// coreImage is what a replay must bring back: the complete snapshot, the
// timer generations and the own messages of the height.
type coreImage struct {
	snapshot types.Hash
	gens     []uint64
	own      map[ownKey]string
}

func (n *tnode) image() coreImage {
	n.t.Helper()
	d, err := journal.RestoreSnapshotDigest(n.r.core.Snapshot())
	if err != nil {
		n.t.Fatal(err)
	}
	c := coreImage{snapshot: d, gens: n.r.core.TimerGenerations(), own: map[ownKey]string{}}
	for k, p := range n.r.lastOwn {
		c.own[k] = string(p)
	}
	return c
}

func (c coreImage) equal(o coreImage) bool {
	if c.snapshot != o.snapshot || !slices.Equal(c.gens, o.gens) || len(c.own) != len(o.own) {
		return false
	}
	for k, p := range c.own {
		if o.own[k] != p {
			return false
		}
	}
	return true
}

// atHeight10 starts a node at height 9 and imports block 9, so that the
// records of height 10 start with the end of height 9.
func atHeight10(t *testing.T, options ...func(*tnode)) *tnode {
	t.Helper()
	k := newKeys(t, 4)
	n := newTNode(t, k, 1)
	for _, o := range options {
		o(n)
	}
	head := n.chain.head
	n.chain.head = block(t, 8, 0, k.addrs[2], types.Hash{}).Header
	n.boot()
	n.importHead(head)
	return n
}

// loseHead crashes the node and takes the last block away from the
// application, whose head becomes h.
func (n *tnode) loseHead(h *types.Header) {
	n.crash()
	n.chain.head = h
}

// cutLastOwn removes the log from the last own message on, as a power loss
// does that hits the node while it writes that message.
func (n *tnode) cutLastOwn(code codec.Code) {
	n.t.Helper()
	var own ownRec
	if err := rlp.DecodeStrict(n.cutLast(walOwnMsg).Body, &own); err != nil || own.Code != uint64(code) {
		n.t.Fatalf("last own message has code %#x, want %#x: %v", own.Code, uint64(code), err)
	}
}

// cutLast removes the log from the last record of a kind on and returns that
// record.
func (n *tnode) cutLast(kind uint8) wal.Record {
	n.t.Helper()
	return n.editLast(kind, func(b []byte, from, _ int64) []byte { return b[:from] })
}

// removeLast removes the last record of a kind only.
func (n *tnode) removeLast(kind uint8) {
	n.t.Helper()
	n.editLast(kind, func(b []byte, from, to int64) []byte { return append(b[:from:from], b[to:]...) })
}

// editLast changes the segment with the last record of a kind, which is at
// from and ends before to.
func (n *tnode) editLast(kind uint8, edit func(b []byte, from, to int64) []byte) wal.Record {
	n.t.Helper()
	recs, pos, err := wal.ReadAll(n.fs, "/wal")
	if err != nil {
		n.t.Fatal(err)
	}
	last := -1
	for i, r := range recs {
		if r.Kind == kind {
			last = i
		}
	}
	if last < 0 {
		n.t.Fatalf("no record of kind %d", kind)
	}
	p := pos[last]
	if err := n.fs.Corrupt(fmt.Sprintf("/wal/%020d.wal", p.Segment), func(b []byte) []byte {
		to := int64(len(b))
		if last+1 < len(pos) && pos[last+1].Segment == p.Segment {
			to = pos[last+1].Offset
		}
		return edit(b, p.Offset, to)
	}); err != nil {
		n.t.Fatal(err)
	}
	return recs[last]
}

// replayLogs are ways to leave a log of height 10 behind, with honest
// messages only. Each function ends with the crash.
var replayLogs = []struct {
	name string
	run  func(t *testing.T, n *tnode, head *types.Header, a *types.Block)
	// further: the version that wrote testdata/replay-logs.json.gz lost the
	// lock of the last run at the next start.
	further bool
}{
	{"one run", func(t *testing.T, n *tnode, _ *types.Header, a *types.Block) {
		reachPrepared(t, n, a)
		n.crash()
	}, false},
	{"two runs", func(t *testing.T, n *tnode, _ *types.Header, a *types.Block) {
		n.deliver(0, codec.CodePreprepare, n.k.preprepare(t, 0, view(10, 0), a))
		n.crash()
		n.boot()
		n.prepares(a, 0, 2)
		n.crash()
	}, false},
	{"cut last step", func(t *testing.T, n *tnode, _ *types.Header, a *types.Block) {
		reachPrepared(t, n, a)
		n.crash()
		n.cutLastOwn(codec.CodeCommit)
	}, false},
	{"cut step before a run", func(t *testing.T, n *tnode, _ *types.Header, a *types.Block) {
		reachPrepared(t, n, a)
		n.crash()
		n.cutLastOwn(codec.CodeCommit)
		n.boot()
		n.prepares(a, 3)
		n.crash()
	}, true},
	{"lost block", func(t *testing.T, n *tnode, head *types.Header, a *types.Block) {
		reachPrepared(t, n, a)
		n.importHead(a.Header)
		n.loseHead(head)
	}, false},
	{"lost block, one run without a step", func(t *testing.T, n *tnode, head *types.Header, a *types.Block) {
		reachPrepared(t, n, a)
		n.importHead(a.Header)
		n.loseHead(head)
		n.boot()
		n.crash()
	}, false},
	{"lost block, one run", func(t *testing.T, n *tnode, head *types.Header, a *types.Block) {
		n.deliver(0, codec.CodePreprepare, n.k.preprepare(t, 0, view(10, 0), a))
		n.importHead(a.Header)
		n.loseHead(head)
		n.boot()
		n.prepares(a, 0, 2)
		n.crash()
	}, true},
	// The version that wrote the file started the second run from the end of
	// the first run at the height, without the first run after the loss.
	{"lost block, two runs", func(t *testing.T, n *tnode, head *types.Header, a *types.Block) {
		n.deliver(0, codec.CodePreprepare, n.k.preprepare(t, 0, view(10, 0), a))
		n.importHead(a.Header)
		n.loseHead(head)
		for range 2 {
			n.boot()
			n.prepares(a, 0, 2, 3)
			n.crash()
		}
	}, false},
}

// prepares delivers the PREPAREs of peers for a in round 0.
func (n *tnode) prepares(a *types.Block, peers ...int) {
	for _, p := range peers {
		n.deliver(p, codec.CodePrepare, n.k.vote(n.t, p, codec.CodePrepare, view(10, 0), a))
	}
}

// writtenLog is the state of a node after the crash, and what its next start
// did.
type writtenLog struct {
	Files map[string][]byte
	Now   time.Duration
	Start startResult
}

// startResult is all that a start shows: the replay fields of ENGINE_START,
// the core, its timers and own messages, and digests of every message sent,
// every event and the files.
type startResult struct {
	Replay   json.RawMessage
	Locked   bool
	Snapshot types.Hash
	Gens     []uint64
	Sent     []string
	Events   string
	Files    map[string]string
}

func (n *tnode) startResult() startResult {
	n.t.Helper()
	digest := func(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
	starts := n.events.kinds(event.EngineStart)
	replay, err := json.Marshal(starts[len(starts)-1].Fields["replay"])
	if err != nil {
		n.t.Fatal(err)
	}
	stamps := slices.Clone(n.events.stamps)
	for i := range stamps {
		stamps[i].Wall = stamps[i].Wall.UTC() // the zone is part of the JSON
	}
	events, err := json.Marshal([]any{n.events.recs, stamps})
	if err != nil {
		n.t.Fatal(err)
	}
	image := n.image()
	r := startResult{Replay: replay, Locked: n.r.Vars().LockedRound != nil, Snapshot: image.snapshot, Gens: image.gens, Events: digest(events), Files: map[string]string{}}
	for _, s := range n.net.sent {
		r.Sent = append(r.Sent, fmt.Sprintf("%x to %v: %s", s.code, s.peers, digest(s.payload)))
	}
	for name, b := range n.files() {
		r.Files[name] = digest(b)
	}
	return r
}

func (n *tnode) files() map[string][]byte {
	all := map[string][]byte{}
	for _, dir := range []string{"/wal", "/pv"} {
		for name, b := range n.fs.Dump(dir) {
			all[name] = b
		}
	}
	return all
}

const replayLogsFile = "testdata/replay-logs.json.gz"

// TestReplayOfEarlierLogs starts nodes on logs that the version before the
// replay of several runs wrote (commit 5852d06), and compares the start with
// the one of that version. Where that version had to begin with a new core or
// lost a run, this version keeps the lock.
//
// WBFT_WRITE_REPLAY_LOGS=file writes such a file with the version under test.
// WBFT_REPLAY_LOGS=file reads another file than the one in testdata.
func TestReplayOfEarlierLogs(t *testing.T) {
	k := newKeys(t, 4)
	head := newTNode(t, k, 1).chain.head
	if name := os.Getenv("WBFT_WRITE_REPLAY_LOGS"); name != "" {
		logs := map[string]writtenLog{}
		for _, c := range replayLogs {
			n := atHeight10(t)
			c.run(t, n, n.chain.head, block(t, 10, 1, k.addrs[0], codec.BlockHash(head)))
			l := writtenLog{Files: n.files(), Now: n.clock.now}
			logs[c.name] = l
			l.Start = startOn(t, k, l)
			logs[c.name] = l
		}
		var b bytes.Buffer
		z, _ := gzip.NewWriterLevel(&b, gzip.BestCompression)
		if err := json.NewEncoder(z).Encode(logs); err != nil {
			t.Fatal(err)
		}
		if err := z.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, b.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	name := replayLogsFile
	if other := os.Getenv("WBFT_REPLAY_LOGS"); other != "" {
		name = other
	}
	f, err := os.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(z)
	if err != nil {
		t.Fatal(err)
	}
	var logs map[string]writtenLog
	if err := json.Unmarshal(raw, &logs); err != nil {
		t.Fatal(err)
	}
	for _, c := range replayLogs {
		t.Run(c.name, func(t *testing.T) {
			l, ok := logs[c.name]
			if !ok {
				t.Fatal("no such log")
			}
			got := startOn(t, k, l)
			if !c.further {
				if !reflect.DeepEqual(got, l.Start) {
					t.Errorf("start:\n%s %+v\nthe earlier version:\n%s %+v", got.Replay, got, l.Start.Replay, l.Start)
				}
				return
			}
			if l.Start.Locked || !got.Locked {
				t.Errorf("locked %t, the earlier version %t, want true and false: %s, earlier %s", got.Locked, l.Start.Locked, got.Replay, l.Start.Replay)
			}
		})
	}
}

// startOn starts a node at height 10 on the files of l.
func startOn(t *testing.T, k *keys, l writtenLog) startResult {
	t.Helper()
	n := newTNode(t, k, 1)
	n.clock.now = l.Now
	for name, b := range l.Files {
		if err := n.fs.MkdirAll(path.Dir(name), 0o700); err != nil {
			t.Fatal(err)
		}
		f, err := n.fs.OpenFile(name, os.O_WRONLY|os.O_CREATE, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write(b); err != nil {
			t.Fatal(err)
		}
		if err := f.Sync(); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		if err := n.fs.SyncDir(path.Dir(name)); err != nil {
			t.Fatal(err)
		}
	}
	n.boot()
	return n.startResult()
}
