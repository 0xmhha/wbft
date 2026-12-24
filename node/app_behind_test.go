package node

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/0xmhha/wbft/app"
	"github.com/0xmhha/wbft/chain/validator/source"
	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/consensus"
	"github.com/0xmhha/wbft/consensus/privval"
	"github.com/0xmhha/wbft/consensus/runner"
	"github.com/0xmhha/wbft/consensus/wal"
	"github.com/0xmhha/wbft/internal/fsys"
	"github.com/0xmhha/wbft/p2p/transport"
	"github.com/0xmhha/wbft/types"
)

// lockedChain is a chain of four validators with blocks 1 to 3, and the data
// directories of two of them that are locked on block 4: the log ended height
// 3 and the highest signed height is 4.
type lockedChain struct {
	*testApp
	keys     [][]byte
	peers    []transport.PeerInfo
	proposal *codec.Message
	now      time.Duration // the time of block 4
	// decided took part in blocks 1 to 3, so its log holds the block it
	// decided at height 3. imported got them from the network.
	decided, imported string
}

func newLockedChain(t *testing.T) *lockedChain {
	t.Helper()
	c := &lockedChain{keys: [][]byte{testKey(0), testKey(1), testKey(2), testKey(3)}, decided: t.TempDir(), imported: t.TempDir()}
	raw, genesis := testGenesis(t, c.keys...)
	// The first validator proposes every block.
	raw = bytes.Replace(raw, []byte(`"proposerPolicy":0`), []byte(`"proposerPolicy":1`), 1)
	genesis.Header.Time = 1699999999
	c.testApp = newTestApp(raw, genesis)
	fs := fsys.NewMem()
	if err := fs.MkdirAll("/sign", 0o700); err != nil {
		t.Fatal(err)
	}
	var signers []*privval.FileSigner
	for i, key := range c.keys {
		s, err := privval.NewKeySignerWithOptions(privval.Options{FS: fs}, key, "/sign/"+string(rune('0'+i)))
		if err != nil {
			t.Fatal(err)
		}
		signers = append(signers, s)
		c.peers = append(c.peers, transport.PeerInfo{Addr: s.Address(), Caps: []string{"istanbul/100"}})
	}

	n, wire, clock := c.start(t, c.decided, c.testApp, 0)
	for h := uint64(1); h <= 4; h++ {
		clock.advance(time.Second) // the block period; a round lasts two
		m := c.own(t, wire, clock, codec.CodePreprepare, h)
		vote := func(code codec.Code, kind types.SealType) {
			for _, s := range signers[1:3] {
				v := &codec.Message{Code: code, View: m.View, Digest: codec.BlockHash(m.Proposal.Header)}
				sig, err := s.SignVote(privval.VoteRequest{Msg: v, SealData: codec.SealData(m.Proposal.Header, 0, kind)})
				if err != nil {
					t.Fatal(err)
				}
				v.Signature, v.Seal = sig.Signature, sig.Seal
				wire.offer(t, s.Address(), v, clock)
			}
		}
		vote(codec.CodePrepare, types.PrepareSeal)
		c.own(t, wire, clock, codec.CodeCommit, h)
		if h == 4 {
			c.proposal = m
			break
		}
		vote(codec.CodeCommit, types.CommitSeal)
		preparedLifecycleWait(t, clock, "the decided block", func() bool { return c.Head().Number.CmpUint64(h) == 0 })
	}
	c.now = clock.Mono()
	proposal, prepare := wire.own(codec.CodePreprepare), wire.own(codec.CodePrepare)
	stop(t, n)

	// The fourth validator imports the blocks and then votes for block 4.
	a := c.upTo(0)
	n, wire, clock = c.start(t, c.imported, a, 3)
	c.follow(t, a, 3)
	preparedLifecycleWait(t, clock, "height 4", func() bool { return n.Runner().Snapshot().View.Sequence.CmpUint64(4) == 0 })
	offer := func(author types.Address, raw []byte, code codec.Code) {
		m, err := codec.DecodeMessage(code, raw)
		if err != nil {
			t.Fatal(err)
		}
		wire.offer(t, author, m, clock)
	}
	offer(signers[0].Address(), proposal[len(proposal)-1], codec.CodePreprepare)
	c.own(t, wire, clock, codec.CodePrepare, 4)
	offer(signers[0].Address(), prepare[len(prepare)-1], codec.CodePrepare)
	v := &codec.Message{Code: codec.CodePrepare, View: c.proposal.View, Digest: codec.BlockHash(c.proposal.Proposal.Header)}
	sig, err := signers[1].SignVote(privval.VoteRequest{Msg: v, SealData: codec.SealData(c.proposal.Proposal.Header, 0, types.PrepareSeal)})
	if err != nil {
		t.Fatal(err)
	}
	v.Signature, v.Seal = sig.Signature, sig.Seal
	wire.offer(t, signers[1].Address(), v, clock)
	c.own(t, wire, clock, codec.CodeCommit, 4)
	stop(t, n)
	return c
}

// start starts a node on dir that signs with the key i.
func (c *lockedChain) start(t *testing.T, dir string, a *testApp, i int) (*Node, *preparedLifecycleTransport, *preparedLifecycleClock) {
	t.Helper()
	clock := &preparedLifecycleClock{at: c.now}
	wire := &preparedLifecycleTransport{dir: dir, self: c.peers[i].Addr}
	for j, p := range c.peers {
		if j != i {
			wire.peers = append(wire.peers, p)
		}
	}
	n, err := c.open(dir, a, a, Deps{key: c.keys[i], Transport: wire, clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	return n, wire, clock
}

func (c *lockedChain) open(dir string, a *testApp, use app.Application, d Deps) (*Node, error) {
	d.App, d.Authority = use, a
	n, err := New(Config{DataDir: dir}, d)
	if err != nil {
		return nil, err
	}
	a.cons = n.Consensus()
	return n, n.Start(context.Background())
}

// own waits for the node's own message of a height.
func (*lockedChain) own(t *testing.T, wire *preparedLifecycleTransport, clock *preparedLifecycleClock, code codec.Code, h uint64) *codec.Message {
	t.Helper()
	var found *codec.Message
	preparedLifecycleWait(t, clock, "an own message", func() bool {
		for _, raw := range wire.own(code) {
			m, err := codec.DecodeMessage(code, raw)
			if err != nil {
				t.Fatal(err)
			}
			if m.View.Sequence.CmpUint64(h) == 0 {
				found = m
			}
		}
		return found != nil
	})
	return found
}

// upTo returns an application that has the blocks up to h.
func (c *lockedChain) upTo(h uint64) *testApp {
	a := newTestApp(c.cfgJSON, c.genesis)
	for i := uint64(1); i <= h; i++ {
		a.insert(c.block(i))
	}
	return a
}

// follow stores the blocks up to h, as a synchronisation does.
func (c *lockedChain) follow(t *testing.T, a *testApp, h uint64) {
	t.Helper()
	for i := a.Head().Number.RefLow64() + 1; i <= h; i++ { //wbft:low64 HH-60
		b := c.block(i)
		a.mu.Lock()
		a.insert(b)
		a.mu.Unlock()
		s, err := a.Snapshot(t.Context(), codec.BlockHash(b.Header))
		if err != nil {
			t.Fatal(err)
		}
		a.cons.OnBlockExecuted(s)
		a.cons.OnNewHead(app.NewHead{Header: b.Header, Path: app.Synced})
	}
}

// restored requires that the validator i continues at height 4 with its lock
// and its earlier votes, and that it signs no other vote there.
func (c *lockedChain) restored(t *testing.T, dir string, a *testApp, i int) {
	t.Helper()
	before, err := os.ReadFile(filepath.Join(dir, privvalDir, stateFile))
	if err != nil {
		t.Fatal(err)
	}
	n, wire, clock := c.start(t, dir, a, i)
	defer stop(t, n)
	block := c.proposal.Proposal
	preparedLifecycleWait(t, clock, "the restored lock", func() bool {
		s := n.Runner().Snapshot()
		return s != nil && s.Running && s.State == consensus.Prepared && s.View.Cmp(c.proposal.View) == 0
	})
	other := *block.Header
	other.Time++
	for code, kind := range map[codec.Code]types.SealType{codec.CodePrepare: types.PrepareSeal, codec.CodeCommit: types.CommitSeal} { //wbft:unordered independent votes
		m := &codec.Message{Code: code, View: c.proposal.View, Digest: codec.BlockHash(block.Header)}
		if sig, err := n.signer.SignVote(privval.VoteRequest{Msg: m, SealData: codec.SealData(block.Header, 0, kind)}); err != nil || !sig.Reused {
			t.Errorf("code %d: the earlier vote was not used again: %v", code, err)
		}
		m = &codec.Message{Code: code, View: c.proposal.View, Digest: codec.BlockHash(&other)}
		if _, err := n.signer.SignVote(privval.VoteRequest{Msg: m, SealData: codec.SealData(&other, 0, kind)}); !errors.Is(err, privval.ErrDoubleSign) {
			t.Errorf("code %d: a vote for another block in the same view: %v", code, err)
		}
	}
	if after, err := os.ReadFile(filepath.Join(dir, privvalDir, stateFile)); err != nil || !bytes.Equal(before, after) {
		t.Errorf("the restart changed the sign state: %v", err)
	}
	// The ROUND-CHANGE of the next round carries the lock from the log.
	clock.advance(3 * time.Second)
	rc := c.own(t, wire, clock, codec.CodeRoundChange, 4)
	if rc.PreparedRound == nil || !rc.PreparedRound.IsZero() || rc.PreparedDigest != codec.BlockHash(block.Header) || len(rc.Prepares) != 3 {
		t.Errorf("ROUND-CHANGE without the lock: prepared %v %x, %d PREPARE", rc.PreparedRound, rc.PreparedDigest, len(rc.Prepares))
	}
}

func copyDir(t *testing.T, from string) string {
	t.Helper()
	to := filepath.Join(t.TempDir(), "data")
	if err := os.CopyFS(to, os.DirFS(from)); err != nil {
		t.Fatal(err)
	}
	return to
}

// TestStartBehindLogWithoutSigner: a node without a signer whose application
// is behind the write-ahead log starts, says so, and changes neither the
// records of the log nor the sign state. After it followed the chain, the
// validator continues with its lock.
func TestStartBehindLogWithoutSigner(t *testing.T) {
	c := newLockedChain(t)
	dir, a := copyDir(t, c.decided), c.upTo(0)
	kept := func() ([]wal.Record, []byte) {
		records, _, err := wal.ReadAll(fsys.OS{}, filepath.Join(dir, walDir))
		if err != nil {
			t.Fatal(err)
		}
		state, err := os.ReadFile(filepath.Join(dir, privvalDir, stateFile))
		if err != nil {
			t.Fatal(err)
		}
		return records, state
	}
	records, state := kept()

	events, logs := &syncBuffer{}, &syncBuffer{text: true}
	n, err := c.open(dir, a, a, Deps{Events: events, Logger: slog.New(slog.NewJSONHandler(logs, nil))})
	if err != nil {
		t.Fatalf("start without a signer: %v", err)
	}
	c.follow(t, a, 3)
	stop(t, n)

	var started struct {
		Kind      string
		Handshake string
		Validator bool
		AppBehind map[string]any `json:"app_behind"`
	}
	if err := json.Unmarshal([]byte(strings.SplitN(events.String(), "\n", 2)[0]), &started); err != nil {
		t.Fatal(err)
	}
	if started.Kind != "NODE_START" || started.Handshake != "start" || started.Validator ||
		!reflect.DeepEqual(started.AppBehind, map[string]any{"head": "0", "wal_last_end": "3"}) {
		t.Errorf("start event %+v", started)
	}
	var warnings []map[string]any
	for line := range strings.Lines(logs.String()) {
		var l map[string]any
		if err := json.Unmarshal([]byte(line), &l); err != nil {
			t.Fatal(err)
		}
		if _, ok := l["wal_last_end"]; ok {
			warnings = append(warnings, l)
		}
	}
	if len(warnings) != 1 || warnings[0]["level"] != "WARN" || warnings[0]["head"] != "0" || warnings[0]["wal_last_end"] != "3" {
		t.Errorf("warnings %v", warnings)
	}
	if r, s := kept(); !reflect.DeepEqual(r, records) || !bytes.Equal(s, state) {
		t.Errorf("the run without a signer changed the log (%d records, had %d) or the sign state", len(r), len(records))
	}
	c.restored(t, dir, a, 0)
}

// TestStartBehindLogHeights: from which head on a validator that signed at
// height 4 and whose log ended height 3 starts again.
func TestStartBehindLogHeights(t *testing.T) {
	c := newLockedChain(t)
	for _, x := range []struct {
		name string
		dir  string
		key  int
		head uint64
		ok   bool
	}{
		{"imported blocks, two below the signed height", c.imported, 3, 2, false},
		{"imported blocks, one below the signed height", c.imported, 3, 3, true},
		{"decided blocks, three below the signed height", c.decided, 0, 1, false},
		// The log holds the decided block 3: the node stores it again.
		{"decided blocks, two below the signed height", c.decided, 0, 2, true},
		{"decided blocks, one below the signed height", c.decided, 0, 3, true},
	} {
		t.Run(x.name, func(t *testing.T) {
			dir, a := copyDir(t, x.dir), c.upTo(x.head)
			if x.ok {
				c.restored(t, dir, a, x.key)
				if a.Head().Number.CmpUint64(3) != 0 {
					t.Errorf("head %s, want 3", a.Head().Number)
				}
				return
			}
			_, err := c.open(dir, a, a, Deps{key: c.keys[x.key]})
			if !errors.Is(err, ErrStartRefused) || !errors.Is(err, runner.ErrAppBehind) {
				t.Fatalf("start: %v", err)
			}
			for _, want := range []string{"the head is " + a.Head().Number.String(), "the log ended height 3", "the sign state reaches height 4"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("%q does not name %q", err, want)
				}
			}
		})
	}
}

// noAuthority has no snapshot of any block.
type noAuthority struct{ source.AuthoritySource }

func (noAuthority) Snapshot(context.Context, types.Hash) (*source.AuthoritySnapshot, error) {
	return nil, app.ErrStateUnavailable
}

// TestStartWarningsNameHead: the warnings of the start name the head in JSON
// logs as well.
func TestStartWarningsNameHead(t *testing.T) {
	c := newLockedChain(t)
	logs := &syncBuffer{text: true}
	n, err := New(Config{DataDir: copyDir(t, c.imported)},
		Deps{App: c.upTo(2), Authority: noAuthority{}, Logger: slog.New(slog.NewJSONHandler(logs, nil))})
	if err != nil {
		t.Fatal(err)
	}
	if err := n.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	stop(t, n)
	for _, msg := range []string{"the write-ahead log is one height ahead of the application", "no authority snapshot of the head"} {
		if want := `"msg":"` + msg + `","module":"node","head":"2"`; !strings.Contains(logs.String(), want) {
			t.Errorf("no %s in\n%s", want, logs)
		}
	}
}

// failingApp cannot store a decided block.
type failingApp struct {
	*testApp
	err error
}

func (a *failingApp) FinalizeBlock(context.Context, app.FinalizeRequest) (app.FinalizeResponse, error) {
	return app.FinalizeResponse{}, a.err
}

// TestStartDecidedBlockFails: a decided block of the log that the application
// cannot store refuses the start of every node.
func TestStartDecidedBlockFails(t *testing.T) {
	c := newLockedChain(t)
	for name, key := range map[string][]byte{"with a signer": c.keys[0], "without a signer": nil} { //wbft:unordered independent cases
		t.Run(name, func(t *testing.T) {
			a, failure := c.upTo(2), errors.New("state root differs")
			_, err := c.open(copyDir(t, c.decided), a, &failingApp{testApp: a, err: failure}, Deps{key: key})
			if !errors.Is(err, failure) || !strings.Contains(err.Error(), "finalize the decided block 3 again") {
				t.Fatalf("start: %v", err)
			}
		})
	}
}
