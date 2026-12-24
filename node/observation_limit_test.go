package node

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/0xmhha/wbft/app"
	"github.com/0xmhha/wbft/chain/header"
	"github.com/0xmhha/wbft/chain/window"
	"github.com/0xmhha/wbft/codec"
	wire "github.com/0xmhha/wbft/codec/window"
	"github.com/0xmhha/wbft/consensus/runner"
	"github.com/0xmhha/wbft/crypto/bls"
	"github.com/0xmhha/wbft/crypto/ecdsa"
	"github.com/0xmhha/wbft/internal/fsys"
	"github.com/0xmhha/wbft/observe/event"
	"github.com/0xmhha/wbft/types"
)

// observedChain is a chain of one validator with the observation from block
// 1 on. No node or network runs.
type observedChain struct {
	raw    []byte
	rules  *types.Config
	option ObservationConfig
	blocks []*types.Block // from the genesis block on
}

// newObservedChain makes n blocks. Its node checks, stores and adopts one
// block after the other, so replayHeaders 1 is enough for it.
func newObservedChain(t *testing.T, n int) *observedChain {
	t.Helper()
	raw, g := testGenesis(t, testKey(0))
	return newObservedChainAt(t, n, time.Now(), raw, g)
}

// newObservedChainAt makes the first block one second after now, so two chains
// from one genesis block with another now have other blocks above it.
func newObservedChainAt(t *testing.T, n int, now time.Time, raw []byte, g *types.Block) *observedChain {
	t.Helper()
	key := testKey(0)
	rules, err := types.ParseChainConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	private, err := ecdsa.PrivateKeyFromBytes(key)
	if err != nil {
		t.Fatal(err)
	}
	blsKey, err := bls.DeriveSecretKey(key)
	if err != nil {
		t.Fatal(err)
	}
	c := &observedChain{raw: raw, rules: rules, blocks: []*types.Block{g}, option: ObservationConfig{
		Policy: window.Config{ChainID: rules.ChainID, GenesisHash: codec.BlockHash(g.Header), Activation: types.HeightFromUint64(1), Window: 2,
			Codec:      wire.Limits{ExtraBytes: 1 << 20, Proofs: 16, SettlementRows: 32, Validators: 32},
			StateBytes: 1 << 20, CheckpointBytes: 2 << 20, AddressRows: 32},
		Retention: types.HeightFromUint64(3), HistoryWalk: 128, ReplayHeaders: 1, WitnessItems: 64, WitnessBytes: 1 << 20, WitnessChecksPerStep: 32}}
	f := c.follower(t, 1)
	env := &header.Env{Config: rules, Chain: f.app, Now: func() time.Time { return now }, Observation: f.observationRuntime}
	for i := 1; i <= n; i++ {
		now = now.Add(time.Second)
		parent := f.app.Head()
		snapshot, err := f.app.Snapshot(context.Background(), codec.BlockHash(parent))
		if err != nil {
			t.Fatal(err)
		}
		h, err := header.PrepareProposal(env, &types.Header{Number: parent.Number.AddUint64(1), ParentHash: codec.BlockHash(parent), Root: parent.Root,
			TxHash: parent.TxHash, UncleHash: types.EmptyUncleHash, GasLimit: parent.GasLimit, BaseFee: parent.BaseFee, Extra: []byte("observed")},
			header.ProposalInputs{Coinbase: ecdsa.Address(private), Signer: futureHeaderSigner{private}, ParentGasTip: snapshot.GasTip()})
		if err != nil {
			t.Fatal(err)
		}
		if h, err = f.prepare(h); err != nil {
			t.Fatal(err)
		}
		seal := func(phase types.SealType) []types.SealEntry {
			return []types.SealEntry{{Sealer: 0, Seal: blsKey.Sign(codec.SealData(h, 0, phase)).Bytes()}}
		}
		b, err := header.CommitHeader(&types.Block{Header: h, Body: g.Body}, types.RoundFromUint64(0), seal(types.PrepareSeal), seal(types.CommitSeal))
		if err != nil {
			t.Fatal(err)
		}
		if err := header.VerifyHeader(env, b.Header, nil, header.Options{CheckSeals: true, Mode: header.HeaderOnly}); err != nil {
			t.Fatal(err)
		}
		f.store(t, b)
		if err := f.adopt(b.Header); err != nil {
			t.Fatal(err)
		}
		c.blocks = append(c.blocks, b)
	}
	return c
}

// follower is the observation of a node that gets the blocks of the chain.
type follower struct {
	*observationRuntime
	app *testApp
}

func (c *observedChain) follower(t *testing.T, replayHeaders uint64) *follower {
	t.Helper()
	fs := fsys.NewMem()
	if err := fs.MkdirAll("/observation", 0o700); err != nil {
		t.Fatal(err)
	}
	f := &follower{app: newTestApp(c.raw, c.blocks[0])}
	f.observationRuntime = c.runtime(t, f.app, fs, replayHeaders)
	return f
}

func (c *observedChain) runtime(t *testing.T, a *testApp, fs fsys.FS, replayHeaders uint64) *observationRuntime {
	t.Helper()
	option := c.option
	option.ReplayHeaders = replayHeaders
	engine, err := window.NewRecent(option.Policy, option.Retention)
	if err != nil {
		t.Fatal(err)
	}
	return &observationRuntime{cfg: option, engine: engine, chain: a, rules: c.rules, fs: fs, dir: "/observation"}
}

// restart is a new start of the follower's node on the same data.
func (c *observedChain) restart(t *testing.T, f *follower, replayHeaders uint64) error {
	t.Helper()
	r := c.runtime(t, f.app, f.fs, replayHeaders)
	if err := r.recover(); err != nil {
		return err
	}
	f.observationRuntime = r
	return nil
}

func (f *follower) store(t *testing.T, bs ...*types.Block) {
	t.Helper()
	for _, b := range bs {
		f.app.insert(b)
	}
}

// prepare adds the observation to a proposal, as service.PrepareObservation.
func (f *follower) prepare(h *types.Header) (*types.Header, error) {
	n := &Node{state: started, view: &chainView{observation: f.observationRuntime}}
	return (&service{n: n}).PrepareObservation(context.Background(), h)
}

// verify checks the blocks in one batch and returns how many it accepts.
func (f *follower) verify(bs []*types.Block) (int, error) {
	hs := make([]*types.Header, len(bs))
	for i, b := range bs {
		hs[i] = b.Header
		if err := f.VerifyObservation(b.Header, hs[:i]); err != nil {
			return i, err
		}
	}
	return len(bs), nil
}

// TestObservationBatchLimit: of a batch longer than replayHeaders the node
// accepts only the blocks whose state it can derive once they are stored. It
// goes on after them, also after a restart.
func TestObservationBatchLimit(t *testing.T) {
	c := newObservedChain(t, 9)
	for _, limit := range []uint64{1, 2, 4, 8, 9} {
		f := c.follower(t, limit)
		for rest := c.blocks[1:]; len(rest) > 0; {
			n, err := f.verify(rest)
			if want := min(int(limit), len(rest)); n != want {
				t.Fatalf("replayHeaders %d: %d of %d headers accepted, want %d: %v", limit, n, len(rest), want, err)
			}
			if n < len(rest) && (!errors.Is(err, app.ErrTemporary) || !errors.Is(err, window.ErrHistory) ||
				!strings.HasSuffix(err.Error(), "up to block "+rest[n].Header.Number.String())) {
				t.Fatalf("replayHeaders %d: %v", limit, err)
			}
			f.store(t, rest[:n]...)
			// A proposal on the last block needs the same replay as its check.
			next := &types.Header{Number: rest[n-1].Header.Number.AddUint64(1), ParentHash: codec.BlockHash(rest[n-1].Header)}
			if _, err := f.prepare(next); errors.Is(err, errReplayLimit) != (n == int(limit)) || errors.Is(err, errReplayLimit) != errors.Is(err, app.ErrTemporary) {
				t.Fatalf("replayHeaders %d: a proposal %d headers above the state: %v", limit, n+1, err)
			}
			if err := f.adopt(rest[n-1].Header); err != nil {
				t.Fatalf("replayHeaders %d: adopt block %v: %v", limit, rest[n-1].Header.Number, err)
			}
			if err := c.restart(t, f, limit); err != nil {
				t.Fatalf("replayHeaders %d: restart: %v", limit, err)
			}
			rest = rest[n:]
		}
		// The check of a stored block derives its state from the activation on.
		for i, b := range c.blocks[1:] {
			if err := f.VerifyObservation(b.Header, nil); errors.Is(err, app.ErrTemporary) != (i >= int(limit)) || err != nil && i < int(limit) {
				t.Fatalf("replayHeaders %d: stored block %v again: %v", limit, b.Header.Number, err)
			}
		}
	}
	option := c.option
	option.ReplayHeaders = 0
	if err := freezeObservation(&Config{Observation: &option}); !errors.Is(err, ErrConfig) {
		t.Errorf("replayHeaders 0: %v, want %v", err, ErrConfig)
	}
}

// TestObservationRecoveryAdvice: a start whose state is out of reach says
// what to do, and that works.
func TestObservationRecoveryAdvice(t *testing.T) {
	c := newObservedChain(t, 9)
	for _, x := range []struct {
		name string
		// state is the block of state.rlp (0: no file), head the block that
		// the application stored last.
		state, head int
		limit       uint64
		want        string
		away        bool // move state.rlp away
		start       uint64
	}{
		// An earlier version stored one block more than it could replay.
		{"one block too many, no state", 0, 5, 4,
			"window: authenticated history unavailable: more headers to replay than replayHeaders (4) up to block 5; there is no state.rlp: start with replayHeaders 5 until the node stored a new block", false, 5},
		{"one block too many", 3, 8, 4,
			"window: authenticated history unavailable: more headers to replay than replayHeaders (4) from state.rlp (block 3) up to the head (block 8): start with replayHeaders 5 until the node stored a new block", false, 5},
		{"state above a low head", 8, 3, 4,
			"window: authenticated history unavailable: state.rlp is of block 8, which is not a stored ancestor of the head (block 3): take the data of the application and state.rlp from a node with the same policy, or move state.rlp away and start again", true, 4},
		{"state above the head", 8, 6, 4,
			"window: authenticated history unavailable: state.rlp is of block 8, which is not a stored ancestor of the head (block 6): take the data of the application and state.rlp from a node with the same policy, or move state.rlp away and start with replayHeaders 6 until the node stored a new block", true, 6},
	} {
		t.Run(x.name, func(t *testing.T) {
			f := c.follower(t, 9)
			if x.state > 0 {
				f.store(t, c.blocks[1:x.state+1]...)
				if err := f.adopt(c.blocks[x.state].Header); err != nil {
					t.Fatal(err)
				}
			}
			f.app = newTestApp(c.raw, c.blocks[0])
			f.store(t, c.blocks[1:x.head+1]...)
			if err := c.restart(t, f, x.limit); err == nil || err.Error() != x.want || !errors.Is(err, window.ErrHistory) {
				t.Fatalf("start:\n%v\nwant\n%s", err, x.want)
			}
			if x.away {
				if err := f.fs.Rename("/observation/state.rlp", "/observation/state.old"); err != nil {
					t.Fatal(err)
				}
			}
			if x.start > x.limit {
				if err := c.restart(t, f, x.start-1); err == nil {
					t.Fatalf("started with replayHeaders %d", x.start-1)
				}
			}
			if err := c.restart(t, f, x.start); err != nil {
				t.Fatalf("start as told: %v", err)
			}
			next := c.blocks[x.head+1]
			if _, err := f.verify([]*types.Block{next}); err != nil {
				t.Fatal(err)
			}
			f.store(t, next)
			if err := f.adopt(next.Header); err != nil {
				t.Fatal(err)
			}
			if err := c.restart(t, f, x.limit); err != nil {
				t.Fatalf("start with the old replayHeaders: %v", err)
			}
		})
	}
}

// TestObservationRecoveryAdviceOffTheChain: a larger replayHeaders does not
// help when the stored ancestors of the head do not lead to state.rlp, so the
// refused start does not advise one.
func TestObservationRecoveryAdviceOffTheChain(t *testing.T) {
	now := time.Now()
	raw, g := testGenesis(t, testKey(0))
	c := newObservedChainAt(t, 9, now, raw, g)
	fork := newObservedChainAt(t, 3, now.Add(time.Hour), raw, g)
	const want = "window: authenticated history unavailable: state.rlp is of block 3, which is not a stored ancestor of the head (block 8): " +
		"take the data of the application and state.rlp from a node with the same policy, or move state.rlp away and start with replayHeaders 8 until the node stored a new block"
	for name, x := range map[string]struct {
		state *observedChain
		gap   int // block that the application does not have
	}{
		"state of another branch": {state: fork},
		"missing header":          {state: c, gap: 5},
	} {
		t.Run(name, func(t *testing.T) {
			f := c.follower(t, 9)
			f.store(t, x.state.blocks[1:4]...)
			if err := f.adopt(x.state.blocks[3].Header); err != nil {
				t.Fatal(err)
			}
			f.app = newTestApp(c.raw, c.blocks[0])
			f.store(t, c.blocks[1:9]...)
			if x.gap > 0 {
				delete(f.app.byHash, codec.BlockHash(c.blocks[x.gap].Header))
			}
			for _, limit := range []uint64{2, 4, 5, 7} {
				if err := c.restart(t, f, limit); err == nil || err.Error() != want || !errors.Is(err, window.ErrHistory) {
					t.Errorf("replayHeaders %d:\n%v\nwant\n%s", limit, err, want)
				}
			}
		})
	}
}

// failingFS refuses to create files while err is set, as a full disk does.
type failingFS struct {
	fsys.FS
	err error
}

func (f *failingFS) OpenFile(name string, flag int, perm fs.FileMode) (fsys.File, error) {
	if f.err != nil && flag&os.O_CREATE != 0 {
		return nil, f.err
	}
	return f.FS.OpenFile(name, flag, perm)
}

// TestObservationStateWriteFailure: when the node cannot write state.rlp it
// logs that and refuses later headers and proposals because of its own
// state. It does not call the headers invalid. The log and the refusals say
// that the node must be started again, and a new start goes on.
func TestObservationStateWriteFailure(t *testing.T) {
	c := newObservedChain(t, 3)
	f := c.follower(t, 4)
	disk := &failingFS{FS: f.fs}
	f.fs = disk
	f.store(t, c.blocks[1])
	if err := f.adopt(c.blocks[1].Header); err != nil {
		t.Fatal(err)
	}
	f.store(t, c.blocks[2])
	disk.err = errors.New("no space left on device")
	const advice = "observation stopped at block 2, start the node again after the cause is fixed: no space left on device"
	var logs strings.Builder
	var events bytes.Buffer
	n := &Node{state: started, view: &chainView{observation: f.observationRuntime}, log: slog.New(slog.NewTextHandler(&logs, nil)),
		clock: runner.SystemClock(), ev: event.NewWriter(&events, types.Address{1}, "run-1")}
	(&service{n: n}).OnNewHead(app.NewHead{Header: c.blocks[2].Header})
	// The only record says so to event readers, whose schema knows it.
	var record struct{ Kind, What, Error string }
	if err := json.Unmarshal(events.Bytes(), &record); err != nil {
		t.Fatalf("%v: %s", err, events.Bytes())
	}
	if record.Kind != string(event.Health) || record.What != "observation_unavailable" || record.Error != advice {
		t.Errorf("event of the failed write: %s", events.Bytes())
	}
	if s, err := eventSchema(); err != nil {
		t.Fatal(err)
	} else if err := s.Validate(events.Bytes()); err != nil {
		t.Errorf("event of the failed write: %v", err)
	}
	if got := logs.String(); strings.Count(got, "\n") != 1 || !strings.Contains(got, "level=ERROR") || !strings.Contains(got, advice) {
		t.Errorf("log of the failed write:\n%swant one error line with %q", got, advice)
	}
	wantLocal := func(what string, err error) {
		t.Helper()
		if !errors.Is(err, app.ErrTemporary) || !errors.Is(err, disk.err) || strings.Count(err.Error(), advice) != 1 {
			t.Errorf("%s: %v, want %v with the cause and %q", what, err, app.ErrTemporary, advice)
		}
	}
	// A later head changes neither the block nor the cause.
	if err := f.adopt(c.blocks[3].Header); !errors.Is(err, disk.err) || err.Error() != advice {
		t.Errorf("a later head: %v, want %q", err, advice)
	}
	wantLocal("check of the next header", f.VerifyObservation(c.blocks[3].Header, nil))
	_, err := f.prepare(&types.Header{Number: types.HeightFromUint64(3), ParentHash: codec.BlockHash(c.blocks[2].Header)})
	wantLocal("proposal", err)

	disk.err = nil
	if err := c.restart(t, f, 4); err != nil {
		t.Fatal(err)
	}
	if _, err := f.verify(c.blocks[3:]); err != nil {
		t.Fatalf("after a new start: %v", err)
	}
}

// TestObservationLeftoverStateFile: a process that ended while it wrote
// state.rlp leaves the unfinished file. The next one writes state.rlp again.
func TestObservationLeftoverStateFile(t *testing.T) {
	c := newObservedChain(t, 2)
	f := c.follower(t, 4)
	left, err := f.fs.OpenFile("/observation/state.rlp.tmp", os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := left.Write(make([]byte, 1<<16)); err != nil {
		t.Fatal(err)
	}
	if err := left.Close(); err != nil {
		t.Fatal(err)
	}
	for _, b := range c.blocks[1:] {
		f.store(t, b)
		if err := f.adopt(b.Header); err != nil {
			t.Fatalf("adopt block %v: %v", b.Header.Number, err)
		}
		if err := c.restart(t, f, 1); err != nil {
			t.Fatalf("start at block %v: %v", b.Header.Number, err)
		}
	}
}

// TestObservationSmallestReplayHeaders: a node can get block N+1 between the
// moment the application stored block N and the moment it reported N as the
// head. With replayHeaders 1 the node refuses such a block, with 2 it does not.
func TestObservationSmallestReplayHeaders(t *testing.T) {
	c := newObservedChain(t, 3)
	for limit, refused := range map[uint64]bool{1: true, 2: false} {
		f := c.follower(t, limit)
		f.store(t, c.blocks[1])
		if err := f.adopt(c.blocks[1].Header); err != nil {
			t.Fatal(err)
		}
		f.store(t, c.blocks[2]) // not reported yet
		if err := f.VerifyObservation(c.blocks[3].Header, nil); errors.Is(err, app.ErrTemporary) != refused || err != nil && !refused {
			t.Errorf("replayHeaders %d: %v", limit, err)
		}
		if err := f.adopt(c.blocks[2].Header); err != nil {
			t.Fatal(err)
		}
		if err := f.VerifyObservation(c.blocks[3].Header, nil); err != nil {
			t.Errorf("replayHeaders %d, after the report: %v", limit, err)
		}
	}
}
