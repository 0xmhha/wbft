package signguard

import (
	"bytes"
	"errors"
	"log/slog"
	"math"
	"math/big"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"github.com/0xmhha/wbft/chain/validator"
	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/consensus/privval"
	"github.com/0xmhha/wbft/types"
)

var self, other = types.Address{1}, types.Address{2}

// testChain holds the headers 0 to len-1 and counts the reads.
type testChain struct {
	cfg     *types.Config
	headers []*types.Header
	reads   int
}

func (c *testChain) Head() *types.Header { return c.headers[len(c.headers)-1] }
func (c *testChain) HeaderByNumber(n uint64) *types.Header {
	c.reads++
	if n < uint64(len(c.headers)) {
		return c.headers[n]
	}
	return nil
}
func (c *testChain) HeaderByHash(h types.Hash) *types.Header {
	for _, x := range c.headers {
		if x != nil && codec.BlockHash(x) == h {
			return x
		}
	}
	return nil
}
func (c *testChain) HasBlock(h types.Hash, n uint64) bool { return c.Header(h, n) != nil }
func (c *testChain) Header(h types.Hash, n uint64) *types.Header {
	if x := c.HeaderByNumber(n); x != nil && codec.BlockHash(x) == h {
		return x
	}
	return nil
}
func (c *testChain) validatorsAt(n types.Height, parent types.Hash) (*validator.Set, error) {
	return validator.ValidatorsAt(c, c.cfg, n, parent, nil)
}

// newChain builds the blocks 0 to top. in reports whether the validators that
// epoch block e gives contain the key.
func newChain(t *testing.T, top uint64, p types.WBFTParams, transitions []types.Transition, in func(e uint64) bool, at func(n uint64) uint64) *testChain {
	t.Helper()
	policy := uint64(0)
	p.ProposerPolicy = &policy
	if p.EpochLength == 0 {
		p.EpochLength = 10
	}
	c := &testChain{cfg: types.NewConfig(p, transitions, types.GenesisInit{}, nil)}
	for n := range top + 1 {
		h := &types.Header{Number: types.HeightFromUint64(n), Difficulty: big.NewInt(1), Time: at(n)}
		if n > 0 {
			h.ParentHash = codec.BlockHash(c.headers[n-1])
		}
		x := &types.WBFTExtra{GasTip: new(big.Int)}
		epoch, err := validator.IsEpochBlock(c.cfg, h.Number)
		if err != nil {
			t.Fatal(err)
		}
		if epoch {
			who := other
			if in(n) {
				who = self
			}
			x.EpochInfo = &types.EpochInfo{Candidates: []types.Candidate{{Addr: who, Diligence: types.DefaultDiligence}}, Validators: []uint32{0}, BLSPublicKeys: [][]byte{{1}}}
		}
		if err := codec.SetExtra(h, x); err != nil {
			t.Fatal(err)
		}
		c.headers = append(c.headers, h)
	}
	return c
}

func always(uint64) bool { return true }

// clock is a wall clock and a monotonic clock that a test sets apart.
type clock struct {
	wall time.Time
	mono time.Duration
}

func (c *clock) pass(d time.Duration) { c.wall, c.mono = c.wall.Add(d), c.mono+d }

func newGuard(c *testChain, k *clock, log *slog.Logger) *Guard {
	return New(Options{Self: self, Config: c.cfg, Header: c.HeaderByNumber, ValidatorsAt: c.validatorsAt,
		Now: func() time.Time { return k.wall }, Mono: func() time.Duration { return k.mono }, Log: log})
}

func at(sec int64) *clock { return &clock{wall: time.Unix(sec, 999_999_999), mono: time.Hour} }

func word(p privval.VoteProof) string {
	switch {
	case p.Complete:
		return "complete"
	case p.Free:
		return "free above " + p.Mark.String()
	}
	return "refuse"
}

func ask(t *testing.T, g *Guard, n uint64, kept *int64, want string) {
	t.Helper()
	if got := word(g.ProveVote(types.HeightFromUint64(n), kept)); got != want {
		t.Fatalf("height %d: %s, want %s", n, got, want)
	}
}

// The limits of the two proofs, to the second.
func TestLimits(t *testing.T) {
	const start = 5000
	old := func(n uint64) uint64 { return n }
	last := func(sec uint64) func(uint64) uint64 { // block 30 is from sec
		return func(n uint64) uint64 {
			if n == 30 {
				return sec
			}
			return n
		}
	}
	t.Run("a block from after the start", func(t *testing.T) {
		for _, c := range []struct {
			allowance, sec uint64
			want           string
		}{{0, start + 10, "refuse"}, {0, start + 11, "complete"}, {7, start + 17, "refuse"}, {7, start + 18, "complete"}} {
			chain := newChain(t, 30, types.WBFTParams{AllowedFutureBlockTime: c.allowance}, nil, always, last(c.sec))
			ask(t, newGuard(chain, at(start), nil), 31, nil, c.want)
		}
	})
	t.Run("the allowance of a transition", func(t *testing.T) {
		for _, c := range []struct {
			allowance, sec uint64
			want           string
		}{{100, start + 110, "refuse"}, {100, start + 111, "complete"},
			// The smaller one of the transition does not replace the base value.
			{3, start + 17, "refuse"}, {3, start + 18, "complete"},
			// The header check does not use a value that is too large.
			{math.MaxUint64, start + 17, "refuse"}, {math.MaxUint64, start + 18, "complete"},
			{math.MaxInt64 / uint64(time.Second), start + 1000, "refuse"}} {
			tr := []types.Transition{{Block: big.NewInt(30), WBFT: &types.WBFTParams{AllowedFutureBlockTime: c.allowance}}}
			chain := newChain(t, 30, types.WBFTParams{AllowedFutureBlockTime: 7}, tr, always, last(c.sec))
			ask(t, newGuard(chain, at(start), nil), 31, nil, c.want)
		}
	})
	t.Run("a huge block time or allowance", func(t *testing.T) {
		chain := newChain(t, 30, types.WBFTParams{}, nil, always, last(math.MaxUint64))
		ask(t, newGuard(chain, at(start), nil), 31, nil, "complete")
		chain = newChain(t, 30, types.WBFTParams{AllowedFutureBlockTime: math.MaxUint64}, nil, always, last(math.MaxUint64))
		ask(t, newGuard(chain, at(start), nil), 31, nil, "refuse")
	})
	t.Run("a new membership", func(t *testing.T) {
		second := func(sec uint64) func(uint64) uint64 { // blocks 2 and later are from sec
			return func(n uint64) uint64 {
				if n < 2 {
					return n
				}
				return sec
			}
		}
		chain := newChain(t, 5, types.WBFTParams{}, nil, always, second(start-10))
		g := newGuard(chain, at(start), nil)
		ask(t, g, 1, nil, "free above 0")
		ask(t, g, 2, nil, "free above 0")
		for n := uint64(3); n <= 6; n++ {
			ask(t, g, n, nil, "complete")
		}
		chain = newChain(t, 5, types.WBFTParams{}, nil, always, second(start-11))
		g = newGuard(chain, at(start), nil)
		ask(t, g, 2, nil, "free above 0")
		ask(t, g, 3, nil, "refuse")
	})
	t.Run("genesis", func(t *testing.T) {
		// The time of block 0 is not checked by anyone and proves nothing.
		chain := newChain(t, 2, types.WBFTParams{}, nil, always, func(n uint64) uint64 { return start + 1000 + n })
		g := newGuard(chain, at(start), nil)
		ask(t, g, 1, nil, "free above 0")
		ask(t, g, 0, nil, "refuse")
	})
	t.Run("a height above 64 bits", func(t *testing.T) {
		n := types.HeightFromUint64(math.MaxUint64).AddUint64(9)
		if p := newGuard(newChain(t, 3, types.WBFTParams{}, nil, always, old), at(start), nil).ProveVote(n, nil); word(p) != "refuse" {
			t.Fatal(word(p))
		}
	})
}

// The start follows a clock that is corrected forwards, not one that is set
// back, and a kept start replaces it only when it is smaller.
func TestStart(t *testing.T) {
	chain := newChain(t, 30, types.WBFTParams{}, nil, always, func(n uint64) uint64 { return 970 + n }) // block 30 is from 1000
	for _, c := range []struct {
		name  string
		start int64
		jump  time.Duration
		kept  int64
		want  string
	}{
		{"slow clock", 900, 0, -1, "complete"},
		{"slow clock, corrected", 900, 100 * time.Second, -1, "refuse"},
		{"right clock, set back", 1100, -time.Hour, -1, "refuse"},
		{"slow clock, corrected, kept start before it", 900, 100 * time.Second, 900, "complete"},
		{"slow clock, corrected, kept start after the block", 900, 100 * time.Second, 995, "refuse"},
		{"slow clock, later kept start", 900, 0, 5000, "complete"},
	} {
		k := at(c.start)
		g := newGuard(chain, k, nil)
		k.pass(2 * time.Second)
		k.wall = k.wall.Add(c.jump)
		var kept *int64
		if c.kept >= 0 {
			kept = &c.kept
		}
		if got := word(g.ProveVote(types.HeightFromUint64(31), kept)); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
	// The start of a free vote is the corrected one, in whole seconds.
	k := at(5000)
	g := newGuard(chain, k, nil)
	k.pass(time.Minute)
	k.wall = k.wall.Add(30 * time.Second)
	if p := g.ProveVote(types.HeightFromUint64(2), nil); !p.Free || p.Start != 5030 {
		t.Fatal(p)
	}
	k = at(-5000)
	if p := newGuard(newChain(t, 0, types.WBFTParams{}, nil, always, func(uint64) uint64 { return 0 }), k, nil).ProveVote(types.HeightFromUint64(1), nil); !p.Free || p.Start != -5000 {
		t.Fatal(p)
	}
}

// The guard finds the membership as a walk over every height does, on random
// chains with changes of the epoch length and of the validators.
func TestMembership(t *testing.T) {
	seen := map[string]int{}
	for seed := range uint64(300) {
		r := rand.New(rand.NewPCG(seed, 7))
		var tr []types.Transition
		for range r.IntN(3) {
			tr = append(tr, types.Transition{Block: big.NewInt(1 + r.Int64N(40)), WBFT: &types.WBFTParams{EpochLength: 1 + r.Uint64N(8)}})
		}
		times := []uint64{100}
		for range 45 {
			step := uint64(1)
			if r.IntN(8) == 0 {
				step = r.Uint64N(40)
			}
			times = append(times, times[len(times)-1]+step)
		}
		often := 1 + r.IntN(6)
		members := map[uint64]bool{}
		chain := newChain(t, 45, types.WBFTParams{EpochLength: 1 + r.Uint64N(8)}, tr,
			func(e uint64) bool { members[e] = r.IntN(often+1) > 0; return members[e] },
			func(n uint64) uint64 { return times[n] })
		member := func(n uint64) bool { // by the epoch block of every height
			e, err := validator.LastEpochBlock(chain.cfg, types.HeightFromUint64(n-1))
			if err != nil {
				t.Fatal(err)
			}
			return members[e.Big().Uint64()]
		}
		start := int64(times[r.IntN(46)]) + r.Int64N(30)
		g := newGuard(chain, at(start), nil)
		for n := uint64(1); n <= 46; n++ {
			s := n
			for s > 1 && member(s-1) {
				s--
			}
			want := "refuse"
			switch {
			case n > 1 && int64(times[n-1]) > start+10, s < n && int64(times[min(s+1, n-1)]) >= start-10:
				want = "complete"
			case n <= s+1:
				want = "free above " + types.HeightFromUint64(s-1).String()
			}
			ask(t, g, n, nil, want)
			seen[strings.Fields(want)[0]]++
		}
	}
	for _, w := range []string{"refuse", "complete", "free"} {
		if seen[w] < 100 {
			t.Fatalf("%s only %d times", w, seen[w])
		}
	}
}

// An old membership takes a few reads, however long it is.
func TestReads(t *testing.T) {
	chain := newChain(t, 3000, types.WBFTParams{EpochLength: 50}, nil, always, func(n uint64) uint64 { return n })
	g := newGuard(chain, at(1_000_000), nil)
	chain.reads = 0
	ask(t, g, 3001, nil, "refuse")
	if chain.reads > 12 {
		t.Fatalf("%d header reads", chain.reads)
	}
}

// Missing chain data proves nothing, also at a free height.
func TestMissingData(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	chain := newChain(t, 30, types.WBFTParams{}, nil, func(e uint64) bool { return e == 20 }, func(n uint64) uint64 { return n })
	g := newGuard(chain, at(1000), log)
	ask(t, g, 21, nil, "free above 20")
	ask(t, g, 22, nil, "free above 20")
	h := chain.headers[21]
	chain.headers[21] = nil
	ask(t, g, 22, nil, "refuse")
	ask(t, g, 23, nil, "refuse")
	chain.headers[21] = h
	chain.headers[10] = nil // the epoch block that gave the validators of 11 to 20
	ask(t, g, 21, nil, "refuse")
	ask(t, g, 32, nil, "refuse")
	if s := buf.String(); strings.Count(s, "\n") != 1 || !strings.Contains(s, "level=WARN") || !strings.Contains(s, "missing") || !strings.Contains(s, "height=22") {
		t.Fatal(s)
	}
	broken := New(Options{Self: self, Config: chain.cfg, Header: chain.HeaderByNumber, Now: time.Now, Mono: func() time.Duration { return 0 },
		ValidatorsAt: func(types.Height, types.Hash) (*validator.Set, error) { return nil, errors.New("test") }})
	ask(t, broken, 24, nil, "refuse")
	ask(t, broken, 1, nil, "free above 0") // needs no header
}

// One warning for the first refusal, one line when the state is settled.
func TestLog(t *testing.T) {
	var buf bytes.Buffer
	chain := newChain(t, 30, types.WBFTParams{}, nil, always, func(n uint64) uint64 { return n })
	g := newGuard(chain, at(1000), slog.New(slog.NewTextHandler(&buf, nil)))
	ask(t, g, 1, nil, "free above 0")
	if buf.Len() != 0 {
		t.Fatal(buf.String())
	}
	ask(t, g, 30, nil, "refuse")
	ask(t, g, 31, nil, "refuse")
	g.Settled(types.HeightFromUint64(32))
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], "level=WARN") || !strings.Contains(lines[0], "height=30 block_time=29 started=1000") ||
		!strings.Contains(lines[1], "level=INFO") || !strings.Contains(lines[1], "height=32") {
		t.Fatal(buf.String())
	}
}
