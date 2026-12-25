package sim

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/consensus/privval"
	"github.com/0xmhha/wbft/types"
)

// These tests run validators with the takeover guard. By default they use few
// seeds, and with -short most of them do not run; WBFT_SIM_SEEDS=300 is the
// long form.

const sec = time.Second

// never is a start after the end of a run.
const never = time.Duration(1 << 62)

// guardSeeds is the number of seeds: WBFT_SIM_SEEDS, or n, or short with -short,
// where 0 skips the test.
func guardSeeds(t *testing.T, n, short int64) int64 {
	t.Helper()
	switch {
	case os.Getenv("WBFT_SIM_SEEDS") != "":
		return int64(seedCount(t, 0))
	case !testing.Short():
		return n
	case short == 0:
		t.Skip("runs without -short")
	}
	return short
}

// guardRun is one simulation. It records what the guard has to prevent: a
// vote at a height that the lost process of the same key had reached.
type guardRun struct {
	*simulation
	top     uint64   // highest head
	voted   []uint64 // per node, the highest height with a vote
	lost    []uint64 // per node, voted when its files were lost
	again   []string // votes at or below lost, above the free heights
	refused []int    // per node, refused votes

	signed   func(n *node, m *codec.Message)
	imported func(n *node, h uint64)
}

// newGuardRun makes the validators of sc start at the given times; the others
// start at once.
func newGuardRun(t *testing.T, sc Scenario, guarded bool, starts ...time.Duration) *guardRun {
	t.Helper()
	sc.NoProgress = true
	sc.Until.Height = 0
	for i := range sc.Validators {
		if i == len(sc.Nodes) {
			sc.Nodes = append(sc.Nodes, DefaultNode())
		}
		sc.Nodes[i].TakeoverGuard = guarded
		if i < len(starts) {
			sc.Nodes[i].StartAfter = min(starts[i], sc.Until.Duration-1)
		}
	}
	s, err := newSimulation(sc)
	if err != nil {
		t.Fatal(err)
	}
	n := len(sc.Validators)
	g := &guardRun{simulation: s, voted: make([]uint64, n), lost: make([]uint64, n), refused: make([]int, n)}
	s.probe.signed = func(n *node, req privval.VoteRequest, _ []byte, err error) {
		h := req.Msg.View.Sequence.Big().Uint64()
		if err != nil {
			g.refused[n.i]++
			return
		}
		if h > privval.FreeHeights && h <= g.lost[n.i] {
			g.again = append(g.again, fmt.Sprintf("node %d code %d at %d/%s, lost votes up to %d", n.i, req.Msg.Code, h, req.Msg.View.Round, g.lost[n.i]))
		}
		g.voted[n.i] = max(g.voted[n.i], h)
		if g.signed != nil {
			g.signed(n, req.Msg)
		}
	}
	s.probe.imported = func(n *node, h uint64) {
		g.top = max(g.top, h)
		if g.imported != nil {
			g.imported(n, h)
		}
	}
	return g
}

// until runs until done reports true or the time of the scenario is over.
func (g *guardRun) until(t *testing.T, done func() bool) {
	t.Helper()
	g.probe.finished = done
	if err := g.run(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// doubles returns the double signatures above the free heights, and fails the
// test for every other violation.
func (g *guardRun) doubles(t *testing.T) (out []string) {
	t.Helper()
	for _, v := range g.result().Violations {
		if v.Kind != "double_sign" {
			t.Errorf("seed %d: %s", g.sc.Seed, v)
		} else if !strings.Contains(v.Detail, "view (1,") && !strings.Contains(v.Detail, "view (2,") {
			out = append(out, v.String())
		}
	}
	return out
}

// goesOn fails the test when the chain did not reach height h without a
// violation.
func (g *guardRun) goesOn(t *testing.T, h uint64) {
	t.Helper()
	g.until(t, func() bool { return g.top >= h })
	if d := g.doubles(t); len(d) > 0 || len(g.again) > 0 {
		t.Errorf("seed %d: %v %v", g.sc.Seed, d, g.again)
	}
	if g.top < h {
		t.Errorf("seed %d: the chain stands at %v, want %d; refused votes %v", g.sc.Seed, g.result().Heads, h, g.refused)
	}
}

// lose removes the files of a node that is down. The new process finds the
// chain up to height kept.
func (g *guardRun) lose(n *node, kept uint64) {
	g.lost[n.i] = g.voted[n.i]
	old := n.app.chain
	n.app = newApp(n)
	for h := uint64(1); h <= kept && old.byNum[h] != nil; h++ {
		n.app.chain.insert(old.byNum[h])
		n.app.snapshot(old.byNum[h].Header)
	}
	n.damage(DiskLoseState)
}

// end stops a node: "stop" is an orderly stop, "kill" loses what the process
// holds in memory, "crash" also what is not synced to the disk.
func end(n *node, way string) {
	switch {
	case way == "stop":
		n.stop()
	case way == "crash" || !n.alive:
		n.crash()
	default:
		n.s.crashes++
		n.alive, n.down, n.r = false, true, nil
		n.stopRequested, n.restartRequested = false, false
		n.engineActions = nil
		n.app.dropPending()
	}
}

func fastLinks() Link {
	return Link{Delay: []time.Duration{time.Millisecond, 5 * time.Millisecond, 20 * time.Millisecond, 60 * time.Millisecond}}
}

// The process of validator a votes at heights that the others do not decide,
// because a is cut off and one more validator is down. It ends, and a new
// process with the same key starts without its files. It must not vote at those
// heights again. Without the guard it does, and signs two votes for one view.
//
// The first ten seconds of a membership, and the clock difference more, are not
// protected; the runs are later.
func TestGuardFormerProcess(t *testing.T) {
	doubles := 0 // without the guard
	for i, c := range []struct {
		name string
		kept uint64        // blocks that the new process finds
		skew time.Duration // clock of a
		back time.Duration // b comes back so long after the end of a
		stop bool          // the new process stops during the catch-up and starts again
	}{
		{"no files", 0, 0, 12 * sec, false},
		{"old copy of the chain", 5, 0, 12 * sec, false},
		{"clock 9 s behind", 0, -9 * sec, 12 * sec, false},
		{"clock 9 s ahead", 0, 9 * sec, 12 * sec, false},
		{"stop during the catch-up", 0, 0, 25 * sec, true},
	} {
		if testing.Short() && i > 0 {
			break
		}
		t.Run(c.name, func(t *testing.T) {
			again := 0
			for seed := range guardSeeds(t, 2, 2) {
				for _, guarded := range []bool{true, false} {
					r := seedRand(seed, 14)
					i := r.IntN(4)
					sc := base("former_process", seed, testValidators(t, 4), 4, 0)
					at := 14*sec + c.skew.Abs() + ms(r, 5, 990)
					down := at + 3500*time.Millisecond + ms(r, 0, 900)
					sc.Until.Duration = down + c.back + 200*sec
					cut := Partition{From: at, To: down}
					for k := range sc.Validators {
						if k != i {
							cut.Cut = append(cut.Cut, [2]types.Address{addrOf(sc.Validators[i]), addrOf(sc.Validators[k])})
						}
					}
					sc.Partitions = []Partition{cut}
					sc.Nodes = []NodeSpec{DefaultNode(), DefaultNode(), DefaultNode(), DefaultNode()}
					sc.Nodes[i].ClockSkew = c.skew
					g := newGuardRun(t, sc, guarded)
					a, b := g.nodes[i], g.nodes[(i+1)%4]
					start := down + ms(r, 300, 1500)
					g.l.after(at, b.crash)
					g.l.after(down, func() { a.crash(); g.lose(a, c.kept) })
					g.l.after(start, a.start)
					g.l.after(down+c.back, b.start)
					if c.stop {
						g.probe.lostBlock = func(_, dst *node, b *types.Block) bool { return dst == a && a.inc == 2 && index(b.Header) > 4 }
						g.l.after(start+550*time.Millisecond, a.crash)
						g.l.after(start+1550*time.Millisecond, a.start)
					}
					g.until(t, func() bool { return g.lost[i] > 0 && g.voted[i] > g.lost[i]+1 && b.alive })
					d := g.doubles(t)
					switch {
					case g.lost[i] < 10 || g.voted[i] < g.lost[i]+2:
						t.Errorf("seed %d, guard %v: lost votes up to %d, new ones up to %d, chain at %d", seed, guarded, g.lost[i], g.voted[i], g.top)
					case !guarded:
						again += len(g.again)
						doubles += len(d)
					case len(g.again) > 0 || len(d) > 0:
						t.Errorf("seed %d: %v %v", seed, g.again, d)
					}
				}
			}
			t.Logf("without the guard: %d votes at heights of the former process", again)
			if again == 0 {
				t.Error("without the guard nothing happens: the test shows nothing")
			}
		})
	}
	t.Logf("without the guard: %d double signatures", doubles)
	if doubles == 0 && !testing.Short() {
		t.Error("without the guard no double signature: the test shows nothing")
	}
}

// A validator without its files is silent for the margin and little more, and
// the others go on.
func TestGuardSilence(t *testing.T) {
	for seed := range guardSeeds(t, 3, 0) {
		kept := []uint64{0, 5, 1 << 40}[seed%3] // blocks that the new process finds
		r := seedRand(seed, 31)
		sc := base("silence", seed, testValidators(t, 4), 4, 0)
		at := 14*sec + ms(r, 0, 990)
		sc.Until.Duration = at + 40*sec
		g := newGuardRun(t, sc, true)
		a := g.nodes[r.IntN(4)]
		var first time.Duration
		var height uint64
		g.signed = func(n *node, m *codec.Message) {
			if h := m.View.Sequence.Big().Uint64(); n == a && first == 0 && a.inc == 2 && h > privval.FreeHeights {
				first, height = g.l.c.Mono()-at-sec, h
			}
		}
		g.l.after(at, func() { a.crash(); g.lose(a, kept) })
		g.l.after(at+sec, a.start)
		g.goesOn(t, 32)
		if first < 10*sec || first > 14*sec || height < g.lost[a.i]+10 {
			t.Errorf("seed %d, %d blocks kept: first vote %v after the start at height %d, lost votes up to %d", seed, kept, first, height, g.lost[a.i])
		}
	}
}

// New networks start with the guard on, also when the validators start apart
// and when one of the three that are needed has a wrong clock.
func TestGuardNewNetwork(t *testing.T) {
	slow := func(sc *Scenario) {
		sc.DefaultLink = Link{Delay: []time.Duration{50 * time.Millisecond, 200 * time.Millisecond, 400 * time.Millisecond}}
	}
	skew := func(d time.Duration) func(*Scenario) {
		return func(sc *Scenario) {
			sc.Nodes = []NodeSpec{DefaultNode(), DefaultNode(), DefaultNode()}
			sc.Nodes[2].ClockSkew = d
		}
	}
	for _, c := range []struct {
		name   string
		starts []time.Duration
		edit   func(*Scenario)
	}{
		{"together", nil, nil},
		{"slow links", nil, slow},
		{"slow import", nil, func(sc *Scenario) {
			sc.Nodes = []NodeSpec{DefaultNode(), DefaultNode()}
			sc.Nodes[0].ImportDelay = []time.Duration{800 * time.Millisecond}
			sc.Nodes[1].ImportDelay = sc.Nodes[0].ImportDelay
		}},
		{"one late", []time.Duration{0, 0, 0, 5 * sec}, nil},
		{"two late", []time.Duration{0, 0, 25 * sec, 26 * sec}, nil},
		{"third after 55 s", []time.Duration{0, 0, 55 * sec, never}, nil},
		{"third after 120 s", []time.Duration{0, 0, 120 * sec, never}, nil},
		{"every 20 s", []time.Duration{0, 20 * sec, 40 * sec, 60 * sec}, nil},
		{"clock 9 s ahead", []time.Duration{0, 0, 3 * sec, never}, skew(9 * sec)},
		{"clock 9 s behind", []time.Duration{0, 0, 3 * sec, never}, skew(-9 * sec)},
	} {
		t.Run(c.name, func(t *testing.T) {
			for seed := range guardSeeds(t, 1, 0) {
				sc := base("new_network", seed, testValidators(t, 4), 4, 0)
				sc.Until.Duration = 400 * sec
				if c.edit != nil {
					c.edit(&sc)
				}
				newGuardRun(t, sc, true, c.starts...).goesOn(t, 8)
			}
		})
	}
}

// The validators of a new network stop in the first heights, one after the
// other, and start again. Their start is then later than the blocks that they
// signed; the start that the sign state keeps lets them go on.
func TestGuardStopsInFirstHeights(t *testing.T) {
	for seed := range guardSeeds(t, 6, 2) {
		r := seedRand(seed, 611)                // without the kept start, seeds 1, 3 and 5 stand still
		k := []uint64{1, 1, 1, 2, 3}[r.IntN(5)] // after this block
		way, spread := []string{"stop", "kill", "crash"}[seed%3], []time.Duration{3 * sec, 3 * sec, sec}[r.IntN(3)]
		down := []time.Duration{12 * sec, 25 * sec, 600 * sec}[r.IntN(3)]
		sc := base("stops_in_first_heights", seed, testValidators(t, 4), 4, 0)
		sc.Until.Duration = down + 90*sec
		sc.DefaultLink = fastLinks()
		g := newGuardRun(t, sc, true)
		at, order, done := ms(r, 0, 300), r.Perm(4), false
		g.imported = func(_ *node, h uint64) {
			if done || h != k {
				return
			}
			done = true
			for i, x := range g.nodes {
				g.l.after(at+time.Duration(order[i])*spread/3, func() { end(x, way) })
				g.l.after(at+spread+down+ms(r, 0, 1000), x.start)
			}
		}
		g.goesOn(t, k+6)
	}
}

// The same when the processes end within 80 ms of the proposal of height 2, so
// that some hold votes or a lock there.
func TestGuardStopsWithLock(t *testing.T) {
	for _, stay := range []bool{false, true} { // one validator does not stop
		for seed := range guardSeeds(t, 3, 0) {
			r := seedRand(seed, 91)
			way := []string{"stop", "kill", "crash"}[seed%3]
			down := time.Duration(12+r.IntN(49)) * sec
			sc := base("stops_with_lock", seed, testValidators(t, 4), 4, 0)
			sc.Until.Duration = down + 200*sec
			sc.DefaultLink = fastLinks()
			var starts []time.Duration
			if seed%2 == 1 {
				starts = []time.Duration{0, 0, 55 * sec, 56 * sec}
				sc.Until.Duration += 60 * sec
			}
			g := newGuardRun(t, sc, true, starts...)
			at, who, done := ms(r, 0, 80), r.IntN(4), false
			g.signed = func(_ *node, m *codec.Message) {
				if done || m.Code != codec.CodePreprepare || m.View.Sequence.CmpUint64(2) != 0 {
					return
				}
				done = true
				for i, x := range g.nodes {
					if stay && i == who {
						continue
					}
					g.l.after(at, func() { end(x, way) })
					g.l.after(at+down+ms(r, 0, 1000), x.start)
				}
			}
			g.goesOn(t, 8)
		}
	}
}

// Three of four validators run. The third starts late, so that the first
// blocks are from its start on, and stops once right after block 1 or 2.
func TestGuardLateValidatorStops(t *testing.T) {
	for _, late := range []time.Duration{15 * sec, 55 * sec} {
		for _, down := range []time.Duration{500 * time.Millisecond, 12 * sec, 60 * sec} {
			t.Run(fmt.Sprintf("starts at %v, down %v", late, down), func(t *testing.T) {
				for seed := range guardSeeds(t, 1, 0) {
					r := seedRand(seed, 62)
					k := uint64(1 + r.IntN(2))
					sc := base("late_validator_stops", seed, testValidators(t, 4), 4, 0)
					sc.Until.Duration = 3*late + 3*down + 100*sec
					sc.DefaultLink = fastLinks()
					g := newGuardRun(t, sc, true, 0, 0, late, never)
					at, done := ms(r, 0, 1000), false
					g.imported = func(_ *node, h uint64) {
						if done || h != k {
							return
						}
						done = true
						g.l.after(at, g.nodes[2].stop)
						g.l.after(at+down, g.nodes[2].start)
					}
					g.goesOn(t, k+6)
				}
			})
		}
	}
}

// Validators join, leave and come back at epoch blocks; new validators need
// two free heights like those of the genesis.
func TestGuardEpochs(t *testing.T) {
	first := []int{0, 1, 2, 3}
	for _, c := range []struct {
		name    string
		genesis int
		epochs  [][]int // candidates of the epoch blocks 10, 20, ...
		late    map[int]time.Duration
		event   func(g *guardRun)
	}{
		{"4 to 7", 4, [][]int{{0, 1, 2, 3, 4, 5, 6}}, nil, nil},
		{"4 to 7, the new ones start at 8 s", 4, [][]int{{0, 1, 2, 3, 4, 5, 6}}, map[int]time.Duration{4: 8 * sec, 5: 8 * sec, 6: 8 * sec}, nil},
		{"7 to 4, two start at 5 s", 7, [][]int{{0, 1, 5, 6}}, map[int]time.Duration{5: 5 * sec, 6: 5 * sec}, nil},
		{"4 to 4 others", 4, [][]int{{4, 5, 6, 7}}, map[int]time.Duration{4: 5 * sec, 5: 5 * sec, 6: 5 * sec, 7: 5 * sec}, nil},
		{"5 to 4 and back", 5, [][]int{first, {0, 1, 2, 3, 4}}, nil, nil},
		{"two leave and come back", 4, [][]int{{0, 1, 4, 5}, first}, nil, nil},
		{"two restart before they come back", 4, [][]int{{0, 1, 4, 5}, first}, nil, func(g *guardRun) {
			for _, i := range []int{2, 3} {
				g.l.after(15*sec, g.nodes[i].crash)
				g.l.after(16*sec, g.nodes[i].start)
			}
		}},
		{"two lose their files before they come back", 4, [][]int{{0, 1, 4, 5}, first}, nil, func(g *guardRun) {
			for _, i := range []int{2, 3} {
				g.l.after(17*sec, func() { g.nodes[i].crash(); g.lose(g.nodes[i], 0) })
				g.l.after(18*sec, g.nodes[i].start)
			}
		}},
		{"all stop when two are back", 4, [][]int{{0, 1, 4, 5}, first}, nil, func(g *guardRun) {
			done, at, k := false, ms(seedRand(g.sc.Seed, 71), 0, 1000), 21+uint64(g.sc.Seed%2)
			g.imported = func(_ *node, h uint64) {
				if done || h != k {
					return
				}
				done = true
				for _, x := range g.nodes {
					g.l.after(at, x.stop)
					g.l.after(at+25*sec, x.start)
				}
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			for seed := range guardSeeds(t, 1, 0) {
				sc := base("epochs", seed, testValidators(t, 8), 8, 0)
				sc.Genesis, sc.Params.EpochLength = c.genesis, 10
				for i, e := range c.epochs {
					sc.Epochs = append(sc.Epochs, EpochChange{Block: uint64(10 * (i + 1)), Candidates: e})
				}
				starts := make([]time.Duration, 8)
				for i, d := range c.late { //wbft:unordered one entry per validator
					starts[i] = d
				}
				g := newGuardRun(t, sc, true, starts...)
				if c.event != nil {
					c.event(g)
				}
				g.goesOn(t, uint64(10*len(c.epochs)+6))
			}
		})
	}
}

// Random stops of validators that keep their files, around the first heights
// of a membership. When all are back, the chain goes on.
func TestGuardRandomStops(t *testing.T) {
	for _, epochs := range []bool{false, true} {
		t.Run(fmt.Sprintf("epochs %v", epochs), func(t *testing.T) {
			for seed := range guardSeeds(t, 4, 1) {
				r := seedRand(seed, 101)
				nv, first := 4, uint64(r.IntN(3))
				if epochs {
					nv, first = 6, uint64(9+r.IntN(4)+10*r.IntN(2))
				}
				sc := base("random_stops", seed, testValidators(t, nv), nv, 0)
				sc.Until.Duration = 2000 * sec
				sc.DefaultLink = fastLinks()
				if epochs {
					sc.Genesis, sc.Params.EpochLength = 4, 10
					sc.Epochs = []EpochChange{{Block: 10, Candidates: []int{0, 1, 4, 5}}, {Block: 20, Candidates: []int{0, 1, 2, 3}}}
				}
				apart := []int{3000, 60000}[r.IntN(2)]
				starts := make([]time.Duration, nv)
				for i := range starts {
					starts[i] = ms(r, 0, apart)
				}
				g := newGuardRun(t, sc, true, starts...)
				quiet, last := false, uint64(0)
				var wave func(k int)
				wave = func(k int) { // stops some validators and starts them again
					if k == 0 {
						quiet, last = true, max(g.top, first)
						for _, x := range g.nodes {
							if !x.alive {
								x.start()
							}
						}
						return
					}
					at, spread, down := ms(r, 0, 1500), ms(r, 0, 3000), ms(r, 200, 40000)
					way, who := []string{"stop", "kill", "crash"}[r.IntN(3)], r.Perm(nv)[:1+r.IntN(nv)]
					for j, i := range who {
						x := g.nodes[i]
						g.l.after(at+time.Duration(j)*spread/time.Duration(len(who)), func() { end(x, way) })
						g.l.after(at+spread+down+ms(r, 0, 1000), func() {
							if !x.alive {
								x.start()
							}
						})
					}
					g.l.after(at+spread+down+2*sec, func() { wave(k - 1) })
				}
				begun, waves := first == 0, 1+r.IntN(3)
				if begun {
					g.l.after(ms(r, 0, apart), func() { wave(waves) })
				}
				g.imported = func(_ *node, h uint64) {
					if !begun && h >= first {
						begun = true
						wave(waves)
					}
				}
				g.until(t, func() bool { return quiet && g.top >= last+6 })
				if d := g.doubles(t); len(d) > 0 || !quiet || g.top < last+6 {
					t.Errorf("seed %d: %v; all back: %v, chain at %v, want %d; refused votes %v", seed, d, quiet, slices.Max(g.result().Heads), last+6, g.refused)
				}
			}
		})
	}
}
