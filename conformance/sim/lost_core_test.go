package sim

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/0xmhha/wbft/consensus"
	"github.com/0xmhha/wbft/consensus/wal"
	"github.com/0xmhha/wbft/types"
)

// lostCoreHeight is the height at which nodes lose the state of their core.
const lostCoreHeight = 3

// lostCore keeps four validators at one height. The proposer of round 0 stops
// before it proposes, so the other three go to round 1. Two of them stop there
// and lose the state of their core, but not their sign state. They start again
// at round 0, together with the proposer of round 0, which now proposes. A
// node decides the height in one of the two rounds and stops before the others
// hear of it. Every message is honest, and only a stop loses messages.
type lostCore struct {
	*simulation
	t      *testing.T
	first  *node   // the proposer of round 0
	keeps  *node   // the node of round 1 that keeps its core
	lose   []*node // the nodes that lose their core
	ending *node   // decides the height and stops
}

func (c *lostCore) in(n *node, round uint64, state consensus.StateName) bool {
	if n.r == nil || n.r.Vars() == nil {
		return false
	}
	v := n.r.Vars()
	return v.View.Sequence.CmpUint64(lostCoreHeight) == 0 && v.View.Round.Cmp(types.RoundFromUint64(round)) == 0 && v.State == state
}

// stopFirst stops the proposer of round 0 at the start of the height.
func (c *lostCore) stopFirst() bool {
	for _, n := range c.nodes {
		if !c.in(n, 0, consensus.AcceptRequest) {
			return false
		}
	}
	c.first = c.byAddr[c.nodes[0].r.Vars().Proposer]
	c.first.stop()
	return true
}

// roundOne waits for a node that has signed its PREPARE of round 1. It keeps
// its core.
func (c *lostCore) roundOne() bool {
	i := slices.IndexFunc(c.nodes, func(n *node) bool {
		return c.in(n, 1, consensus.Preprepared) && n.r.Vars().Proposer != n.v.address
	})
	if i < 0 {
		return false
	}
	c.keeps = c.nodes[i]
	for _, n := range c.nodes {
		if n != c.keeps && n != c.first {
			c.lose = append(c.lose, n)
		}
	}
	return true
}

// decidesAlone makes the next messages of n to the nodes of lose slow, so that
// n decides before they get its COMMIT.
func (c *lostCore) decidesAlone(n *node) {
	c.ending = n
	for _, o := range c.lose {
		c.sc.Links = append(c.sc.Links, Link{From: n.v.address, To: o.v.address, Delay: []time.Duration{time.Second}})
	}
}

// ended waits for the decision of the node of decidesAlone and stops it. What
// it sent and nobody got is lost.
func (c *lostCore) ended() bool {
	if c.ending.head() != lostCoreHeight {
		return false
	}
	c.ending.stop()
	p := Partition{From: c.l.c.Mono(), To: c.l.c.Mono() + 2*time.Second}
	for _, n := range c.nodes {
		if n != c.ending {
			p.Cut = append(p.Cut, [2]types.Address{c.ending.v.address, n.v.address})
		}
	}
	c.sc.Partitions = append(c.sc.Partitions, p)
	return true
}

// restart stops the nodes of lose, changes what the replay of their log needs,
// and starts them and the proposer of round 0.
func (c *lostCore) restart(change func(*node) error, round uint64) {
	for _, n := range c.lose {
		n.stop()
		if err := change(n); err != nil {
			c.t.Fatal(err)
		}
	}
	c.l.after(100*time.Millisecond, func() {
		for _, n := range append(slices.Clone(c.lose), c.first) {
			n.start()
		}
		for _, n := range c.lose {
			if v := n.r.Vars(); v.View.Round.Cmp(types.RoundFromUint64(round)) != 0 || round == 0 && v.LockedRound != nil {
				c.t.Errorf("a node starts in round %s with lock %v, want round %d", v.View.Round, v.LockedRound, round)
			}
		}
	})
}

// newestSegment changes the newest file of the write-ahead log of n.
func newestSegment(n *node, change func(name string) error) error {
	segs, err := wal.Segments(n.fs, walDir)
	if err != nil {
		return err
	}
	return change(walDir + "/" + segs[len(segs)-1].Name)
}

// Validators that lose the state of their core within a height, but not their
// sign state, do not vote again in a round that they have left: two different
// blocks of the height are never decided. The network goes on when the node
// that decided the height is back.
func TestLostCore(t *testing.T) {
	option := consensus.ImprovementSet(0).With(consensus.ValidateRoundProposals)
	for _, cause := range []struct {
		name   string
		round  uint64 // of the core after the restart
		change func(*node) error
	}{
		{"nothing is lost", 1, func(*node) error { return nil }},
		// The log was written with the option, and the replay stops without it.
		{"another option", 0, func(n *node) error { n.spec.Options.Improvements ^= option; return nil }},
		{"the end of the log is missing", 0, func(n *node) error {
			return newestSegment(n, func(name string) error {
				return n.fs.Corrupt(name, func(b []byte) []byte { return b[:len(b)/2] })
			})
		}},
		{"the log is missing", 0, func(n *node) error { return newestSegment(n, n.fs.Remove) }},
	} {
		for _, committed := range []bool{true, false} {
			name := cause.name + " after a ROUND-CHANGE"
			if committed {
				name = cause.name + " after a COMMIT"
			}
			t.Run(name, func(t *testing.T) {
				sc := Scenario{Name: "lost_core", Seed: 1, Validators: testValidators(t, 4), Until: Stop{Duration: 30 * time.Second},
					DefaultLink: Link{Delay: []time.Duration{20 * time.Millisecond}}}
				for range sc.Validators {
					spec := DefaultNode()
					spec.Options.Improvements |= option
					sc.Nodes = append(sc.Nodes, spec)
				}
				s, err := newSimulation(sc)
				if err != nil {
					t.Fatal(err)
				}
				c := &lostCore{simulation: s, t: t}
				steps := []func() bool{c.stopFirst, c.roundOne}
				if committed {
					// The decision of round 1 comes first: the nodes that
					// lose their core have signed its COMMIT.
					steps = append(steps, func() bool { c.decidesAlone(c.keeps); return true }, c.ended,
						func() bool { c.restart(cause.change, cause.round); return true })
				} else {
					// The nodes lose their core before they sign a COMMIT.
					// Round 0 is decided, if at all, while round 1 goes on.
					steps = append(steps,
						func() bool { c.restart(cause.change, cause.round); return true },
						func() bool {
							if !c.in(c.first, 0, consensus.Preprepared) {
								return false
							}
							c.decidesAlone(c.first)
							return true
						}, c.ended)
				}
				steps = append(steps, func() bool {
					if s.l.c.Mono() < 20*time.Second {
						return false
					}
					if !c.ending.alive {
						c.ending.start()
					}
					return true
				})
				s.probe.finished = func() bool {
					for len(steps) > 0 && steps[0]() {
						steps = steps[1:]
					}
					return false
				}
				if err := s.run(context.Background()); err != nil {
					t.Fatal(err)
				}
				if len(steps) > 0 {
					t.Fatalf("%d steps of the scenario did not happen", len(steps))
				}
				res := s.result()
				for _, v := range res.Violations {
					if v.Kind != "replay" {
						t.Errorf("violation: %s", v)
					}
				}
				if refusals := res.Refusals > 0; refusals != (cause.round == 0) {
					t.Errorf("%d signatures refused", res.Refusals)
				}
				for i, h := range res.Heads {
					if h <= lostCoreHeight+1 {
						t.Errorf("head %d of node %d", h, i)
					}
				}
				t.Logf("height %d decided in round %d, heads %v, refusals %d", lostCoreHeight, res.Rounds[lostCoreHeight], res.Heads, res.Refusals)
			})
		}
	}
}
