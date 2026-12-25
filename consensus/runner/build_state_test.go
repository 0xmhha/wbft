package runner

import (
	"slices"
	"testing"
	"time"

	"github.com/0xmhha/wbft/chain/validator"
	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/consensus"
	"github.com/0xmhha/wbft/consensus/wal"
	"github.com/0xmhha/wbft/observe/event"
	"github.com/0xmhha/wbft/types"
)

// lateVotes is what a builder got for a block on a head.
type lateVotes struct{ prepared, committed []types.SealEntry }

func readLateVotes(n *tnode, head *types.Header) lateVotes {
	p, c := n.r.ExtraSeals(head)
	return lateVotes{p, c}
}

// eagerBuilder is a builder that needs less time than the step that asks it:
// a goroutine reads the late votes at once, and the step waits for it at the
// slow write that follows the request.
type eagerBuilder struct {
	n    *tnode
	got  chan lateVotes // of the last request; nil after a slow write took it
	seen []lateVotes
}

func (b *eagerBuilder) build(consensus.RequestBuild) {
	got, head := make(chan lateVotes, 1), b.n.chain.Head()
	b.got = got
	go func() { got <- readLateVotes(b.n, head) }()
}

// slowWrite is a write that ends after the builder read the votes.
func (b *eagerBuilder) slowWrite() {
	if b.got == nil {
		return
	}
	select {
	case v := <-b.got:
		b.seen = append(b.seen, v)
	case <-time.After(10 * time.Second):
		b.n.t.Error("the builder did not read the late votes")
	}
	b.got = nil
}

// slowEvents is an event sink whose timer records take long.
type slowEvents struct {
	EventSink
	slow func()
}

func (e slowEvents) Write(r event.Record, at event.Stamp) error {
	if r.Kind == event.TimerArm {
		e.slow()
	}
	return e.EventSink.Write(r, at)
}

// enter makes b the head.
func (n *tnode) enter(b *types.Block) {
	n.t.Helper()
	n.chain.head = b.Header
	n.r.NewHead(b.Header)
	n.r.Pump()
	if err := n.r.Halted(); err != nil {
		n.t.Fatal(err)
	}
}

// useRoundChangeDomain selects the chain rule of this name from height 10 on.
func (n *tnode) useRoundChangeDomain() {
	n.t.Helper()
	config, err := types.ParseChainConfig([]byte(`{"chainId":7,"anzeon":{"wbft":{"requestTimeoutSeconds":2,"blockPeriodSeconds":1,"epochLength":10,"proposerPolicy":0}},"wbftRules":{"consensusRules":{"roundChangeDomain":10}}}`))
	if err != nil {
		n.t.Fatal(err)
	}
	rule, err := types.DomainForConfig(config, types.Hash{1})
	if err != nil || rule == nil {
		n.t.Fatal("no round-change domain", err)
	}
	n.opts.Config, n.opts.RoundChangeDomain = config, rule
}

// epochNode is validator 1 at height 11, the first height after an epoch
// block that changed the order of the validators. Its block 11, which it
// returns with the validator set of the height, is decided with its own votes
// and those of voters, of which all after the second came late.
func epochNode(t *testing.T, domain bool, voters ...int) (*tnode, *validator.Set, *types.Block) {
	t.Helper()
	k := newKeys(t, 4)
	n := newTNode(t, k, 1)
	n.noJournal = true
	if domain {
		n.useRoundChangeDomain()
	}
	n.boot()
	t.Cleanup(func() { closeValidatorHistoryNode(t, n) })
	if (n.r.validatorHistory != nil) != domain {
		t.Fatal("wrong write-ahead log for the rule")
	}

	var addrs []types.Address
	var pubs [][]byte
	for _, i := range []int{2, 3, 0, 1} {
		addrs, pubs = append(addrs, k.addrs[i]), append(pubs, k.bls[i].PublicKey().Bytes())
	}
	next, err := validator.NewSet(addrs, pubs, types.ProposerPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	n.chain.vs = next
	n.enter(block(t, 10, 0, k.addrs[1], codec.BlockHash(n.chain.head)))

	proposer := slices.Index(k.addrs, n.r.Snapshot().Proposer)
	if proposer == 1 || proposer == 3 {
		t.Fatalf("validator %d proposes block 11", proposer)
	}
	b := block(t, 11, 1, k.addrs[proposer], codec.BlockHash(n.chain.head))
	n.deliver(proposer, codec.CodePreprepare, k.preprepare(t, proposer, view(11, 0), b))
	for _, code := range []codec.Code{codec.CodePrepare, codec.CodeCommit} {
		for _, i := range voters {
			n.deliver(i, code, k.vote(t, i, code, view(11, 0), b))
		}
	}
	if s := n.r.Snapshot(); s.View.Cmp(view(11, 0)) != 0 || len(s.ExtraPrepare) != len(voters)-2 || len(s.ExtraCommit) != len(voters)-2 {
		t.Fatalf("late votes at %v: %d PREPARE, %d COMMIT", s.View, len(s.ExtraPrepare), len(s.ExtraCommit))
	}
	return n, next, b
}

// wantVotes checks that v has exactly the votes of voters, each with the index
// of its validator in set.
func wantVotes(t *testing.T, k *keys, set *validator.Set, b *types.Block, v lateVotes, voters ...int) {
	t.Helper()
	for _, x := range []struct {
		name  string
		seals []types.SealEntry
		phase types.SealType
	}{{"PREPARE", v.prepared, types.PrepareSeal}, {"COMMIT", v.committed, types.CommitSeal}} {
		got := map[string]uint32{}
		for _, e := range x.seals {
			got[string(e.Seal)] = e.Sealer
		}
		if len(x.seals) != len(voters) {
			t.Errorf("%d %s votes, want %d", len(x.seals), x.name, len(voters))
		}
		for _, i := range voters {
			at, ok := got[string(k.bls[i].Sign(codec.SealData(b.Header, 0, x.phase)).Bytes())]
			if want, _ := set.IndexOf(k.addrs[i]); !ok || at != uint32(want) {
				t.Errorf("%s of validator %d: found %t with index %d, want index %d", x.name, i, ok, at, want)
			}
		}
	}
}

// The block after next to an epoch block merges the late votes for its
// parent by the validator set of the parent, also when its builder reads them
// before the step that asked for the block has ended: a slow write of that
// step does not give the builder the state of the height before, whose set
// is the one of the last epoch.
func TestLateVotesOfBuilderDuringSlowWrite(t *testing.T) {
	for _, domain := range []bool{true, false} {
		t.Run(map[bool]string{true: "round-change domain", false: "plain"}[domain], func(t *testing.T) {
			n, set, b := epochNode(t, domain, 0, 2, 3)
			builder := &eagerBuilder{n: n}
			n.app.onBuild = builder.build
			if domain {
				write := n.r.validatorHistory.write
				n.r.validatorHistory.write = func(rec wal.Record, sync bool) (wal.Position, error) {
					if sync {
						builder.slowWrite()
					}
					return write(rec, sync)
				}
			} else {
				n.r.d.Events = slowEvents{n.r.d.Events, builder.slowWrite}
			}
			n.enter(b)
			if len(builder.seen) != 1 {
				t.Fatalf("%d builders read the votes during a write, want 1", len(builder.seen))
			}
			wantVotes(t, n.k, set, b, builder.seen[0], 0, 1, 2, 3)
		})
	}
}

// A builder that waits also gets the votes that arrive after the request.
func TestLateVotesArriveWhileBuilderWaits(t *testing.T) {
	for _, domain := range []bool{true, false} {
		t.Run(map[bool]string{true: "round-change domain", false: "plain"}[domain], func(t *testing.T) {
			n, set, b := epochNode(t, domain, 0, 2)
			var asked lateVotes
			n.app.onBuild = func(consensus.RequestBuild) { asked = readLateVotes(n, b.Header) }
			n.enter(b)
			wantVotes(t, n.k, set, b, asked, 0, 1, 2)
			for _, code := range []codec.Code{codec.CodePrepare, codec.CodeCommit} {
				n.deliver(3, code, n.k.vote(t, 3, code, view(11, 0), b))
			}
			wantVotes(t, n.k, set, b, readLateVotes(n, b.Header), 0, 1, 2, 3)
		})
	}
}

// A restarted node asks its builder again before it publishes the state of
// its log; the builder gets the votes of the log.
func TestLateVotesOfBuilderAfterRestart(t *testing.T) {
	n, set, b := epochNode(t, true, 0, 2, 3)
	n.enter(b)
	closeValidatorHistoryNode(t, n)
	var asked []lateVotes
	n.app.onBuild = func(consensus.RequestBuild) { asked = append(asked, readLateVotes(n, b.Header)) }
	n.boot()
	if !n.r.LastReplay().Replayed || len(asked) != 1 {
		t.Fatalf("replay %+v, %d build requests", n.r.LastReplay(), len(asked))
	}
	wantVotes(t, n.k, set, b, asked[0], 0, 1, 2, 3)
}

// A builder gets no votes for a block that the core does not work on: before
// the core reaches the height of the block, after it left it and when the
// engine stopped.
func TestLateVotesOnlyOfTheHeightOfTheBlock(t *testing.T) {
	n, _, b := epochNode(t, true, 0, 2, 3)
	none := func(when string, head *types.Header) {
		t.Helper()
		if v := readLateVotes(n, head); len(v.prepared)+len(v.committed) != 0 {
			t.Errorf("%s: %d PREPARE and %d COMMIT votes", when, len(v.prepared), len(v.committed))
		}
	}
	none("the core still decides the parent", b.Header)
	n.enter(b)
	if v := readLateVotes(n, b.Header); len(v.prepared) == 0 || len(v.committed) == 0 {
		t.Fatal("no votes at the height of the block")
	}
	none("no head", nil)
	next := block(t, 12, 0, n.k.addrs[0], codec.BlockHash(b.Header))
	n.enter(next)
	none("the core left the height", b.Header)
	if err := n.r.Stop(); err != nil {
		t.Fatal(err)
	}
	none("stopped", next.Header)
}
