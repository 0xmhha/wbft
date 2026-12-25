package runner

import (
	"bytes"
	"fmt"
	"os"
	"path"
	"slices"
	"testing"
	"time"

	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/consensus"
	"github.com/0xmhha/wbft/consensus/privval"
	"github.com/0xmhha/wbft/crypto/ecdsa"
	"github.com/0xmhha/wbft/internal/signguard"
	"github.com/0xmhha/wbft/types"
)

// replaceSignState makes files the content of the directory of the sign state.
func (n *tnode) replaceSignState(files map[string][]byte) {
	n.t.Helper()
	for name := range n.fs.Dump("/pv") {
		if err := n.fs.Remove(name); err != nil {
			n.t.Fatal(err)
		}
	}
	for name, content := range files {
		f, err := n.fs.OpenFile(name, os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			n.t.Fatal(err)
		}
		_, err = f.Write(content)
		for _, err := range []error{err, f.Sync(), f.Close(), n.fs.SyncDir(path.Dir(name))} {
			if err != nil {
				n.t.Fatal(err)
			}
		}
	}
}

// A proposer without a lock starts again after its proposal, and its
// application builds another block. It must not propose or vote for that block,
// whatever happened to its sign state: the write-ahead log holds the proposal.
// The node opens the signer with a guard and a sign floor, as package node does.
func TestSecondProposalWithAnOldSignState(t *testing.T) {
	const (
		intact    = "intact"
		missing   = "missing"
		older     = "older copy"
		olderOnly = "older copy without a signature"
	)
	for _, guard := range []bool{true, false} {
		for _, state := range []string{intact, missing, older, olderOnly} {
			for _, head := range []uint64{0, 1, 9} {
				for _, stops := range []bool{true, false} {
					t.Run(fmt.Sprintf("guard %t/%s/height %d/replay stops %t", guard, state, head+1, stops), func(t *testing.T) {
						k := newKeys(t, 4)
						h := block(t, head, 0, k.addrs[3], types.Hash{}).Header
						n := newTNode(t, k, 0)
						n.chain.head = h
						n.noJournal = true // the switched option belongs to its identity
						option := consensus.ImprovementSet(0).With(consensus.ValidateRoundProposals)
						n.opts.Improvements |= option
						open := func(guard bool) *privval.FileSigner {
							o := privval.Options{FS: n.fs}
							if guard {
								o.Guard = signguard.New(signguard.Options{Self: k.addrs[0], Config: n.opts.Config, ValidatorsAt: n.chain.ValidatorsAt, Mono: n.clock.Mono,
									Now: func() time.Time { return time.Unix(int64(h.Time)+3, 0) },
									Header: func(number uint64) *types.Header {
										if number > head {
											return nil
										}
										c := *h
										c.Number, c.Time = types.HeightFromUint64(number), h.Time-60*(head-number)
										return &c
									}})
							}
							s, err := privval.NewKeySignerWithOptions(o, k.secret[0], "/pv/state")
							if err != nil {
								t.Fatal(err)
							}
							if guard && head > 0 && s.Empty() {
								if err := s.InitSignFloor(types.HeightFromUint64(head + 1)); err != nil {
									t.Fatal(err)
								}
							}
							return s
						}
						if err := n.fs.MkdirAll("/pv", 0o700); err != nil {
							t.Fatal(err)
						}
						if head > 0 {
							s, err := open(false), error(nil)
							if state == olderOnly {
								err = s.InitSignFloor(types.HeightFromUint64(head - 1))
							} else {
								_, err = s.SignVote(privval.VoteRequest{Msg: &codec.Message{Code: codec.CodeRoundChange, View: view(head, 1)}})
							}
							if err != nil {
								t.Fatal(err)
							}
						}
						before := n.fs.Dump("/pv")

						n.wrapSigner = func(privval.Signer) privval.Signer { return open(false) }
						n.boot()
						a := block(t, head+1, 1, k.addrs[0], codec.BlockHash(h))
						n.r.Submit(a)
						n.r.Pump()
						n.advance(time.Second)
						if len(n.net.own(codec.CodePreprepare)) != 1 || len(n.net.own(codec.CodePrepare)) != 1 {
							t.Fatal("no proposal and vote before the restart")
						}
						n.crash()
						switch state {
						case missing:
							n.replaceSignState(nil)
						case older, olderOnly:
							n.replaceSignState(before)
						}
						if stops {
							n.opts.Improvements ^= option
						}
						n.net.sent, n.refused = nil, nil
						n.wrapSigner = func(privval.Signer) privval.Signer { return open(guard) }
						n.boot()
						if n.r.LastReplay().Replayed == stops {
							t.Fatalf("replay %+v", n.r.LastReplay())
						}
						n.r.Submit(block(t, head+1, 2, k.addrs[0], codec.BlockHash(h)))
						n.r.Pump()
						n.advance(time.Second)
						for _, code := range []codec.Code{codec.CodePreprepare, codec.CodePrepare} {
							for _, p := range n.net.own(code) {
								m, err := codec.DecodeMessage(code, p)
								if err != nil {
									t.Fatal(err)
								}
								if m.Proposal != nil && codec.BlockHash(m.Proposal.Header) != codec.BlockHash(a.Header) || m.Proposal == nil && m.Digest != codec.BlockHash(a.Header) {
									t.Errorf("signed message %x for a second block", code)
								}
							}
						}
						if refused := slices.Contains(n.refused, uint64(codec.CodePreprepare)); refused != stops {
							t.Errorf("refused %x", n.refused)
						}
					})
				}
			}
		}
	}
}

// A core that replayed its log to the end can still ask for a vote that only the
// signer refuses: a retry that was queued before the new head sent a
// ROUND-CHANGE for a later round, and then the proposal of round 0 arrives. The
// options with a log of their own start in another way.
func TestVoteAfterACompleteReplayWithAnOldSignState(t *testing.T) {
	for _, tt := range []struct {
		name string
		set  func(n *tnode)
	}{
		{"default", func(n *tnode) {}},
		{"defer_validator_start", func(n *tnode) { n.opts.Improvements = n.opts.Improvements.With(consensus.DeferValidatorStart) }},
		{"roundChangeDomain", (*tnode).useRoundChangeDomain},
	} {
		for _, state := range []string{"intact", "older copy", "missing"} {
			t.Run(tt.name+"/"+state, func(t *testing.T) {
				k := newKeys(t, 4)
				n := newTNode(t, k, 3)
				n.noJournal = true
				tt.set(n)
				n.boot()
				old := n.fs.Dump("/pv")
				n.advance(2 * time.Second)
				n.clock.advance(n.clock.now + 2*time.Second)
				if !n.r.timers.pending() {
					t.Fatal("no queued retry")
				}
				head := block(t, 10, 1, k.addrs[1], codec.BlockHash(n.chain.head)).Header
				n.importHead(head)
				n.crash()
				switch state {
				case "older copy":
					n.replaceSignState(old)
				case "missing":
					n.replaceSignState(nil)
				}
				n.boot()
				if v := n.r.Vars().View; !n.r.LastReplay().Replayed || v.Cmp(view(11, 0)) != 0 {
					t.Fatalf("at %s/%s, replay %+v", v.Sequence, v.Round, n.r.LastReplay())
				}
				n.net.sent, n.refused = nil, nil
				p := slices.Index(k.addrs, n.r.Vars().Proposer)
				n.deliver(p, codec.CodePreprepare, k.preprepare(t, p, view(11, 0), block(t, 11, 1, k.addrs[p], codec.BlockHash(head))))
				if want := []uint64{uint64(codec.CodePrepare)}; !slices.Equal(n.refused, want) || len(n.net.own(codec.CodePrepare)) != 0 {
					t.Errorf("refused %x, want %x", n.refused, want)
				}
			})
		}
	}
}

// A validator that starts again at round 0 of the height signs with an older
// copy of its sign state, or without it, what it signs with the intact one.
func TestVotesWithAnOldSignState(t *testing.T) {
	const prepare, commit, roundChange = uint64(codec.CodePrepare), uint64(codec.CodeCommit), uint64(codec.CodeRoundChange)
	// nextRound takes the validator to round 1 and gives it a proposal there.
	nextRound := func(n *tnode) {
		k := n.k
		n.advance(2 * time.Second)
		var rcs []*codec.Message
		for _, i := range []int{0, 2, 3} {
			m, err := codec.DecodeMessage(codec.CodeRoundChange, k.sign(n.t, i, &codec.Message{Code: codec.CodeRoundChange, View: view(10, 1)}, nil))
			if err != nil {
				n.t.Fatal(err)
			}
			rcs = append(rcs, m)
		}
		b := block(n.t, 10, 9, k.addrs[2], codec.BlockHash(n.chain.head))
		// Validator 1 proposes in round 1: this one is validator 3.
		n.deliver(1, codec.CodePreprepare, k.sign(n.t, 1, &codec.Message{Code: codec.CodePreprepare, View: view(10, 1), Proposal: b, RoundChanges: rcs}, nil))
		for i := range 3 {
			n.deliver(i, codec.CodePrepare, k.vote(n.t, i, codec.CodePrepare, view(10, 1), b))
		}
	}
	propose := func(n *tnode) {
		n.deliver(0, codec.CodePreprepare, n.k.preprepare(n.t, 0, view(10, 0), block(n.t, 10, 1, n.k.addrs[0], codec.BlockHash(n.chain.head))))
	}
	prepared := func(n *tnode) {
		propose(n)
		for i := range 3 {
			n.deliver(i, codec.CodePrepare, n.k.vote(n.t, i, codec.CodePrepare, view(10, 0), block(n.t, 10, 1, n.k.addrs[0], codec.BlockHash(n.chain.head))))
		}
	}
	timeout := func(n *tnode) { n.advance(2 * time.Second) }
	// own returns the codes of the own messages, without those that the node
	// relays, and adds the messages to seen by code and view.
	own := func(n *tnode, seen map[string][]byte) (codes []uint64) {
		for _, x := range n.net.sent {
			m, err := codec.DecodeMessage(codec.Code(x.code), x.payload)
			if err != nil {
				n.t.Fatal(err)
			}
			signed, err := codec.SigningPayload(m, false, nil)
			if err != nil {
				n.t.Fatal(err)
			}
			if ecdsa.CheckSigner(signed, m.Signature, n.k.addrs[n.self]) != nil {
				continue
			}
			codes = append(codes, x.code)
			key := fmt.Sprint(x.code, m.View)
			if seen[key] != nil && !bytes.Equal(seen[key], x.payload) {
				n.t.Errorf("two messages %x for one view", x.code)
			}
			seen[key] = x.payload
		}
		return codes
	}
	for _, tt := range []struct {
		name          string
		before, after func(n *tnode)
		sent, refused []uint64 // after the start
	}{
		{"the same vote", propose, propose, []uint64{prepare}, nil},
		{"the same COMMIT", prepared, prepared, []uint64{prepare, commit}, nil},
		{"votes in a round that was left", timeout, prepared, nil, []uint64{prepare, commit}},
		{"ROUND-CHANGE without the block of the COMMIT", prepared, timeout, nil, []uint64{roundChange}},
		{"the same ROUND-CHANGE and the next round", timeout, nextRound, []uint64{roundChange, prepare, commit}, nil},
	} {
		for _, state := range []string{"intact", "older copy", "missing"} {
			t.Run(tt.name+"/"+state, func(t *testing.T) {
				k := newKeys(t, 4)
				n := newTNode(t, k, 3)
				if err := n.fs.MkdirAll("/pv", 0o700); err != nil {
					t.Fatal(err)
				}
				s, err := privval.NewKeySigner(n.fs, nil, k.secret[3], "/pv/state")
				if err != nil {
					t.Fatal(err)
				}
				if _, err := s.SignVote(privval.VoteRequest{Msg: &codec.Message{Code: codec.CodeRoundChange, View: view(9, 1)}}); err != nil {
					t.Fatal(err)
				}
				old := n.fs.Dump("/pv")
				n.boot()
				tt.before(n)
				signed := map[string][]byte{}
				own(n, signed)
				n.crash()
				switch state {
				case "older copy":
					n.replaceSignState(old)
				case "missing":
					n.replaceSignState(nil)
				}
				// The core starts twice: the second one finds a sign state
				// with some of the votes.
				n.noReplay = true
				n.boot()
				n.restartCore()
				n.net.sent, n.refused = nil, nil
				tt.after(n)
				sent := own(n, signed)
				if !slices.Equal(sent, tt.sent) || !slices.Equal(n.refused, tt.refused) {
					t.Fatalf("sent %x, refused %x, want %x and %x", sent, n.refused, tt.sent, tt.refused)
				}
				// The next height is as usual.
				n.importHead(block(t, 10, 1, k.addrs[0], codec.BlockHash(n.chain.head)).Header)
				n.net.sent, n.refused = nil, nil
				p := slices.Index(k.addrs, n.r.Vars().Proposer)
				n.deliver(p, codec.CodePreprepare, k.preprepare(t, p, view(11, 0), block(t, 11, 1, k.addrs[p], codec.BlockHash(n.chain.head))))
				if len(n.net.own(codec.CodePrepare)) != 1 || len(n.refused) != 0 {
					t.Fatalf("no vote at the next height, refused %x", n.refused)
				}
			})
		}
	}
}

// An application that lost its last block takes the validator back one height.
// The replay of that height is complete, and the core comes to the next height,
// at which it voted before, without its votes.
func TestVotesOfTheNextHeightWithAnOldSignState(t *testing.T) {
	for _, state := range []string{"intact", "older copy", "missing"} {
		t.Run(state, func(t *testing.T) {
			k := newKeys(t, 4)
			n := newTNode(t, k, 1)
			n.boot()
			old := n.fs.Dump("/pv")
			head := n.chain.head
			a := block(t, 10, 1, k.addrs[0], codec.BlockHash(head))
			reachPrepared(t, n, a)
			n.importHead(a.Header)
			n.advance(2 * time.Second) // ROUND-CHANGE for round 1 of height 11
			if v := n.r.Vars().View; v.Cmp(view(11, 1)) != 0 {
				t.Fatalf("at %s/%s", v.Sequence, v.Round)
			}
			n.loseHead(head)
			switch state {
			case "older copy":
				n.replaceSignState(old)
			case "missing":
				n.replaceSignState(nil)
			}
			n.boot()
			if !n.r.LastReplay().Replayed || n.r.Vars().LockedRound == nil {
				t.Fatalf("height 10 not restored: %+v", n.r.LastReplay())
			}
			n.importHead(a.Header)
			n.net.sent, n.refused = nil, nil
			p := slices.Index(k.addrs, n.r.Vars().Proposer)
			n.deliver(p, codec.CodePreprepare, k.preprepare(t, p, view(11, 0), block(t, 11, 1, k.addrs[p], codec.BlockHash(a.Header))))
			if want := []uint64{uint64(codec.CodePrepare)}; !slices.Equal(n.refused, want) || len(n.net.own(codec.CodePrepare)) != 0 {
				t.Errorf("refused %x, want %x", n.refused, want)
			}
		})
	}
}
