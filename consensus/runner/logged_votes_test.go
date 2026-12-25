package runner

import (
	"bytes"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/consensus"
	"github.com/0xmhha/wbft/consensus/privval"
	"github.com/0xmhha/wbft/consensus/wal"
	"github.com/0xmhha/wbft/internal/fsys"
	"github.com/0xmhha/wbft/observe/event"
	"github.com/0xmhha/wbft/types"
)

// voteRequests returns requests for every kind of vote at a height, in three
// rounds and for two blocks. A ROUND-CHANGE has no prepared round or one below
// its own round; one without may have the mark of the bad-block rule.
func voteRequests(t *testing.T, k *keys, height uint64) (names []string, out []privval.VoteRequest) {
	add := func(name string, r privval.VoteRequest) {
		names, out = append(names, fmt.Sprintf("%s height %d", name, height)), append(out, r)
	}
	for tag, name := range []string{"A", "B"} {
		b := block(t, height, byte(tag+1), k.addrs[0], types.Hash{})
		digest := codec.BlockHash(b.Header)
		for round := range uint64(3) {
			v := view(height, round)
			add(fmt.Sprintf("PRE-PREPARE %s round %d", name, round), privval.VoteRequest{Msg: &codec.Message{Code: codec.CodePreprepare, View: v, Proposal: b}})
			add(fmt.Sprintf("PREPARE %s round %d", name, round), privval.VoteRequest{Msg: &codec.Message{Code: codec.CodePrepare, View: v, Digest: digest}, SealData: codec.SealData(b.Header, uint32(round), types.PrepareSeal)})
			add(fmt.Sprintf("COMMIT %s round %d", name, round), privval.VoteRequest{Msg: &codec.Message{Code: codec.CodeCommit, View: v, Digest: digest}, SealData: codec.SealData(b.Header, uint32(round), types.CommitSeal)})
			for p := range round {
				prepared := types.RoundFromUint64(p)
				add(fmt.Sprintf("ROUND-CHANGE round %d prepared %s in %d", round, name, p), privval.VoteRequest{Msg: &codec.Message{Code: codec.CodeRoundChange, View: v, PreparedRound: &prepared, PreparedDigest: digest, PreparedBlock: b}})
			}
		}
	}
	for round := uint64(1); round < 3; round++ {
		for _, released := range []bool{false, true} {
			add(fmt.Sprintf("ROUND-CHANGE round %d released %t", round, released), privval.VoteRequest{Msg: &codec.Message{Code: codec.CodeRoundChange, View: view(height, round)}, BadBlockReleased: released})
		}
	}
	return names, out
}

// signedVotes is a validator with all its votes: its signer, and the records of
// its log.
type signedVotes struct {
	t    *testing.T
	k    *keys
	fs   *fsys.Mem
	log  []wal.Record
	none *Runner // the validator after it lost its sign state
}

func newSignedVotes(t *testing.T, k *keys) *signedVotes {
	r := &Runner{log: slog.New(slog.DiscardHandler)}
	r.cfg.Core.Self = k.addrs[0]
	r.d.Signer = mustSigner(t, k, 0)
	return &signedVotes{t: t, k: k, fs: fsys.NewMem(), none: r}
}

func (s *signedVotes) signer() *privval.FileSigner {
	s.t.Helper()
	if err := s.fs.MkdirAll("/pv", 0o700); err != nil {
		s.t.Fatal(err)
	}
	signer, err := privval.NewKeySigner(s.fs, nil, s.k.secret[0], "/pv/state")
	if err != nil {
		s.t.Fatal(err)
	}
	return signer
}

// sign signs a request and logs the message as the runner does it. It reports
// the refusal of the signer.
func (s *signedVotes) sign(signer *privval.FileSigner, r privval.VoteRequest) error {
	s.t.Helper()
	sig, err := signer.SignVote(r)
	if err != nil {
		if !privval.IsRefusal(err) {
			s.t.Fatal(err)
		}
		return err
	}
	m := *r.Msg
	m.Signature, m.Seal = sig.Signature, sig.Seal
	payload, err := codec.EncodeMessage(&m)
	if err != nil {
		s.t.Fatal(err)
	}
	s.log = append(s.log, encodeOwn(ownRec{Code: uint64(m.Code), Payload: payload}))
	return nil
}

func sameAnswer(a, b error) bool {
	return (a == nil) == (b == nil) && (a == nil || a.Error() == b.Error())
}

// The votes of the log get the answer of the signer that signed them: for every
// second vote after every first one, and in long histories.
func TestVotesOfTheLogAnswerLikeTheSigner(t *testing.T) {
	k := newKeys(t, 4)
	names, first := voteRequests(t, k, 10)
	allNames, all := names, first
	for _, h := range []uint64{9, 11} {
		n, r := voteRequests(t, k, h)
		allNames, all = append(allNames, n...), append(all, r...)
	}
	t.Run("pairs", func(t *testing.T) {
		pairs, refused := 0, 0
		for i, a := range first {
			one := newSignedVotes(t, k)
			if err := one.sign(one.signer(), a); err != nil {
				t.Fatal(names[i], err)
			}
			votes := one.none.votesMissedBySigner(types.HeightFromUint64(9), one.log)
			if votes == nil {
				t.Fatalf("%s: no votes for a signer without its state", names[i])
			}
			state := one.fs.Dump("/pv")
			signer := one.signer()
			for j, b := range all {
				got := votes.Check(b)
				_, want := signer.SignVote(b)
				if !sameAnswer(got, want) {
					t.Errorf("%s, then %s: log %v, signer %v", names[i], allNames[j], got, want)
				}
				pairs++
				if want != nil {
					refused++
					continue
				}
				// The signer took the vote: go back to the first one.
				n := &tnode{t: t, fs: one.fs}
				n.replaceSignState(state)
				signer = one.signer()
			}
		}
		if refused == 0 || refused == pairs {
			t.Fatalf("%d of %d refused", refused, pairs)
		}
		t.Logf("%d pairs, %d refused", pairs, refused)
	})
	t.Run("histories", func(t *testing.T) {
		rnd := rand.New(rand.NewPCG(1, 1))
		for range 20 {
			s := newSignedVotes(t, k)
			signer := s.signer()
			added := privval.NewVotes(k.addrs[0], nil) // as a runner goes on after its start
			var history []string
			for range 25 {
				i := rnd.IntN(len(all))
				read := s.none.votesMissedBySigner(types.HeightFromUint64(9), s.log)
				if read == nil {
					read = privval.NewVotes(k.addrs[0], nil)
				}
				fromLog, fromAdded := read.Check(all[i]), added.Check(all[i])
				want := s.sign(signer, all[i])
				history = append(history, allNames[i])
				if !sameAnswer(fromLog, want) || !sameAnswer(fromAdded, want) {
					t.Fatalf("%s: log %v, added %v, signer %v", strings.Join(history, ", "), fromLog, fromAdded, want)
				}
				if want != nil {
					continue
				}
				if !added.Add(loggedVote(s.log[len(s.log)-1])) {
					t.Fatal("own vote not taken")
				}
				if s.signer().Misses(added) {
					t.Fatalf("%s: the signer misses a vote that it signed", strings.Join(history, ", "))
				}
			}
		}
	})
}

// Only votes of this validator from the open height on count.
func TestVotesOfTheLogThatCount(t *testing.T) {
	k := newKeys(t, 4)
	s := newSignedVotes(t, k)
	_, requests := voteRequests(t, k, 10)
	if err := s.sign(s.signer(), requests[1]); err != nil {
		t.Fatal(err)
	}
	refusal := encodeOwn(ownRec{Code: uint64(codec.CodePrepare), Refused: 1, Seq: requests[1].Msg.View.Sequence.Big(), Round: requests[1].Msg.View.Round.Big()})
	other := encodeOwn(ownRec{Code: uint64(codec.CodePrepare), Payload: k.sign(t, 1, requests[1].Msg, nil)})
	broken := wal.Record{Format: walFormat, Kind: walOwnMsg, Body: []byte{1}}
	lost := s.none.d.Signer
	for _, tt := range []struct {
		name string
		open uint64
		log  []wal.Record
		want bool
	}{
		{"own vote", 10, s.log, true},
		{"between other records", 10, []wal.Record{refusal, broken, other, s.log[0], refusal}, true},
		{"ended height", 11, s.log, false},
		{"no own vote", 10, []wal.Record{refusal, broken, other}, false},
	} {
		for _, signer := range []privval.Signer{lost, plainSigner{lost}} {
			s.none.d.Signer = signer
			if got := s.none.votesMissedBySigner(types.HeightFromUint64(tt.open), tt.log); (got != nil) != tt.want {
				t.Errorf("%s, signer %T: votes %t", tt.name, signer, got != nil)
			}
		}
	}
}

// plainSigner hides that the signer can tell whether it misses votes.
type plainSigner struct{ privval.Signer }

// The runner says when the sign state is an old one, and only then. A signer
// that cannot tell gets the same protection. The record of a refused call has
// no reference to an operation of the signer, because there was none.
func TestReportOfAnOldSignState(t *testing.T) {
	for _, tt := range []struct {
		name          string
		lose, plain   bool
		report, votes bool
	}{
		{"intact", false, false, false, false},
		{"lost", true, false, true, true},
		{"lost, another signer", true, true, false, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			k := newKeys(t, 4)
			n := newTNode(t, k, 1)
			n.boot()
			reachPrepared(t, n, block(t, 10, 1, k.addrs[0], codec.BlockHash(n.chain.head)))
			n.crash()
			if tt.lose {
				n.replaceSignState(nil)
			}
			if tt.plain {
				n.wrapSigner = func(s privval.Signer) privval.Signer { return plainSigner{s} }
			}
			var out bytes.Buffer
			n.logger = slog.New(slog.NewTextHandler(&out, nil))
			calls := &normalRetrySignerCalls{}
			n.signerCalls, n.noReplay = calls, true
			n.boot()
			if got := strings.Contains(out.String(), "the sign state lacks votes"); got != tt.report {
				t.Errorf("reported %t:\n%s", got, out.String())
			}
			if got := n.r.missedVotes != nil; got != tt.votes {
				t.Errorf("votes of the log used %t", got)
			}
			n.advance(2 * time.Second)
			last := calls.calls[len(calls.calls)-1]
			if last.Result != "refused" || last.Unavailable != "source_missing" || last.Source.Sequence != 0 {
				t.Errorf("record of the call %+v", last)
			}
			if h := n.events.kinds(event.Health); len(h) != 1 || h[0].Fields["what"] != "privval_refusal" {
				t.Errorf("health %v", h)
			}
			if n.r.Vars().View.Cmp(view(10, 1)) != 0 || n.r.Vars().State == consensus.Prepared {
				t.Errorf("state %+v", n.r.Vars())
			}
		})
	}
}
