package privval

import (
	"errors"
	"testing"

	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/internal/fsys"
	"github.com/0xmhha/wbft/types"
)

// signed returns the message of a request with the signature of s.
func signed(t *testing.T, s *FileSigner, r VoteRequest) *codec.Message {
	t.Helper()
	sig, err := s.SignVote(r)
	if err != nil {
		t.Fatal(err)
	}
	m := *r.Msg
	m.Signature, m.Seal = sig.Signature, sig.Seal
	return &m
}

// Misses is true only for a state that lacks a vote where it could sign.
func TestMisses(t *testing.T) {
	none := func(t *testing.T, s *FileSigner) {}
	floor := func(h uint64) func(*testing.T, *FileSigner) {
		return func(t *testing.T, s *FileSigner) {
			if err := s.InitSignFloor(types.HeightFromUint64(h)); err != nil {
				t.Fatal(err)
			}
		}
	}
	sign := func(rs ...VoteRequest) func(*testing.T, *FileSigner) {
		return func(t *testing.T, s *FileSigner) {
			for _, r := range rs {
				signed(t, s, r)
			}
		}
	}
	released := roundChange(10, 1, nil, 1)
	released.BadBlockReleased = true
	prepare, commit := vote(codec.CodePrepare, view(10, 0), 1), vote(codec.CodeCommit, view(10, 0), 1)
	for _, tt := range []struct {
		name  string
		log   []VoteRequest
		state func(*testing.T, *FileSigner)
		want  bool
	}{
		{"no votes", nil, none, false},
		{"all votes", []VoteRequest{prepare, commit}, sign(prepare, commit), false},
		{"more votes than the log", []VoteRequest{prepare}, sign(prepare, commit), false},
		{"empty", []VoteRequest{prepare}, none, true},
		{"older copy", []VoteRequest{prepare, commit}, sign(prepare), true},
		{"older copy of an earlier height", []VoteRequest{prepare}, sign(vote(codec.CodeCommit, view(9, 0), 1)), true},
		{"another vote for the view", []VoteRequest{prepare}, sign(vote(codec.CodePrepare, view(10, 0), 2)), true},
		{"floor at the height", []VoteRequest{prepare}, floor(10), false},
		{"floor below the height", []VoteRequest{prepare}, floor(9), true},
		{"the next height signed", []VoteRequest{prepare}, sign(vote(codec.CodePrepare, view(11, 0), 1)), true},
		{"heights that the state no longer holds", []VoteRequest{prepare}, sign(prepare, vote(codec.CodePrepare, view(12, 0), 1)), false},
		{"later ROUND-CHANGE than the log", []VoteRequest{roundChange(10, 2, nil, 1)}, sign(roundChange(10, 2, nil, 1), roundChange(10, 2, rp(1), 1)), false},
		{"ROUND-CHANGE for a released block after the log", []VoteRequest{commit, roundChange(10, 1, rp(0), 1)}, sign(commit, roundChange(10, 1, rp(0), 1), released), false},
		{"released block without the COMMIT of the log", []VoteRequest{commit, roundChange(10, 1, rp(0), 1)}, sign(roundChange(10, 1, nil, 1)), true},
		{"earlier ROUND-CHANGE than the log", []VoteRequest{roundChange(10, 2, nil, 1), roundChange(10, 2, rp(1), 1)}, sign(roundChange(10, 2, nil, 1)), true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			full := newTestSigner(t, fsys.NewMem())
			v := NewVotes(full.Address(), nil)
			for _, r := range tt.log {
				if !v.Add(signed(t, full, r)) {
					t.Fatal("vote not taken")
				}
			}
			s := newTestSigner(t, fsys.NewMem())
			tt.state(t, s)
			if got := s.Misses(v); got != tt.want {
				t.Errorf("misses %t", got)
			}
		})
	}
}

// Votes take only what the key signed.
func TestVotesOfAnotherKey(t *testing.T) {
	s := newTestSigner(t, fsys.NewMem())
	m := signed(t, s, vote(codec.CodePrepare, view(10, 0), 1))
	other := NewVotes(types.Address{1}, nil)
	if other.Add(m) || other.Check(vote(codec.CodePrepare, view(10, 0), 2)) != nil {
		t.Error("vote of another key taken")
	}
	v := NewVotes(s.Address(), nil)
	unsigned := *m
	unsigned.Signature = nil
	if v.Add(&unsigned) || v.Add(nil) {
		t.Error("vote without a signature taken")
	}
	if err := v.Check(VoteRequest{}); !errors.Is(err, ErrBadRequest) {
		t.Error(err)
	}
	if !v.Add(m) || !errors.Is(v.Check(vote(codec.CodePrepare, view(10, 0), 2)), ErrDoubleSign) || v.Check(vote(codec.CodePrepare, view(10, 0), 1)) != nil {
		t.Error("vote not taken")
	}
}
