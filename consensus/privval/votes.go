package privval

import (
	"bytes"
	"slices"

	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/crypto/ecdsa"
	"github.com/0xmhha/wbft/crypto/keccak"
	"github.com/0xmhha/wbft/types"
)

// Votes are votes of the key that a log holds. They give the answer of a sign
// state that holds the same votes, by the same rules (state.check).
//
// A sign state is written before the log, so it normally holds every vote of
// the log and answers alone. A state that is missing or an older copy does not
// (FileSigner.Misses), and would sign a second vote next to one of the log.
//
// Two votes are compared by their signing payload without the BLS seal, because
// the seal of a request is not known before it is signed. It follows from the
// block, the round and the kind of the vote, which the payload holds.
type Votes struct {
	key    types.Address
	domain *types.RoundChangeDomain
	st     state
}

// NewVotes returns an empty set of votes of a key. domain is the one of the
// signer.
func NewVotes(key types.Address, domain *types.RoundChangeDomain) *Votes {
	return &Votes{key: key, domain: domain, st: state{commits: map[string]types.Round{}}}
}

// Add takes a signed message, in the order of the signatures. It reports false
// and takes nothing when the key did not sign the message.
func (v *Votes) Add(m *codec.Message) bool {
	signed, err := codec.SigningPayloadWithDomain(m, v.domain)
	if err != nil || ecdsa.CheckSigner(signed, m.Signature, v.key) != nil {
		return false
	}
	payload, err := v.payload(m)
	if err != nil {
		return false
	}
	v.st.add(newRecord(m, payload, m.Signature, m.Seal))
	return true
}

// Check returns the refusal of a sign state that holds these votes, or nil. It
// is nil too for a vote that is one of them.
func (v *Votes) Check(req VoteRequest) error {
	if req.Msg == nil {
		return ErrBadRequest
	}
	payload, err := v.payload(req.Msg)
	if err != nil {
		return err
	}
	_, err = v.st.check(req.Msg, payload, req.BadBlockReleased)
	return err
}

func (v *Votes) payload(m *codec.Message) (types.Hash, error) {
	c := *m
	c.Signature, c.Seal = nil, nil
	b, err := codec.SigningPayloadWithDomain(&c, v.domain)
	return keccak.Sum256(b), err
}

// Misses reports whether the sign state lacks one of the votes at a height at
// which it could sign: it is an older copy, or was removed. A state keeps the
// votes of its highest height and the one below, and signs nothing up to its
// floor.
func (s *FileSigner) Misses(v *Votes) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.ContainsFunc(v.st.records, func(r record) bool {
		if s.st.floor != nil && r.seq.Cmp(*s.st.floor) <= 0 || s.st.highest != nil && r.seq.AddUint64(1).Cmp(*s.st.highest) < 0 {
			return false
		}
		old := s.st.find(r.code, r.seq, r.round)
		if old == nil {
			return true
		}
		if bytes.Equal(old.signature, r.signature) {
			return false
		}
		if r.code != codec.CodeRoundChange {
			return true
		}
		// A ROUND-CHANGE replaces the one of the same round. After a crash
		// between the two writes the state holds a later one than the log: one
		// with a higher prepared round, or one for a released block. That has no
		// prepared round after a COMMIT of a lower round, which nothing but the
		// release allows.
		cr, ok := s.st.commits[r.seq.String()]
		released := old.prepared == nil && ok && cr.Cmp(r.round) < 0
		return !released && preparedRank(old.prepared, r.prepared) <= 0
	})
}
