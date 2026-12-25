package runner

import (
	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/codec/rlp"
	"github.com/0xmhha/wbft/consensus/privval"
	"github.com/0xmhha/wbft/consensus/wal"
	"github.com/0xmhha/wbft/types"
)

// loggedVote returns the own message that a record of the log holds, or nil for
// a refusal and for every other record.
func loggedVote(rec wal.Record) *codec.Message {
	var own ownRec
	if rec.Format != walFormat || rec.Kind != walOwnMsg || rlp.DecodeStrict(rec.Body, &own) != nil || own.Refused != 0 {
		return nil
	}
	m, err := codec.DecodeMessage(codec.Code(own.Code), own.Payload)
	if err != nil {
		return nil
	}
	return m
}

// votesMissedBySigner returns the own votes that the log holds from the open
// height on. It returns nil without one, or if the signer holds them all: then
// the signer answers alone. A signer that cannot tell gets them too, because
// they refuse nothing that it signs with all its votes.
//
// A core relies on the signer to refuse votes. One that starts anew, for example
// after a replay that stopped, is at round 0 and does not know its votes. One
// that replayed the log to its end can still ask for a vote in a round that it
// left. An older copy of the sign state does not know these votes either.
func (r *Runner) votesMissedBySigner(open types.Height, records []wal.Record) *privval.Votes {
	if r.d.Signer == nil {
		return nil
	}
	v := privval.NewVotes(r.d.Signer.Address(), r.cfg.Core.RoundChangeDomain)
	found := false
	for _, rec := range records {
		if m := loggedVote(rec); m != nil && m.View.Sequence.Cmp(open) >= 0 && v.Add(m) {
			found = true
		}
	}
	if !found {
		return nil
	}
	if s, ok := r.d.Signer.(interface{ Misses(*privval.Votes) bool }); ok {
		if !s.Misses(v) {
			return nil
		}
		r.log.Error("the sign state lacks votes that this validator signed: it is an older copy, or was removed. "+
			"The votes of the write-ahead log count too, so none of them is contradicted. "+
			"Keep both as they are, and do not restore an older copy again", "height", open)
	}
	return v
}
