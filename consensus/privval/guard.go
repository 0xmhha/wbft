package privval

import (
	"encoding/binary"

	"github.com/0xmhha/wbft/types"
)

// VoteGuard protects a sign state that may miss votes of its key.
//
// A state is settled when it holds a signature and no kept start. Its votes are
// the last ones of the key, and the rules of SignVote are enough. Any other
// state is unsettled: a former process with the same key may have signed at
// heights that it does not know, so the signer signs only what the guard
// proves. A settled state never becomes unsettled again.
//
// The signer calls the guard without its own lock and only while the state is
// unsettled, so a guard may read the chain and call the signer. An answer stays
// valid while other votes are signed: it depends on the chain and on the start,
// not on the votes of this process.
type VoteGuard interface {
	// ProveVote answers for a vote at height n. kept is the start that an
	// earlier process left in the state, or nil; the guard uses the smaller of
	// it and the start of the present process. An answer that the guard cannot
	// give, for example because a header is missing, is the zero VoteProof: the
	// vote is refused.
	ProveVote(n types.Height, kept *int64) VoteProof
	// Settled is called once, after the vote at height n that settled the state
	// was stored. The signer does not hold its lock then.
	Settled(n types.Height)
}

// FreeHeights is the number of heights at the beginning of a membership at
// which every validator may sign (VoteProof.Free).
const FreeHeights = 2

// VoteProof is the answer of a VoteGuard.
type VoteProof struct {
	// Complete: no former process signed at n or above. The signer signs,
	// removes the sign floor and the kept start, and the state is settled.
	Complete bool
	// Free: n is one of the first FreeHeights heights of a membership, at which
	// every validator may sign. The signer signs and the state stays unsettled.
	Free bool
	// Mark is, with Free, the height below that membership. It is below n. The
	// signer raises a missing or lower sign floor to it.
	Mark types.Height
	// Start is, with Free, the start that the state keeps from now on, in Unix
	// seconds. Everything that the key signs after it is in the state, so a
	// later process may count from it. The signer never raises a kept start.
	Start int64
}

// ErrUnproven is a refusal of an unsettled sign state. It is also an
// ErrBelowSignFloor, so a caller that skips a height for that error skips it for
// this one too.
var ErrUnproven error = unprovenError{}

type unprovenError struct{}

func (unprovenError) Error() string {
	return "privval: refused, a former process with this key may have signed at this height"
}

func (unprovenError) Unwrap() error { return ErrBelowSignFloor }

// Settled reports that the sign state is complete from its highest signature
// on. The guard of a settled signer is never called.
func (s *FileSigner) Settled() bool { return s.settled.Load() }

// isSettled is the definition behind Settled.
func (st *state) isSettled() bool { return st.highest != nil && st.start == nil }

// askGuard returns the proof for a vote at n. A state that is settled by then
// ignores it.
//
// The guard does not get a start that this process stored itself. It may find
// out later that its clock was slow at the start, and the stored start, which is
// never raised, would take that correction back.
func (s *FileSigner) askGuard(n types.Height) VoteProof {
	if s.guard == nil || s.Settled() {
		return VoteProof{}
	}
	s.mu.Lock()
	kept := s.kept
	s.mu.Unlock()
	if kept != nil {
		k := *kept
		kept = &k
	}
	return s.guard.ProveVote(n, kept)
}

// prove applies the proof for a vote at n to next. It reports false when the
// vote is refused.
func (st *state) prove(n types.Height, p VoteProof) bool {
	switch {
	case p.Complete:
		st.floor, st.start = nil, nil
	case p.Free && p.Mark.Cmp(n) < 0:
		if st.floor == nil || st.floor.Cmp(p.Mark) < 0 {
			st.floor = &p.Mark
		}
		if st.start == nil || p.Start < *st.start {
			st.start = &p.Start
		}
	default:
		return false
	}
	return true
}

// markedStateFormat is the first byte of a file with a kept start: the start as
// eight bytes, big endian, and then the file in its own format. A version that
// does not know it refuses the file and signs nothing.
const markedStateFormat byte = 3

const markedHeader = 9

func wrapStart(start *int64, file []byte) []byte {
	if start == nil {
		return file
	}
	out := make([]byte, 0, markedHeader+len(file))
	out = binary.BigEndian.AppendUint64(append(out, markedStateFormat), uint64(*start))
	return append(out, file...)
}

func unwrapStart(file []byte) (*int64, []byte, error) {
	if len(file) == 0 || file[0] != markedStateFormat {
		return nil, file, nil
	}
	if len(file) <= markedHeader {
		return nil, nil, ErrStateCorrupt
	}
	start := int64(binary.BigEndian.Uint64(file[1:markedHeader]))
	return &start, file[markedHeader:], nil
}

// keepStart adds a start read from the file. It belongs to a signature and to
// a floor below it.
func (st *state) keepStart(start *int64) error {
	if start != nil && (st.highest == nil || st.floor == nil || st.floor.Cmp(*st.highest) >= 0) {
		return ErrStateCorrupt
	}
	st.start = start
	return nil
}
