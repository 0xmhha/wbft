package consensus

import (
	"testing"

	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/types"
)

// TestCheckMessageRoundAtOrAbove2Pow32IsTooFar pins that a message whose
// round is 2^32 or more is TOO_FAR, and so is never processed, while the
// current round is below 2^32 - RoundThreshold. Seals and headers record
// only the low 32 bits of a round, so rounds r and r + 2^32 would look the
// same there; the bound comes from RoundThreshold alone, as the last case
// shows.
//
// Covers: WBFT-SM-019
func TestCheckMessageRoundAtOrAbove2Pow32IsTooFar(t *testing.T) {
	const p32 = uint64(1) << 32
	codes := []codec.Code{codec.CodePreprepare, codec.CodePrepare, codec.CodeCommit, codec.CodeRoundChange}
	states := []StateName{AcceptRequest, Preprepared, Prepared, Committed}
	for _, st := range states {
		for _, code := range codes {
			for _, mv := range []types.View{view(10, p32), view(10, p32+1), view(11, p32), view(10, p32<<8)} {
				if got := CheckMessage(view(10, 0), st, types.RoundFromUint64(0), code, mv); got != TooFar {
					t.Errorf("state %s code %d view (10,0) message %v: %s, want TOO_FAR", st, code, mv, got)
				}
			}
			if got := CheckMessage(view(10, 0), st, types.RoundFromUint64(0), code, view(9, p32)); got != Old {
				t.Errorf("state %s code %d view (10,0) message (9,2^32): %s, want OLD", st, code, got)
			}
			if got := CheckMessage(view(10, p32-RoundThreshold), st, types.RoundFromUint64(0), code, view(10, p32)); got == TooFar {
				t.Errorf("state %s code %d view (10,2^32-%d) message (10,2^32): TOO_FAR, want a class within the round window", st, code, RoundThreshold)
			}
		}
	}
}
