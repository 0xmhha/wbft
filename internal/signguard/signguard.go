// Package signguard proves from the chain which votes a sign state that may
// miss votes of its key may sign (privval.VoteGuard).
//
// A former process with the same key ended before this process started. To vote
// at height n it needed block n-1, and it accepted that block only with a time
// up to its own clock plus the allowance of the chain. So a block n-1 with a
// later time than the start of this process proves that the former process never
// voted at n. This holds for clocks that differ by at most Margin.
//
// A new network cannot wait for such a block, because its validators make the
// blocks. Therefore the first FreeHeights heights of a membership are free, and
// a membership whose last free height is from no more than Margin before the
// start counts as new: the validator goes on without a gap.
package signguard

import (
	"errors"
	"log/slog"
	"math"
	"sync/atomic"
	"time"

	"github.com/0xmhha/wbft/chain/validator"
	"github.com/0xmhha/wbft/consensus/privval"
	"github.com/0xmhha/wbft/types"
)

// Margin is the largest difference that the guard allows between the clock of
// this node and the clock of another validator or of the machine of a former
// process with the same key.
const Margin = 10 * time.Second

// Options are what a guard reads.
type Options struct {
	// Self is the address of the key.
	Self   types.Address
	Config *types.Config
	// Header returns the header at a height of the chain of the application, or
	// nil. ValidatorsAt returns the validators of a height whose parent has the
	// given hash.
	Header       func(number uint64) *types.Header
	ValidatorsAt func(n types.Height, parent types.Hash) (*validator.Set, error)
	// Now is the wall clock, Mono the time since a fixed moment.
	Now  func() time.Time
	Mono func() time.Duration
	Log  *slog.Logger
}

// Guard is a privval.VoteGuard for one process. It is safe for concurrent use.
type Guard struct {
	o    Options
	wall int64 // at the start, Unix milliseconds
	mono time.Duration

	refused, failed atomic.Bool // the first refusal and the first missing data were logged
}

var _ privval.VoteGuard = (*Guard)(nil)

// New returns the guard of a process that starts now.
func New(o Options) *Guard {
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	return &Guard{o: o, wall: o.Now().UnixMilli(), mono: o.Mono()}
}

var errNoHeader = errors.New("signguard: a header is not stored")

// ProveVote implements privval.VoteGuard.
func (g *Guard) ProveVote(n types.Height, kept *int64) privval.VoteProof {
	parent, ok := below(n, 1)
	if !ok {
		return privval.VoteProof{}
	}
	start := g.start(kept)
	proof, blockTime, err := g.prove(n, parent, start)
	switch {
	case err != nil:
		if !g.failed.Swap(true) {
			g.o.Log.Warn("not signing: the chain data that shows whether a former process with the same key signed at this height is missing",
				"height", n.String(), "err", err)
		}
		return privval.VoteProof{}
	case !proof.Complete && !proof.Free && !g.refused.Swap(true):
		g.o.Log.Warn("not signing yet: this validator has no record of its own signatures, and a former process with the same key may have signed at these heights",
			"height", n.String(), "block_time", blockTime, "started", start)
	}
	return proof
}

// Settled implements privval.VoteGuard.
func (g *Guard) Settled(n types.Height) {
	g.o.Log.Info("signing from here on: the sign state of this validator is complete", "height", n.String())
}

func (g *Guard) prove(n, parent types.Height, start int64) (proof privval.VoteProof, blockTime uint64, err error) {
	if !parent.IsZero() {
		h, err := g.header(parent)
		if err != nil {
			return proof, 0, err
		}
		blockTime = h.Time
		if unix(h.Time) > add(add(start, seconds(Margin)), g.allowance(parent)) {
			return privval.VoteProof{Complete: true}, blockTime, nil
		}
		if joined, err := g.joinedSince(parent, start-seconds(Margin)); err != nil || joined {
			return privval.VoteProof{Complete: joined}, blockTime, err
		}
	}
	mark, free, err := g.free(n)
	if err != nil || !free {
		return proof, blockTime, err
	}
	return privval.VoteProof{Free: true, Mark: mark, Start: start}, blockTime, nil
}

// start is the start of the process in Unix seconds: the later of the wall clock
// at the start and the wall clock now less the time since then, so that a clock
// that was slow at the start and is right now does not make old blocks look new.
// A smaller kept start replaces it, because the state holds every vote since then.
func (g *Guard) start(kept *int64) int64 {
	// Not with time.Time.After: two times of one process compare by the
	// monotonic clock, which does not see that the wall clock was corrected.
	corrected := g.o.Now().UnixMilli() - (g.o.Mono() - g.mono).Milliseconds()
	start := time.UnixMilli(max(g.wall, corrected)).Unix()
	if kept != nil {
		start = min(start, *kept)
	}
	return start
}

// joinedSince reports that the last free height of the membership at height
// parent, or parent when that comes first, has a time of at least limit.
//
// It walks back over the epochs in which the key was a validator. Block times
// grow, so it ends at the first of these heights that is too old.
func (g *Guard) joinedSince(parent types.Height, limit int64) (bool, error) {
	epoch, in, err := g.member(parent)
	for err == nil && in {
		last := epoch.AddUint64(privval.FreeHeights) // the membership begins at epoch+1 or before
		if last.Cmp(parent) > 0 {
			last = parent
		}
		h, err := g.header(last)
		if err != nil || unix(h.Time) < limit {
			return false, err
		}
		if epoch.IsZero() {
			return true, nil
		}
		if epoch, in, err = g.member(epoch); err != nil || !in {
			return err == nil, err
		}
	}
	return false, err
}

// free reports whether n is one of the first FreeHeights heights of a
// membership, and the height below that membership.
func (g *Guard) free(n types.Height) (mark types.Height, ok bool, err error) {
	for i := uint64(1); i <= privval.FreeHeights; i++ {
		if mark, ok = below(n, i); !ok {
			return mark, false, nil
		}
		if mark.IsZero() {
			return mark, true, nil
		}
		if _, in, err := g.member(mark); err != nil || !in {
			return mark, err == nil, err
		}
	}
	return mark, false, nil
}

// member reports whether the key is a validator at height n >= 1, and the epoch
// block that gave the validators of n. They are the validators of every height
// from epoch+1 to n.
func (g *Guard) member(n types.Height) (epoch types.Height, in bool, err error) {
	parent, _ := below(n, 1)
	if epoch, err = validator.LastEpochBlock(g.o.Config, parent); err != nil {
		return epoch, false, err
	}
	// The set is looked up at its first height, where it takes one header.
	first := epoch.AddUint64(1)
	h, err := g.header(first)
	if err != nil {
		return epoch, false, err
	}
	set, err := g.o.ValidatorsAt(first, h.ParentHash)
	if err != nil {
		return epoch, false, err
	}
	return epoch, set.Contains(g.o.Self), nil
}

func (g *Guard) header(n types.Height) (*types.Header, error) {
	if n.IsUint64() {
		if h := g.o.Header(n.Big().Uint64()); h != nil {
			return h, nil
		}
	}
	return nil, errNoHeader
}

// allowance is the longest time that a block n may be ahead of the clock of a
// validator that accepts it, in seconds (chain/header futureHeader).
func (g *Guard) allowance(n types.Height) int64 {
	const ordinary = uint64(math.MaxInt64 / int64(time.Second))
	a := g.o.Config.Base().AllowedFutureBlockTime
	if x := g.o.Config.FutureTimeAllowanceAt(n); x <= ordinary {
		a = max(a, x)
	}
	return int64(min(a, math.MaxInt64))
}

func below(n types.Height, d uint64) (types.Height, bool) { return n.Sub(types.HeightFromUint64(d)) }

func seconds(d time.Duration) int64 { return int64(d / time.Second) }

// add is a+b for b >= 0, at most the largest int64.
func add(a, b int64) int64 {
	if a > math.MaxInt64-b {
		return math.MaxInt64
	}
	return a + b
}

// unix is a block time as a signed number, at most the largest int64.
func unix(blockTime uint64) int64 { return int64(min(blockTime, math.MaxInt64)) }
