// Copyright 2017 The go-ethereum Authors
// Copyright 2024 The go-wemix-wbft Authors
// Copyright 2026 The wbft Authors
// This file is part of wbft.
//
// wbft is free software: you can redistribute it and/or modify it under the
// terms of the GNU Lesser General Public License as published by the Free
// Software Foundation, either version 3 of the License, or (at your option)
// any later version.
//
// wbft is distributed in the hope that it will be useful, but WITHOUT ANY
// WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS
// FOR A PARTICULAR PURPOSE. See the GNU Lesser General Public License for
// more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with wbft. If not, see <http://www.gnu.org/licenses/>.
//
// The state machine of this package follows the event handlers of
// consensus/wbft/core of go-stablenet (commit 740526d03), which are derived
// from quorum/consensus/istanbul/qbft/core. Timers, signing and sending are
// outputs here instead of calls.

package consensus

import (
	"bytes"
	"fmt"
	"slices"

	"github.com/0xmhha/wbft/chain/validator"
	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/types"
)

// State is the consensus state of one node: the Node record of A-05 section
// 3.1 plus the timer generations. It is not safe for concurrent use; the
// runner calls Step from one goroutine.
type State struct {
	opt     Options
	running bool

	// Timer generations. A generation increases with every ArmTimer of its
	// kind and is never reset, so an expiry of a timer of an earlier run is
	// recognised after a restart.
	gen                   [5]uint64
	validatorStart        *validatorStartState
	validatorStartBarrier bool
	validatorStartFloor   [4]uint64
	roundLive             bool // the round timer of generation gen[RoundTimer] is armed
	retryLive             bool // the retry timer of generation gen[RetryTimer] is armed
	futureLive            bool // the future timer of generation gen[FutureTimer] is armed
	future                *Verified
	roundProposalLive     bool
	roundProposalView     types.View
	roundProposalHash     types.Hash
	roundChangeRetry      roundChangeRetryState

	cur                *roundState
	state              StateName
	validators         *validator.Set
	proposer           int // index in validators, -1 for none
	certificate        []*Verified
	rcs                *roundChangeSet
	pending            []pendingRequest
	pendingSeq         uint64
	backlog            map[types.Address]*backlogQueue
	extraPrepare       map[types.Address]*Verified
	extraCommit        map[types.Address]*Verified
	prior              priorState
	head               HeadInfo
	validatorBuild     *RequestBuild
	validatorBuildView types.View

	// seen maps (view, code, source) of the current and the previous
	// sequence to the first digest, for EVIDENCE observations only.
	seen map[seenKey]seenEntry
}

// roundState is RoundState of A-05 section 3.1.
type roundState struct {
	view          types.View
	preprepare    *Verified
	prepares      map[types.Address]*Verified
	commits       map[types.Address]*Verified
	preparedRound *types.Round
	preparedBlock *types.Block
	// certificate belongs to this prepared pair when BindPreparedCertificate
	// is enabled. The State-level copy preserves the reference path.
	certificate    []*Verified
	pendingRequest *types.Block
	preprepareSent types.Round
	// preprepareSentValid tells a sent round-0 PRE-PREPARE from the initial
	// value of preprepareSent (OneRound0Proposal).
	preprepareSentValid bool
	// badBlockReleased records that the bad-block rule released a prepared
	// pair in this sequence (BadBlockReleaseMark).
	badBlockReleased bool
	// importHash, importResultSeen and importFailed belong only to this
	// decided view. They are set only when an import-related behavior is
	// enabled; importFailed records that the result seen was a failure.
	importHash       *types.Hash
	importResultSeen bool
	importFailed     bool
}

func newRoundState(view types.View) *roundState {
	return &roundState{
		view:     view,
		prepares: make(map[types.Address]*Verified),
		commits:  make(map[types.Address]*Verified),
	}
}

// priorState is PriorState of A-05 section 3.1.
type priorState struct {
	round      types.Round
	proposal   *types.Block
	validators *validator.Set
	source     *PriorHeadSource
}

type pendingRequest struct {
	block *types.Block
	prio  int64
	seq   uint64
}

// Enabled reports one immutable local behavior selected for this core.
func (s *State) Enabled(i Improvement) bool { return s.opt.Improvements.Has(i) }

// NewState returns a stopped core. Step(Start) starts it. An invalid explicit
// retry policy panics; runtime constructors return its validation error first.
func NewState(opt Options) *State {
	s, err := NewStateChecked(opt)
	if err != nil {
		panic(err) // Runtime constructors validate caller configuration first.
	}
	return s
}

// NewStateChecked validates explicit runtime profiles before allocating a core.
// Recorded or external configurations must use this error-returning entry point.
func NewStateChecked(opt Options) (*State, error) {
	opt.RoundChangeRetry = opt.RoundChangeRetry.Copy()
	if err := opt.RoundChangeRetry.Validate(opt.Config); err != nil {
		return nil, err
	}
	opt.RoundChangeDomain = opt.RoundChangeDomain.Copy()
	if err := types.ValidateRoundChangeDomain(opt.Config, opt.RoundChangeDomain); err != nil {
		return nil, err
	}
	if opt.BacklogLimit < MinBacklogLimit {
		opt.BacklogLimit = MinBacklogLimit
	}
	s := &State{opt: opt}
	s.reset()
	return s, nil
}

// reset discards the consensus state (WBFT-SM-004). Timer generations are
// kept.
func (s *State) reset() {
	if s.validatorStartBarrier {
		copy(s.validatorStartFloor[:], s.gen[:4])
	}
	s.cur = nil
	s.state = AcceptRequest
	s.validators = nil
	s.proposer = -1
	s.certificate = nil
	s.rcs = s.newRoundChanges()
	s.pending = nil
	s.backlog = make(map[types.Address]*backlogQueue)
	s.extraPrepare = make(map[types.Address]*Verified)
	s.extraCommit = make(map[types.Address]*Verified)
	s.seen = make(map[seenKey]seenEntry)
	s.prior = priorState{}
	s.roundLive = false
	s.retryLive = false
	s.futureLive = false
	s.future = nil
	s.roundProposalLive = false
	s.roundProposalView = types.View{}
	s.roundProposalHash = types.Hash{}
	s.roundChangeRetry = roundChangeRetryState{}
	s.validatorStart = nil
	s.validatorBuild = nil
	s.validatorBuildView = types.View{}
}

func (s *State) newRoundChanges() *roundChangeSet {
	rcs := newRoundChangeSet()
	rcs.refresh = s.opt.Improvements.Has(RefreshRoundCertificates)
	return rcs
}

// TimerGens returns the generation counters of the three timers.
func (s *State) TimerGens() [3]uint64 { return [3]uint64{s.gen[0], s.gen[1], s.gen[2]} }

// RestoreTimerGens sets the generation counters of a stopped core, so that
// a core rebuilt from a log continues the generations of the core that
// wrote it: an expiry the log recorded then keeps its meaning. It does
// nothing while the core runs.
func (s *State) RestoreTimerGens(g [3]uint64) {
	// A selected profile cannot be reconstructed from an incomplete legacy
	// checkpoint. The full restore API reports configuration errors.
	if s.opt.Improvements.Has(DeferValidatorStart) {
		return
	}
	if !s.running {
		copy(s.gen[:], g[:])
		s.gen[RoundProposalTimer] = 0
		s.gen[ValidatorStartTimer] = 0
	}
}

// AllTimerGens returns the supported counters as a value, including the
// optional local counter. Writers select the configured checkpoint width.
func (s *State) AllTimerGens() [4]uint64 {
	return [4]uint64{s.gen[0], s.gen[1], s.gen[2], s.gen[3]}
}

// TimerGenerations includes the local timer only when its behavior is enabled.
// It returns an independent copy suitable for journal and WAL boundaries.
func (s *State) TimerGenerations() []uint64 {
	width := 3
	if s.opt.Improvements.Has(ValidateRoundProposals) {
		width = 4
	}
	if s.opt.Improvements.Has(DeferValidatorStart) {
		width = 5
	}
	return append([]uint64(nil), s.gen[:width]...)
}

// RestoreTimerGenerations restores a complete stopped-core timer checkpoint.
// Legacy profiles retain three-generation reference checkpoints and the
// optional fourth counter. Validator-start profiles require all five.
func (s *State) RestoreTimerGenerations(g []uint64) error {
	if s.running {
		return fmt.Errorf("consensus: timer checkpoint requires a stopped core")
	}
	if s.opt.Improvements.Has(DeferValidatorStart) {
		if len(g) != 5 || (!s.opt.Improvements.Has(ValidateRoundProposals) && g[3] != 0) {
			return fmt.Errorf("consensus: validator-start checkpoint requires five configured generations")
		}
		for i, generation := range g {
			if generation < s.gen[i] {
				return fmt.Errorf("consensus: validator-start checkpoint rolls back timer %d", i)
			}
		}
	} else if len(g) != 0 && len(g) != 3 && (len(g) != 4 || !s.opt.Improvements.Has(ValidateRoundProposals)) {
		return fmt.Errorf("consensus: unsupported timer checkpoint length %d", len(g))
	}
	s.gen = [5]uint64{}
	copy(s.gen[:], g)
	return nil
}

// Running reports whether the core has been started and not stopped.
func (s *State) Running() bool { return s.running }

// Options returns the options the core was created with.
func (s *State) Options() Options {
	opt := s.opt
	opt.RoundChangeRetry = opt.RoundChangeRetry.Copy()
	return opt
}

// step collects the outputs of one Step.
type step struct {
	s   *State
	env Env
	out []Output
}

func (st *step) emit(o Output) { st.out = append(st.out, o) }

// Step applies one input and returns the outputs to execute, in order. While
// the core is stopped every input other than Start is ignored.
//
// Spec: WBFT-SM-001
func (s *State) Step(env Env, in Input) []Output {
	st := &step{s: s, env: env}
	if !s.running {
		if _, ok := in.(Start); ok {
			st.onStart()
		}
		return st.out
	}
	if s.validatorStart != nil {
		switch v := in.(type) {
		case Stop:
			st.onStop()
		case NewHead:
			st.validatorStartNewHead()
		case Timeout:
			st.validatorStartTimeout(v)
		}
		return st.out
	}
	if s.cur == nil {
		// Start found no head: only Start, Stop and NewHead can move on.
		switch in.(type) {
		case Start, Stop, NewHead:
		default:
			return st.out
		}
	}
	switch v := in.(type) {
	case Start:
		st.onStart()
	case Stop:
		st.onStop()
	case NewHead:
		st.startNewRound(types.Round{}, causeNewHead)
	case Request:
		st.onRequest(v.Block)
	case Message:
		st.onMessage(v)
	case Replay:
		st.onReplay(v.Msg)
	case Timeout:
		st.onTimeout(v)
	case BroadcastFailed:
		st.onBroadcastFailed(v)
	case CommitResult:
		st.onCommitResult(v)
	case PeerConnected:
		// The reference has no reconnect path; nothing changes.
	}
	return st.out
}

// onStart initialises the state and enters the first view.
//
// Spec: WBFT-SM-004, WBFT-SM-008
func (st *step) onStart() {
	st.s.reset()
	st.s.running = true
	st.startNewRound(types.Round{}, causeStart)
}

// onStop cancels the timers and discards the state.
//
// Spec: WBFT-SM-009
func (st *step) onStop() {
	st.emit(CancelTimers{Kinds: TimerKinds(st.s.opt.Improvements)})
	st.s.reset()
	st.s.running = false
}

// onBroadcastFailed undoes the effect of a PRE-PREPARE that was not sent:
// preprepare_sent is set only after a successful broadcast.
//
// Spec: WBFT-SM-036
func (st *step) onBroadcastFailed(v BroadcastFailed) {
	s := st.s
	if v.Code == codec.CodePreprepare && s.cur != nil && v.View.Cmp(s.cur.view) == 0 {
		s.cur.preprepareSent = types.Round{}
		s.cur.preprepareSentValid = false
	}
}

// preparedCertificate selects the certificate of the active local policy.
func (s *State) preparedCertificate() []*Verified {
	if s.opt.Improvements.Has(BindPreparedCertificate) {
		if s.cur == nil || s.cur.preparedRound == nil || s.cur.preparedBlock == nil {
			return nil
		}
		return s.cur.certificate
	}
	return s.certificate
}

// quorum is Q of the current validator set.
func (s *State) quorum() int { return s.validators.Quorum() }

// isProposer reports whether a is the proposer of the current set.
func (s *State) isProposer(a types.Address) bool {
	if s.validators == nil {
		return false
	}
	return s.validators.IsProposer(s.proposer, a)
}

// proposerAddress returns the address of the proposer, or the zero address.
func (s *State) proposerAddress() types.Address {
	if s.validators == nil || s.proposer < 0 || s.proposer >= s.validators.Len() {
		return types.Address{}
	}
	return s.validators.At(s.proposer).Addr
}

// sortedAddrs returns the keys of m in ascending byte order.
func sortedAddrs[V any](m map[types.Address]V) []types.Address {
	keys := make([]types.Address, 0, len(m))
	for a := range m { //wbft:unordered the keys are sorted below
		keys = append(keys, a)
	}
	slices.SortStableFunc(keys, func(a, b types.Address) int { return bytes.Compare(a[:], b[:]) })
	return keys
}

// blockHash is block_hash of a proposal, the digest the core votes on. The
// proposal is the header after process_finalize as the application built
// it; the digest does not cover Round, PreparedSeal or CommittedSeal.
//
// Spec: WBFT-HDR-041
func blockHash(b *types.Block) types.Hash { return codec.BlockHash(b.Header) }
