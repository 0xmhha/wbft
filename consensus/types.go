package consensus

import (
	"fmt"
	"time"

	"github.com/0xmhha/wbft/chain/validator"
	"github.com/0xmhha/wbft/types"
)

// StateName is the consensus state of the current round.
//
// Spec: WBFT-SM-004
type StateName uint8

// Consensus states, in the order the reference compares them.
const (
	AcceptRequest StateName = iota
	Preprepared
	Prepared
	Committed
)

func (s StateName) String() string {
	switch s {
	case AcceptRequest:
		return "AcceptRequest"
	case Preprepared:
		return "Preprepared"
	case Prepared:
		return "Prepared"
	case Committed:
		return "Committed"
	}
	return "unknown"
}

// Class is the result of check_message.
//
// Spec: WBFT-SM-019
type Class uint8

// Classes. ClassNone marks a message discarded before classification
// (unknown code, undecodable payload, invalid signature).
const (
	ClassNone Class = iota
	Process
	Future
	Old
	Invalid
	TooFar
	ExtraSeal
)

func (c Class) String() string {
	switch c {
	case Process:
		return "PROCESS"
	case Future:
		return "FUTURE"
	case Old:
		return "OLD"
	case Invalid:
		return "INVALID"
	case TooFar:
		return "TOO_FAR"
	case ExtraSeal:
		return "EXTRA_SEAL"
	}
	return ""
}

// ParseClass returns the class with the given spelling.
func ParseClass(s string) (Class, bool) {
	for c := Process; c <= ExtraSeal; c++ {
		if c.String() == s {
			return c, true
		}
	}
	return ClassNone, false
}

// ParseStateName returns the state with the given spelling.
func ParseStateName(s string) (StateName, bool) {
	for st := AcceptRequest; st <= Committed; st++ {
		if st.String() == s {
			return st, true
		}
	}
	return 0, false
}

// TimerKind names one of the three timers of the core.
type TimerKind uint8

// Timer kinds.
const (
	RoundTimer          TimerKind = iota // round-change timer of the current view
	RetryTimer                           // ROUND-CHANGE retransmission timer
	FutureTimer                          // deferred PRE-PREPARE whose proposal is from the future
	RoundProposalTimer                   // local prepared proposal waiting for its timestamp
	ValidatorStartTimer                  // local retry of an unavailable next-height validator set
)

func (k TimerKind) String() string {
	switch k {
	case RoundTimer:
		return "round"
	case RetryTimer:
		return "retry"
	case FutureTimer:
		return "future"
	case RoundProposalTimer:
		return "round_proposal"
	case ValidatorStartTimer:
		return "validator_start"
	}
	return "unknown"
}

// AllTimers lists the three reference timer kinds.
var AllTimers = []TimerKind{RoundTimer, RetryTimer, FutureTimer}

// SupportedTimers includes the optional local proposal timer.
var SupportedTimers = []TimerKind{RoundTimer, RetryTimer, FutureTimer, RoundProposalTimer}

// TimerKinds returns the timer kinds used by a configured core.
func TimerKinds(improvements ImprovementSet) []TimerKind {
	if improvements.Has(DeferValidatorStart) {
		kinds := append([]TimerKind(nil), AllTimers...)
		if improvements.Has(ValidateRoundProposals) {
			kinds = append(kinds, RoundProposalTimer)
		}
		return append(kinds, ValidatorStartTimer)
	}
	if improvements.Has(ValidateRoundProposals) {
		return SupportedTimers
	}
	return AllTimers
}

// Protocol thresholds of check_message and the backlog.
//
// Spec: WBFT-SM-019, WBFT-SM-071
const (
	SequenceThreshold = 1
	RoundThreshold    = 10
	// MinBacklogLimit is the reference bound on backlogged messages per
	// source: 4 codes x (RoundThreshold + 1) rounds x (SequenceThreshold + 1)
	// sequences.
	MinBacklogLimit = 4 * (RoundThreshold + 1) * (SequenceThreshold + 1)
)

// Improvement names an optional local behaviour that differs from the
// reference. The set is carried in Options so that adding behaviours does
// not change the API.
type Improvement uint8

// Optional behaviours.
const (
	// OneRound0Proposal keeps the proposer from sending a second
	// PRE-PREPARE in a round-0 view once one was sent. The reference sends
	// a second, different one when another proposal request is handled
	// before the first PRE-PREPARE reached its own state. It is one of the
	// restart-safety rules: after a restart the proposer cannot tell from
	// preprepare_sent (0 either way) whether it already proposed.
	OneRound0Proposal Improvement = iota
	// BadBlockReleaseMark sets Broadcast.BadBlockReleased on a
	// ROUND-CHANGE whose prepared pair the bad-block rule released. The
	// messages are those of the reference; the mark lets the private
	// validator sign a ROUND-CHANGE without a prepared pair after the node
	// signed a COMMIT or a ROUND-CHANGE with a pair at that height. It is
	// one of the restart-safety rules: without it the sign rules of the
	// private validator refuse every such ROUND-CHANGE.
	BadBlockReleaseMark
	// WatchCommittedImport replaces the decided view's round timeout with
	// a monitor that waits for import completion or a bad-block result.
	WatchCommittedImport
	// AdvanceOnCommitFailure enters the next round when importing the
	// currently decided block fails. It does not change header validity.
	AdvanceOnCommitFailure
	// ResetHeightState initializes a new height at round zero even when a
	// queued timeout or round change requested a later round.
	ResetHeightState
	// ScanReadyBacklog releases ready messages behind entries that still
	// belong to a future phase, without changing their queue priority.
	ScanReadyBacklog
	// CancelStaleRetries ignores retry expiries after cancellation,
	// replacement or a change of the full height/round view.
	CancelStaleRetries
	// FollowHigherRoundChanges applies the F+1 rule when at least the
	// threshold of distinct higher-round senders remains available.
	FollowHigherRoundChanges
	// BindPreparedCertificate keeps justification copies with the prepared
	// pair through round changes, release and new-height initialization.
	BindPreparedCertificate
	// DropUnboundExtraSeals does not relay late votes without a target
	// proposal against which their seals can be checked.
	DropUnboundExtraSeals
	// ResumeRoundProposals retries the current round's justified proposal
	// when a builder request arrives after its round-change quorum.
	ResumeRoundProposals
	// RefreshRoundCertificates selects the highest prepared certificate from
	// the currently stored round changes after a sender replaces its entry.
	RefreshRoundCertificates
	// ClearCurrentExtraSeals releases extra seals only at the current height
	// when the application marks the prepared block as bad.
	ClearCurrentExtraSeals
	// ValidateRoundProposals checks a prepared proposal locally before
	// reproposing it and waits for a normal future timestamp.
	ValidateRoundProposals
	// CapInitialRoundTimeout applies an ordinary positive timeout cap from
	// the first round, while preserving reference arithmetic when disabled.
	CapInitialRoundTimeout
	// UseFutureTimeAllowance selects inherited header-time allowances and
	// their matching proposal retry targets in the node's header verifier.
	UseFutureTimeAllowance
	// LimitFutureProposalWait rejects a positive future wait longer than the
	// current view's positive round timeout instead of arming that wait.
	LimitFutureProposalWait
	// RequireInitialRoundBudget checks ordinary selected initial timeouts
	// against the block period before node or simulation startup.
	RequireInitialRoundBudget
	// PreserveRoundDeadline keeps a live round timer when a proposal is
	// accepted in that round, while cancelling other proposal timers.
	PreserveRoundDeadline
	// KeepStoppedPeers drops normal consensus frames during an engine pause
	// without asking the transport to disconnect their peers.
	KeepStoppedPeers
	// BindFreshProposalAuthor checks the author of a fresh proposal and preserves
	// the original author of a justified prepared block across later rounds.
	BindFreshProposalAuthor
	// BindPriorHead binds previous-height seals to the adopted header and its
	// historical sealing set, including through supported WAL recovery.
	BindPriorHead
	// VerifyMergedPrevSeals validates the assembled previous seals against
	// the committed parent before a node returns a new proposal header.
	VerifyMergedPrevSeals
	// CheckEpochInfoPresence checks epoch metadata before seal verification.
	CheckEpochInfoPresence
	// DeferValidatorStart waits for the next-height validator set instead of
	// adopting an empty set when the lookup is unavailable.
	DeferValidatorStart
	// DropLegacyInbound drops a received legacy 0x11 frame before the
	// duplicate cache and the receive queue. Its payload is never decoded as
	// a consensus message, so recording it would only make the same payload
	// under its own code look like a duplicate.
	DropLegacyInbound
	// PrevSealByParentHash takes the previous-block seals of a new proposal
	// from the parent found by hash instead of the canonical header at the
	// parent's number.
	PrevSealByParentHash
	// Allow32ByteVanity takes a 32-byte builder extra that does not decode as
	// the vanity of a new proposal's extra instead of failing the proposal.
	Allow32ByteVanity
	// AdvanceOnCommitHeaderFailure moves to the next round before sending its
	// ROUND-CHANGE when the decided header cannot be assembled, as after a
	// round timeout, so the retry timer repeats the ROUND-CHANGE of the new
	// round. AdvanceOnCommitFailure covers only a failed import.
	AdvanceOnCommitHeaderFailure
	// DisconnectInvalidSigners disconnects a peer that sent more than a limit
	// of frames whose signature cannot be recovered within a window. It
	// departs from WBFT-NET-044, which keeps such a peer connected.
	DisconnectInvalidSigners
	// PauseOnResync stops the core during a synchronisation after the first
	// one when the application reports a gap of at least a minimum, and
	// starts it again when the synchronisation ends or does not advance the
	// head for a limit. It departs from SNET-SYNC-030, which stops the
	// core only before the first synchronisation completed.
	PauseOnResync
	// RequireLowSMessages ignores a received message whose outer signature
	// has an S above n/2. Honest signers produce only low-S signatures, so a
	// high-S message is a copy whose signature was changed after signing or
	// comes from a faulty signer. It applies to the outer signature only: the
	// justification members of a PRE-PREPARE or ROUND-CHANGE and the header
	// signatures keep the acceptance rules of WBFT-CRYPTO-014, which this
	// option departs from for the outer signature.
	RequireLowSMessages
	// RequireCanonicalRoundChanges ignores a received ROUND-CHANGE whose
	// re-encoding differs from its bytes. The decoder accepts other forms
	// of an absent prepared block or justification and a prepared pair with
	// a zero digest, which the signature does not cover; honest nodes send
	// only the canonical form. It applies to the outer ROUND-CHANGE only:
	// the ROUND-CHANGEs inside a PRE-PREPARE are accepted as before. It
	// departs from WBFT-MSG-032 and WBFT-ENC-090 for the outer message.
	RequireCanonicalRoundChanges
	// IgnoreLocalBadBlocks reads only the bad-block records whose cause the
	// application does not report as local to this node (a parent that is
	// not stored, the local clock, a stopped service, unavailable state) in
	// the proposal check P2, the release of a bad prepared block on round
	// change and the commit watchdog. The node passes the application's
	// answer as Env.IsBadBlock. A record whose cause is a defect of the
	// block (header, body, execution, state or a banned hash) is read as
	// before, so a decided block that every node fails to import is still
	// not decided again. With WatchCommittedImport, a failed import of the
	// decided block ends the wait at the next round timeout whatever its
	// record, as the round timeout of the reference does. It departs from
	// WBFT-HDR-061, WBFT-SM-024, WBFT-SEC-081 and WBFT-APP-100 for local
	// records only.
	IgnoreLocalBadBlocks
	// LimitFirstSyncStop limits the stop of the core before the first
	// successful synchronisation: when the synchronisations have not
	// advanced the head for a limit while the core was stopped, the core
	// starts and no synchronisation stops it again until one succeeded. It
	// departs from SNET-SYNC-030, which keeps the core stopped for as long
	// as such a synchronisation runs.
	LimitFirstSyncStop
)

// RestartSafety is the set of the restart-safety rules of the core. Nodes
// run with it; conformance vectors run with the empty set.
var RestartSafety = ImprovementSet(0).With(OneRound0Proposal).With(BadBlockReleaseMark)

// NodeDefaults is the set a node enables without configuration. A node
// configuration may disable its members other than the restart-safety rules.
// Conformance vectors and the simulator's default node use RestartSafety.
var NodeDefaults = RestartSafety

// improvementNames are the names a node reports for its improvements
// (NODE_START, wbft_nodeInfo).
var improvementNames = [...]string{
	OneRound0Proposal:         "one_round0_proposal",
	BadBlockReleaseMark:       "bad_block_release_mark",
	WatchCommittedImport:      "commit_watchdog",
	AdvanceOnCommitFailure:    "advance_on_commit_failure",
	ResetHeightState:          "reset_height_state",
	ScanReadyBacklog:          "scan_ready_backlog",
	CancelStaleRetries:        "cancel_stale_retries",
	FollowHigherRoundChanges:  "follow_higher_rounds",
	BindPreparedCertificate:   "bind_prepared_certificate",
	DropUnboundExtraSeals:     "drop_unbound_extra_seals",
	ResumeRoundProposals:      "resume_round_proposals",
	RefreshRoundCertificates:  "refresh_round_certificates",
	ClearCurrentExtraSeals:    "clear_current_extra_seals",
	ValidateRoundProposals:    "validate_round_proposals",
	CapInitialRoundTimeout:    "cap_initial_round_timeout",
	UseFutureTimeAllowance:    "use_future_time_allowance",
	LimitFutureProposalWait:   "limit_future_proposal_wait",
	RequireInitialRoundBudget: "require_initial_round_budget",
	PreserveRoundDeadline:     "preserve_round_deadline",
	KeepStoppedPeers:          "keep_stopped_peers",
	BindFreshProposalAuthor:   "bind_fresh_proposal_author",
	BindPriorHead:             "bind_prior_head",
	VerifyMergedPrevSeals:     "verify_merged_prev_seals",
	CheckEpochInfoPresence:    "check_epoch_info_presence",
	DeferValidatorStart:       "defer_validator_start",
	DropLegacyInbound:         "drop_legacy_inbound",
	PrevSealByParentHash:      "prev_seal_by_parent_hash",
	Allow32ByteVanity:         "allow_32_byte_vanity",

	AdvanceOnCommitHeaderFailure: "advance_on_commit_header_failure",
	DisconnectInvalidSigners:     "disconnect_invalid_signers",
	PauseOnResync:                "pause_on_resync",
	RequireLowSMessages:          "require_low_s_messages",
	RequireCanonicalRoundChanges: "require_canonical_round_changes",
	IgnoreLocalBadBlocks:         "ignore_local_bad_blocks",
	LimitFirstSyncStop:           "limit_first_sync_stop",
}

// ParseImprovement finds a known local behavior by its reported name.
func ParseImprovement(name string) (Improvement, bool) {
	for i, n := range improvementNames {
		if n == name {
			return Improvement(i), true
		}
	}
	return 0, false
}

// KnownImprovements is the mask of local behaviors this build implements.
func KnownImprovements() ImprovementSet {
	return (1 << len(improvementNames)) - 1
}

// String returns the improvement's name.
func (i Improvement) String() string {
	if int(i) < len(improvementNames) {
		return improvementNames[i]
	}
	return fmt.Sprintf("improvement(%d)", int(i))
}

// Names returns the names of the improvements in the set, in their order.
func (s ImprovementSet) Names() []string {
	out := []string{}
	for i := range Improvement(len(improvementNames)) {
		if s.Has(i) {
			out = append(out, i.String())
		}
	}
	return out
}

// ImprovementSet is a set of optional behaviours, fixed when the core starts.
type ImprovementSet uint64

// Has reports whether i is in the set.
func (s ImprovementSet) Has(i Improvement) bool { return s&(1<<i) != 0 }

// With returns the set with i added.
func (s ImprovementSet) With(i Improvement) ImprovementSet { return s | 1<<i }

// Without returns the set with i removed.
func (s ImprovementSet) Without(i Improvement) ImprovementSet { return s &^ (1 << i) }

// Options configure a core. They are fixed for the life of the State.
type Options struct {
	// RoundChangeDomain is a verified runtime witness, not generic JSON input.
	// Portable recordings use the codec's explicit public description.
	RoundChangeDomain *types.RoundChangeDomain `json:"-"`
	// RoundChangeRetry is an explicit local current-own retry policy. Nil
	// preserves original cache suppression and timer intervals.
	RoundChangeRetry *RoundChangeRetryOptions `json:"round_change_retry,omitempty"`
	// Config is the chain consensus configuration; timer durations and the
	// block period are read from ConfigAt of the view's sequence.
	Config *types.Config
	// Self is the node's address; the zero address for a node that never
	// signs.
	Self types.Address
	// Improvements selects optional behaviours. The zero value is the
	// reference behaviour.
	Improvements ImprovementSet
	// BacklogLimit bounds the backlogged messages per source. Zero means
	// MinBacklogLimit; a smaller positive value is raised to it.
	BacklogLimit int
}

// HeadInfo is the chain head as the core sees it: the head of the last
// processed NewHead, and its proposer (types.ProposerOf).
type HeadInfo struct {
	Header   *types.Header
	Proposer types.Address
}

// RoundProposalValidator distinguishes local candidate validation from a
// received PRE-PREPARE. Environments without it use ValidateProposal.
type RoundProposalValidator interface {
	ValidateRoundProposal(b *types.Block) (time.Duration, error)
}

// Env is the only way the core reads the outside world. Calls are
// synchronous; the runner records every answer so that a replay of the same
// inputs with the same answers produces the same outputs.
type Env interface {
	// Head returns the head of the last processed NewHead.
	Head() HeadInfo
	// ValidatorsAt returns the validator set that seals block number, whose
	// parent has hash parent (validators_at).
	ValidatorsAt(number types.Height, parent types.Hash) (*validator.Set, error)
	// ValidateProposal is validate_proposal. A proposal from the future
	// fails with an error that wraps header.ErrFutureBlock and returns the
	// time to wait.
	ValidateProposal(b *types.Block) (future time.Duration, err error)
	// IsBadBlock reports whether the application marked the block as bad;
	// with IgnoreLocalBadBlocks, the records of local causes are left out.
	IsBadBlock(h types.Hash) bool
	// CommitHeader writes the seals and the round into the header of b
	// (header.CommitHeader) and returns the sealed block; its failure is the
	// failure of finalize.
	CommitHeader(b *types.Block, round types.Round, vs *validator.Set, prepared, committed []types.SealEntry) (*types.Block, error)
}
