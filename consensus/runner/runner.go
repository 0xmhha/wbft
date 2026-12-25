package runner

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/rand/v2"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/0xmhha/wbft/chain/validator"
	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/consensus"
	"github.com/0xmhha/wbft/consensus/privval"
	"github.com/0xmhha/wbft/consensus/wal"
	"github.com/0xmhha/wbft/internal/faultpoint"
	"github.com/0xmhha/wbft/observe/event"
	"github.com/0xmhha/wbft/observe/journal"
	"github.com/0xmhha/wbft/observe/logcat"
	"github.com/0xmhha/wbft/p2p/transport"
	"github.com/0xmhha/wbft/types"
	"slices"
)

// Clock is the runner's source of time. Durations are measured on the
// monotonic clock; the wall clock is read only for the wait of a block
// build request and for records.
type Clock interface {
	Now() time.Time
	Mono() time.Duration
	AfterFunc(d time.Duration, f func()) Timer
}

// Timer is a timer of a Clock.
type Timer interface {
	// Stop prevents the timer from firing; it reports false if the timer
	// already fired or was stopped.
	Stop() bool
}

type systemClock struct{ start time.Time }

type sysTimer struct{ t *time.Timer }

func (t sysTimer) Stop() bool { return t.t.Stop() }

// SystemClock returns the clock of the operating system.
func SystemClock() Clock { return systemClock{start: time.Now()} }

func (c systemClock) Now() time.Time      { return time.Now() }
func (c systemClock) Mono() time.Duration { return time.Since(c.start) }
func (c systemClock) AfterFunc(d time.Duration, f func()) Timer {
	return sysTimer{time.AfterFunc(d, f)}
}

// Chain answers the core's questions about the application's chain. The
// runner records every answer so that a replay needs no application.
type Chain interface {
	// Head returns the application's canonical head.
	Head() *types.Header
	// ValidatorsAt returns the validator set of block number whose parent
	// has hash parent.
	ValidatorsAt(number types.Height, parent types.Hash) (*validator.Set, error)
	// ValidateProposal verifies a proposal (header.VerifyProposal); a
	// proposal from the future fails with header.ErrFutureBlock and the time
	// to wait.
	ValidateProposal(b *types.Block) (time.Duration, error)
	// IsBadBlock reports whether the block is recorded as bad; with
	// ignore_local_bad_blocks, the records of local causes are left out.
	IsBadBlock(h types.Hash) bool
}

// App is the part of the application the runner drives.
type App interface {
	// ReadyToBuild tells the block builder that a round started and how
	// long to wait before building; done is closed when the core leaves the
	// height. It must not block.
	ReadyToBuild(req consensus.RequestBuild, wait time.Duration, done <-chan struct{})
	// FinalizeBlock imports a decided block with its seals. It is called
	// from the commit goroutine, one block at a time in height order, and
	// is idempotent for a block that is already the head.
	FinalizeBlock(b *types.Block, round types.Round) error
}

// ManualFinalizer is an optional application actor for manual runners. It
// returns control to the external scheduler while modelling a blocking commit
// call. Complete must be invoked by that scheduler once; Pump pauses core input
// processing and Stop/Close refuse to discard the outstanding call meanwhile.
// Non-manual runners continue to use App.FinalizeBlock synchronously.
type ManualFinalizer interface {
	FinalizeBlockManual(b *types.Block, round types.Round, complete func(error))
}

// ConcurrentManualFinalizer is a ManualFinalizer whose outstanding commit
// call does not pause core input processing, as the commit goroutine of a
// non-manual runner does not. Commit calls stay serial and in height order,
// and Stop/Close still refuse to discard an outstanding call.
type ConcurrentManualFinalizer interface {
	ManualFinalizer
	FinalizesConcurrently()
}

// commitPausesInputs reports whether an outstanding manual commit call stops
// core input processing.
func (r *Runner) commitPausesInputs() bool {
	if !r.manualCommitPending.Load() {
		return false
	}
	_, concurrent := r.d.App.(ConcurrentManualFinalizer)
	return !concurrent
}

// EventSink takes event records; *event.Writer is one.
type EventSink interface {
	Write(r event.Record, at event.Stamp) error
}

// Config configures a Runner.
type Config struct {
	// ValidatorHistory overrides the finite history cap of DeferValidatorStart.
	// Nil takes that explicitly selected profile's supported defaults.
	ValidatorHistory *ValidatorHistoryLimits `json:",omitempty"`
	// ReceiveCache registers a received key only after a successful direct
	// core ACCEPT. Nil preserves legacy precheck caching. This staged runtime
	// API requires explicit limits and currently refuses message journals
	// until a compatible cache-policy profile is available.
	ReceiveCache *transport.ReceiveLedgerOptions `json:",omitempty"`
	// ReceiveFailureCache separately memoizes classified failures within one
	// immutable publication. Nil preserves the original receive path.
	ReceiveFailureCache *transport.ReceiveFailureOptions `json:",omitempty"`
	// Core configures the consensus core. Core.Self must be the signer's
	// address, or zero for a node that never signs.
	Core consensus.Options
	// ReplayWAL replays the write-ahead log on Start to restore the lock,
	// the prepared certificate, the sent votes and the round of the height
	// being decided (a restart-safety rule).
	ReplayWAL bool
	// Manual runs no goroutine: the caller drives the runner with Pump.
	// The deterministic simulator uses it.
	Manual bool

	// InboxMessages and InboxBytes bound the receive queue of one peer
	// (defaults 256 and 32 MiB).
	InboxMessages int
	InboxBytes    int64
	// OverflowLimit is the number of dropped messages of one peer within
	// OverflowWindow above which the peer is disconnected (defaults 1000
	// and 10 s), unless every peer overflows.
	OverflowLimit  int
	OverflowWindow time.Duration
	// InvalidSignatureLimit is the number of frames of one peer whose
	// signature cannot be recovered within InvalidSignatureWindow above
	// which the peer is disconnected, with the improvement
	// disconnect_invalid_signers only (defaults 32 and 60 s).
	InvalidSignatureLimit  int
	InvalidSignatureWindow time.Duration
	// Workers is the number of receive-check workers (default GOMAXPROCS).
	Workers int
	// NextHeight is an opt-in next-sequence receive lane. It requires WAL
	// replay and explicit positive limits; nil preserves the original path.
	NextHeight *NextHeightLimits
}

// Deps are the runner's collaborators.
type Deps struct {
	// ObservationSeals receives detached verified extra-seal entries after an
	// ordinary core step. It is a separately enabled functional witness sink,
	// independent of diagnostic metadata and replay authority.
	ObservationSeals func(prepared, committed []consensus.ExtraSealEntry)
	// ReceiveCacheRecorded observes a direct core ACCEPT retained in the
	// received cache. It runs after the cache mutex is released and must not
	// block. Nil changes no functional cache ownership or state.
	ReceiveCacheRecorded func(code uint64)
	// ReceiveRecoveryChecked observes an actual complete Recover invocation,
	// never a cache hit. It grants no signer or acceptance authority.
	ReceiveRecoveryChecked func(code codec.Code, failure consensus.RecoveryFailure)
	// ReceiveFailureHit observes reuse of an earlier failed check, not a new
	// Recover, signing operation, or core acceptance. Callbacks must not block.
	ReceiveFailureHit func(code uint64, class transport.ReceiveFailureClass)
	Chain             Chain
	App               App
	// Transport sends and deduplicates; nil sends nothing.
	Transport *transport.Dedup
	// Net is the transport under Transport, used to disconnect peers; nil
	// disconnects nothing.
	Net transport.Transport
	// Signer signs own messages; nil never signs.
	Signer privval.Signer
	// WAL is the write-ahead log; nil keeps none.
	WAL   *wal.Log
	Clock Clock
	// Events receives the event records; nil drops them.
	Events EventSink
	// Journal receives step and outcome records; nil keeps no journal.
	Journal journal.Writer
	// CoreSteps observes detached actual live core execution for diagnostics.
	// It is independent of Journal and does not enable unsupported replay.
	CoreSteps CoreStepObserver
	// TimerSources observes detached scheduler operations after its mutex is
	// released. Nil preserves the original journal and timer behavior.
	TimerSources TimerSourceObserver
	// AppQueueSources observes detached application-input queue mutations.
	AppQueueSources AppQueueSourceObserver
	// FinalizeSources observes detached commit-queue and application-call boundaries.
	FinalizeSources FinalizeSourceObserver
	// InboxSources observes detached receive queue and slot boundaries.
	InboxSources InboxSourceObserver
	// ReceiveFailureDiagnostics explicitly binds one declared source writer to
	// core, inbox, accepted receive and separate failure observations.
	ReceiveFailureDiagnostics ReceiveFailureDiagnosticObserver
	// InboxFailureSources separately observes reuse of earlier failed checks.
	// It does not declare a diagnostic profile or enable functional replay.
	InboxFailureSources InboxFailureSourceObserver
	// InternalSources observes original internal queue output/selection boundaries.
	InternalSources InternalSourceObserver
	// SelectionSources observes original conditional next probes and actual dispatch.
	SelectionSources SelectionSourceObserver
	// ReceiveDispatchSources observes original lookup ownership and actual completion.
	ReceiveDispatchSources ReceiveDispatchSourceObserver
	// WALReadSources observes original restore reads with explicit copy bounds.
	SignerCalls         SignerCallObserver
	WALReadSources      WALReadSourceObserver
	WALReadSourceLimits wal.ReadSourceLimits
	// Synchronising reports whether the application is synchronising the
	// chain; consensus messages that arrive while the engine is stopped are
	// then dropped instead of closing the connection.
	Synchronising func() bool
	// Rand draws the choice between the timer queue and the peer queues and
	// the order of receive checks in manual mode; nil uses math/rand/v2.
	Rand func(n int) int
	// Faults is called at the crash points (builds with wbft_faults).
	Faults faultpoint.Handler
	// Logger logs; nil discards.
	Logger *slog.Logger
	// ModuleLogger, when set, gives the loggers of the log modules: the
	// runner writes a line of the logcat catalog for each event record,
	// under consensus.round or consensus.msg, when that module's level
	// lets it through (observe.md 7.1).
	ModuleLogger func(logcat.Module) *slog.Logger
	// Refused, when set, is called for every signature privval refuses,
	// with the code of the message (sign floor skips included; the HEALTH
	// record of a skip is written once per height).
	Refused func(code uint64)
	// ManualProcessing is an optional deterministic service model. It is
	// accepted only in manual mode and never changes the production loop.
	ManualProcessing *ManualProcessing
}

// Errors of the runner.
var (
	ErrRunning         = errors.New("runner: already running")
	ErrNotRunning      = errors.New("runner: not running")
	ErrHalted          = errors.New("runner: consensus halted")
	ErrStartPoint      = errors.New("runner: start height is not the head + 1")
	ErrClosed          = errors.New("runner: closed")
	ErrFinalizePending = errors.New("runner: manual finalization pending")
)

// queued is one input with where it came from.
type queued struct {
	selectionSource     uint64
	selectionLaneSource uint64                  // original lane dequeue sequence
	internalSource      uint64                  // diagnostic original append; never functional authority
	inboxSource         uint64                  // original inbox append; never functional authority
	appSource           uint64                  // diagnostic append identity; never functional authority
	stream              *transport.WriteSession // optional original functional stream, never WAL input
	origin              transport.ReceiveOrigin // frozen observer provenance; never functional authority
	deferred            *deferredEntry
	capture             uint64
	in                  consensus.Input
	via                 string
}

// Values of the via of journal step records.
const (
	viaInternal = "internal"
	viaApp      = "app"
	viaTimer    = "timer"
	viaPeer     = "peer"
	viaWAL      = "wal"
	viaEngine   = "engine"
)

// ReplayInfo reports the WAL replay of the last Start.
type ReplayInfo struct {
	Records  int    // input records fed to the core
	Stopped  string // why the replay stopped early; "" if it did not
	Replayed bool   // the core continues from the replayed state
}

// Runner drives one consensus core.
type Runner struct {
	cfg Config
	d   Deps
	log *slog.Logger
	// modLogs are the loggers of consensus.round and consensus.msg; nil
	// without Deps.ModuleLogger.
	modLogs map[logcat.Module]*slog.Logger

	// Owned by the consensus goroutine.
	core      *consensus.State
	env       *liveEnv
	engineRun uint64
	step      uint64
	// stepAt is the moment the current step started: every event of the
	// step carries it, and the timers the step arms run from it
	// (WBFT-TIMER-010, WBFT-TIMER-012: "measured from the moment").
	stepAt                   event.Stamp
	internal                 []queued
	internalSourceSequence   uint64
	internalSourceExhausted  bool
	selectionSourceSequence  uint64
	selectionSourceExhausted bool
	receiveDispatchSequence  uint64
	receiveDispatchExhausted bool
	lastOwn                  map[ownKey][]byte
	buildDone                chan struct{}
	buildSeq                 types.Height
	heights                  []heightStart // where the replays of the last heights start
	floorSkip                map[string]bool
	lastGen                  [5]uint64
	// missedVotes are the own votes since the height at which the engine
	// started, when the sign state lacked some that the log holds; otherwise
	// nil. An application that lost a block gets to a height with votes later,
	// so they stay until the next start.
	missedVotes *privval.Votes
	// validatorWrite is installed only by the selected functional profile.
	// The core actor owns it and every functional WAL append using it.
	validatorWrite     func(wal.Record, bool) (wal.Position, error)
	validatorHistory   *validatorHistoryWriter
	replay             ReplayInfo
	walReadNamespace   string
	restoreSource      *journal.RestoreRec
	restoreSourceBytes uint64
	lastWALReadSource  journal.WALReadRef

	running  atomic.Bool
	snap     publishedSnapshot
	asked    publishedSnapshot // state of the step that asked for the last block
	halted   atomic.Pointer[error]
	lastHead atomic.Pointer[types.Header] // head of the last processed NewHead or Start
	hkGen    atomic.Uint64                // generation of the periodic tasks

	appMu              sync.Mutex // runner.app.mu
	appClosing         bool       // terminal admission gate, protected by appMu
	appQueueClosed     bool       // final queue closure recorded once, protected by appMu
	appSourceSequence  uint64
	appSourceExhausted bool
	appQ               []queued
	headNote           *types.Header // coalesced NewHead

	// headSuspect is the core head at a head check that found the
	// application ahead; only the head check goroutine touches it.
	headSuspect *types.Header

	timers          scheduler
	inbox           inbox
	nextHeight      *nextHeightPool
	receiveCache    *transport.ReceiveLedger
	receiveFailures *transport.ReceiveFailureCache
	receiveContext  atomic.Pointer[receiveContext]

	finalizeSourceMu        sync.Mutex
	finalizeNamespace       string
	finalizeSourceSequence  uint64
	finalizeSourceExhausted bool

	commitMu            sync.Mutex // runner.commit.mu
	commitQ             []commitJob
	commitCond          *sync.Cond
	manualCommitPending atomic.Bool
	manualStepPending   bool
	manualChecks        int

	ctlMu    sync.Mutex // serialises Start and Stop
	ctl      chan ctlReq
	notify   chan struct{}
	started  bool
	closed   bool // Close ran: the loop is gone and Start is refused
	stopLoop chan struct{}
	loopDone sync.WaitGroup
	randMu   sync.Mutex
}

type ownKey struct {
	code uint64
}

type commitJob struct {
	block  *types.Block
	round  types.Round
	at     time.Duration
	source finalizeSourceOwner
}

// New returns a stopped runner.
func New(cfg Config, d Deps) (*Runner, error) {
	if err := freezeValidatorHistoryConfig(&cfg, d.WAL); err != nil {
		return nil, err
	}
	if cfg.Core.RoundChangeDomain != nil && (!cfg.ReplayWAL || d.WAL == nil) {
		return nil, fmt.Errorf("runner: round-change domain requires strict WAL replay")
	}
	if signer, ok := d.Signer.(privval.DomainSigner); ok {
		if !cfg.Core.RoundChangeDomain.Equal(signer.RoundChangeDomain()) {
			return nil, fmt.Errorf("runner: signer domain differs from core")
		}
	} else if d.Signer != nil && cfg.Core.RoundChangeDomain != nil {
		return nil, fmt.Errorf("runner: signer domain capability is unavailable")
	}
	if d.Transport != nil && !cfg.Core.RoundChangeDomain.Equal(d.Transport.RoundChangeDomain()) {
		return nil, fmt.Errorf("runner: transport domain differs from core")
	}
	cfg.Core.RoundChangeRetry = cfg.Core.RoundChangeRetry.Copy()
	if err := cfg.Core.RoundChangeRetry.Validate(cfg.Core.Config); err != nil {
		return nil, err
	}
	if cfg.Core.RoundChangeRetry != nil && (!cfg.ReplayWAL || d.WAL == nil) {
		return nil, fmt.Errorf("runner: round-change retries require WAL replay")
	}
	if cfg.Core.RoundChangeRetry != nil && cfg.Core.Improvements&^consensus.KnownImprovements() != 0 {
		return nil, fmt.Errorf("runner: round-change retry profile has unknown core options")
	}
	if d.Journal != nil {
		declaration, ok := d.Journal.(interface{ CoreDeclaration() journal.CoreOptions })
		if cfg.Core.RoundChangeRetry != nil || cfg.Core.RoundChangeDomain != nil || ok && (declaration.CoreDeclaration().RoundChangeRetry != nil || len(declaration.CoreDeclaration().DomainBytes) != 0) {
			if !ok {
				return nil, fmt.Errorf("runner: retry journal requires a frozen core declaration")
			}
			if err := declaration.CoreDeclaration().ValidateCoreDeclaration(cfg.Core); err != nil {
				return nil, err
			}
		}
	}
	if cfg.Core.Improvements.Has(consensus.BindPriorHead) && (!cfg.ReplayWAL || d.WAL == nil) {
		return nil, errPriorHeadWAL
	}

	if err := connectFailureDiagnostics(&cfg, &d); err != nil {
		return nil, err
	}

	if d.Transport != nil && d.Transport.CompletedWritesClosed() {
		return nil, fmt.Errorf("runner: completed-write cache lifetime is closed")
	}
	if d.Transport != nil && d.Transport.RoundChangeRetryEnabled() != (cfg.Core.RoundChangeRetry != nil) {
		return nil, fmt.Errorf("runner: round-change retry transport policy differs from core")
	}
	if d.Transport != nil && d.Transport.CompletedWritesEnabled() && (cfg.ReceiveCache == nil || !cfg.ReceiveCache.KeyWithCode) {
		return nil, fmt.Errorf("runner: completed-write cache requires code-aware accepted reception")
	}
	var receiveCache *transport.ReceiveLedger
	if opt := cfg.ReceiveCache; opt != nil {
		if d.Journal != nil {
			return nil, fmt.Errorf("runner: receive cache journal profile is not available")
		}
		if d.Transport != nil && !d.Transport.CanRecordAccepted() {
			return nil, fmt.Errorf("runner: receive cache requires a compatible transport observer profile")
		}
		copyOptions := *opt
		cfg.ReceiveCache = &copyOptions
		var err error
		receiveCache, err = transport.NewReceiveLedger(copyOptions)
		if err != nil {
			return nil, err
		}
	}
	var receiveFailures *transport.ReceiveFailureCache
	if d.InboxFailureSources != nil && cfg.ReceiveFailureCache == nil {
		return nil, fmt.Errorf("runner: failure hit observations require an explicit failure cache")
	}
	if opt := cfg.ReceiveFailureCache; opt != nil {
		if cfg.ReceiveCache == nil || !cfg.ReceiveCache.KeyWithCode {
			return nil, fmt.Errorf("runner: failure cache requires code-aware accepted reception")
		}
		// Generic observers cannot silently enable the separate source profile.
		// Only the validated coordinator installs the complete source chain.
		if d.ReceiveFailureDiagnostics == nil && (opt.Trace != nil || cfg.ReceiveCache.Trace != nil || d.InboxSources != nil || d.CoreSteps != nil) {
			return nil, fmt.Errorf("runner: failure cache source profile is not available")
		}
		copyOptions := *opt
		cfg.ReceiveFailureCache = &copyOptions
		var err error
		receiveFailures, err = transport.NewReceiveFailureCache(copyOptions)
		if err != nil {
			return nil, err
		}
	}
	if l := cfg.NextHeight; l != nil {
		if !cfg.ReplayWAL || d.WAL == nil || d.ManualProcessing != nil || l.Entries == 0 || l.Bytes == 0 || l.PerPeer == 0 || l.PerSource == 0 {
			return nil, fmt.Errorf("runner: NextHeight requires WAL replay, positive limits and atomic processing")
		}
		// Freeze caller-owned configuration before workers start.
		copyLimits := *l
		cfg.NextHeight = &copyLimits
	}

	if d.ManualProcessing != nil && (!cfg.Manual || d.ManualProcessing.Delay == nil || d.ManualProcessing.Schedule == nil || cfg.Workers < 1 || cfg.Workers > 256) {
		return nil, fmt.Errorf("runner: manual processing requires manual mode, an explicit worker count and serialized scheduling")
	}
	if d.Chain == nil || d.App == nil || d.Clock == nil {
		return nil, fmt.Errorf("runner: Chain, App and Clock are required")
	}
	if d.Signer != nil && d.Signer.Address() != cfg.Core.Self {
		return nil, fmt.Errorf("runner: Core.Self %x is not the signer %x", cfg.Core.Self, d.Signer.Address())
	}
	if d.Signer == nil && cfg.Core.Self != (types.Address{}) {
		return nil, fmt.Errorf("runner: Core.Self is set without a signer")
	}
	if cfg.InboxMessages <= 0 {
		cfg.InboxMessages = 256
	}
	if cfg.InboxBytes <= 0 {
		cfg.InboxBytes = 32 << 20
	}
	if cfg.OverflowLimit <= 0 {
		cfg.OverflowLimit = 1000
	}
	if cfg.OverflowWindow <= 0 {
		cfg.OverflowWindow = 10 * time.Second
	}
	if cfg.InvalidSignatureLimit <= 0 {
		cfg.InvalidSignatureLimit = 32
	}
	if cfg.InvalidSignatureWindow <= 0 {
		cfg.InvalidSignatureWindow = 60 * time.Second
	}
	if cfg.Workers <= 0 {
		cfg.Workers = runtime.GOMAXPROCS(0)
	}
	if d.Rand == nil {
		d.Rand = rand.IntN
	}
	lg := d.Logger
	if lg == nil {
		lg = slog.New(slog.DiscardHandler)
	}
	r := &Runner{cfg: cfg, d: d, log: lg, notify: make(chan struct{}, 1), floorSkip: map[string]bool{}}
	if source, ok := d.FinalizeSources.(interface{ CaptureRun() string }); ok {
		r.finalizeNamespace = source.CaptureRun()
	}
	if source, ok := d.WALReadSources.(interface{ CaptureRun() string }); ok {
		r.walReadNamespace = source.CaptureRun()
	}
	r.receiveCache = receiveCache
	r.receiveFailures = receiveFailures
	if d.ModuleLogger != nil {
		r.modLogs = map[logcat.Module]*slog.Logger{logcat.ConsensusRound: d.ModuleLogger(logcat.ConsensusRound),
			logcat.ConsensusMsg: d.ModuleLogger(logcat.ConsensusMsg)}
	}
	r.timers.clock = r.d.Clock
	if d.TimerSources != nil {
		r.timers.observe = d.TimerSources.ObserveTimerSource
	}
	if enabled, ok := d.Journal.(interface{ TimerTraceEnabled() bool }); ok && enabled.TimerTraceEnabled() {
		r.timers.trace = func(rec *journal.TimerRec) {
			if len(rec.Input) == 0 && rec.Action != "clear" && rec.Action != "cancel" {
				d.Journal.Put(journal.Record{Body: &journal.GapRec{Dropped: 1, ByKind: []journal.KindCount{{Kind: uint64(journal.KindTimer), Count: 1}}, FirstMono: rec.Mono, LastMono: rec.Mono}})
				return
			}
			d.Journal.Put(journal.Record{Body: rec})
		}
	}
	r.timers.wake = r.wake
	r.inbox.init(r)
	if cfg.NextHeight != nil {
		r.nextHeight = newNextHeightPoolWithDomain(*cfg.NextHeight, cfg.Core.RoundChangeDomain)
	}
	r.commitCond = sync.NewCond(&r.commitMu)
	r.publishSnapshot(&consensus.Snapshot{}, snapshotInitial)
	return r, nil
}

func (r *Runner) rand(n int) int {
	r.randMu.Lock()
	defer r.randMu.Unlock()
	return r.d.Rand(n)
}

// wake tells the consensus goroutine that an input is waiting.
func (r *Runner) wake() {
	if r.cfg.Manual {
		return
	}
	select {
	case r.notify <- struct{}{}:
	default:
	}
}

// Snapshot returns the summary the consensus goroutine published last.
func (r *Runner) Snapshot() *consensus.Snapshot { return r.snap.Load() }

// ExtraSeals returns the late votes that a block on head merges into the
// seals of its parent. Builders use it instead of Snapshot: a step publishes
// its state only after its writes, so a builder that starts at once can still
// find the state of the previous height there, whose indices may belong to
// another validator set. ExtraSeals reads no state older than the step that
// asked for the last block. It reads a newer published state for the votes
// that arrive while the builder waits, and returns nothing when the state does
// not belong to the height after head.
//
// Spec: WBFT-SM-067, WBFT-HDR-035
func (r *Runner) ExtraSeals(head *types.Header) (prepared, committed []types.SealEntry) {
	state := r.snap.loadPublication()
	if asked := r.asked.loadPublication(); asked != nil && (state == nil || state.owner.before(asked.owner)) {
		state = asked
	}
	if state == nil || head == nil || state.snapshot.View.Sequence.Cmp(head.Number.AddUint64(1)) != 0 {
		return (*consensus.Snapshot)(nil).ExtraSeals(head)
	}
	return state.snapshot.ExtraSeals(head)
}

// Running reports whether the engine runs.
func (r *Runner) Running() bool { return r.running.Load() }

// Halted returns the error that halted consensus, or nil.
func (r *Runner) Halted() error {
	if p := r.halted.Load(); p != nil {
		return *p
	}
	return nil
}

// LastReplay reports the WAL replay of the last Start.
func (r *Runner) LastReplay() ReplayInfo { return r.replay }

// Vars returns the state variables of the core (tests and simulation).
// It must be called from the goroutine that drives a manual runner.
func (r *Runner) Vars() *consensus.Vars {
	if r.core == nil {
		return nil
	}
	return r.core.Vars()
}

// EngineRun returns the number of the current engine run.
func (r *Runner) EngineRun() uint64 { return r.engineRun }

func (r *Runner) halt(err error) {
	e := fmt.Errorf("%w: %v", ErrHalted, err)
	if r.halted.CompareAndSwap(nil, &e) {
		r.log.Error("consensus halted", "err", err)
		r.emit(event.Record{Kind: event.Health, Fields: map[string]any{"what": "consensus_halted", "error": err.Error()}}, nil)
	}
}

// Submit hands a proposal of the block builder to the core.
func (r *Runner) Submit(b *types.Block) {
	r.appMu.Lock()
	if r.appClosing {
		r.appMu.Unlock()
		return
	}
	observation := r.appendAppLocked(consensus.Request{Block: b})
	r.appMu.Unlock()
	r.publishAppQueue(observation)
	r.emit(event.Record{Kind: event.ProposalSubmitted, Fields: map[string]any{"number": b.Header.Number.String()}}, nil)
	r.wake()
}

// NewHead reports that the application's head changed. Notifications that
// arrive before the core handles the previous one are coalesced: the core
// sees the latest head.
func (r *Runner) NewHead(h *types.Header) {
	r.appMu.Lock()
	if r.appClosing {
		r.appMu.Unlock()
		return
	}
	before := len(r.appQ)
	action, request := "coalesce", r.firstHeadSourceLocked()
	if r.headNote == nil {
		action, request = "append", r.nextAppSourceLocked()
		r.appQ = append(r.appQ, queued{in: consensus.NewHead{}, via: viaApp, appSource: request})
	}
	r.headNote = h
	observation := r.appQueueRecordLocked(action, request, consensus.NewHead{Header: h}, 0, 0, before)
	r.appMu.Unlock()
	r.publishAppQueue(observation)
	r.wake()
}

// PeerConnected reports that a validator peer (re)connected.
func (r *Runner) PeerConnected(a types.Address) {
	r.appMu.Lock()
	if r.appClosing {
		r.appMu.Unlock()
		return
	}
	observation := r.appendAppLocked(consensus.PeerConnected{Addr: a})
	r.appMu.Unlock()
	r.publishAppQueue(observation)
	r.wake()
}

// Start starts the engine at height from, which must be the application's
// head + 1. With ReplayWAL it first replays the write-ahead log records of
// that height (restoring the lock, the prepared certificate, the sent votes
// and the round), re-arms the live timers and sends the last own messages of
// the current view again.
func (r *Runner) Start(ctx context.Context, from types.Height) error {
	r.ctlMu.Lock()
	defer r.ctlMu.Unlock()
	if r.closed {
		return ErrClosed
	}
	if r.running.Load() {
		return ErrRunning
	}
	if err := r.Halted(); err != nil {
		return err
	}
	head := r.d.Chain.Head()
	if head == nil || head.Number.AddUint64(1).Cmp(from) != 0 {
		return ErrStartPoint
	}
	if !r.cfg.Manual && !r.started {
		r.started = true
		r.stopLoop = make(chan struct{})
		r.startGoroutines()
	}
	if r.cfg.Manual {
		return r.startEngine(ctx, head)
	}
	return r.onLoop(func() error { return r.startEngine(ctx, head) })
}

// Stop stops the engine: the core state is discarded, armed timers and
// queued inputs are dropped. A later Start replays the write-ahead log.
func (r *Runner) Stop() error {
	r.ctlMu.Lock()
	defer r.ctlMu.Unlock()
	if !r.running.Load() {
		return ErrNotRunning
	}
	if r.cfg.Manual {
		if r.manualStepPending {
			return ErrProcessingPending
		}
		if r.manualCommitPending.Load() {
			return ErrFinalizePending
		}
		r.stopEngine("operator")
		return nil
	}
	return r.onLoop(func() error { r.stopEngine("operator"); return nil })
}

// Close stops the engine if it runs and ends the runner's goroutines. A
// later Start returns ErrClosed: it would hand its work to the loop that is
// gone and wait for it forever (a node whose sync loop restarts the engine
// while the node stops). Close refuses Start before it stops the engine, so
// no Start slips in between.
func (r *Runner) Close() error {
	r.ctlMu.Lock()
	if r.cfg.Manual && r.manualStepPending {
		r.ctlMu.Unlock()
		return ErrProcessingPending
	}
	if r.cfg.Manual && r.manualCommitPending.Load() {
		r.ctlMu.Unlock()
		return ErrFinalizePending
	}
	r.closed = true
	r.appMu.Lock()
	r.appClosing = true
	r.appMu.Unlock()
	r.ctlMu.Unlock()
	if r.running.Load() {
		_ = r.Stop()
	}
	r.ctlMu.Lock()
	defer r.ctlMu.Unlock()
	if r.started && r.stopLoop != nil {
		close(r.stopLoop)
		r.commitMu.Lock()
		r.commitCond.Broadcast()
		r.commitMu.Unlock()
		r.inbox.mu.Lock()
		r.inbox.cond.Broadcast()
		r.inbox.mu.Unlock()
		if p := r.nextHeight; p != nil {
			p.mu.Lock()
			p.cond.Broadcast()
			p.mu.Unlock()
		}
		r.loopDone.Wait()
		r.stopLoop = nil
	}
	// Finalization workers may have returned and queued results after Stop.
	// Their original return/notify sources remain intact; this terminal
	// boundary disposes of that actual remaining queue after every join.
	r.closeAppQueue()
	if r.receiveCache != nil {
		r.receiveCache.Close()
	}
	if r.receiveFailures != nil {
		r.receiveFailures.Close()
	}
	if r.d.Transport != nil {
		r.d.Transport.CloseCompletedWrites()
	}
	return nil
}

// Periods of the housekeeping tasks.
const (
	// WALSyncPeriod bounds how long a buffered write-ahead log record
	// stays unsynced when no own message forces a sync.
	WALSyncPeriod = 200 * time.Millisecond
	// HeadCheckPeriod is how often the head the core works on is compared
	// with the application's head.
	HeadCheckPeriod = 30 * time.Second
)

// startHousekeeping arms the periodic write-ahead log sync and head check
// of the engine run; stopHousekeeping ends them.
func (r *Runner) startHousekeeping() {
	gen := r.hkGen.Add(1)
	var walTick, headTick func()
	walTick = func() {
		if r.hkGen.Load() != gen || r.Halted() != nil {
			return
		}
		if err := r.d.WAL.Sync(); err != nil {
			r.halt(err)
			return
		}
		r.d.Clock.AfterFunc(WALSyncPeriod, walTick)
	}
	headTick = func() {
		if r.hkGen.Load() != gen {
			return
		}
		r.checkHead()
		r.d.Clock.AfterFunc(HeadCheckPeriod, headTick)
	}
	if r.d.WAL != nil {
		r.d.Clock.AfterFunc(WALSyncPeriod, walTick)
	}
	r.d.Clock.AfterFunc(HeadCheckPeriod, headTick)
}

func (r *Runner) stopHousekeeping() { r.hkGen.Add(1) }

// checkHead compares the application's head with the head of the last
// processed notification. An application stores a block before it notifies
// the core (it hands over the authority snapshot first), so a check can
// catch it between the two; one sample is not evidence. When the
// application is ahead, no notification is waiting, and the core head has
// not moved since the previous check that also found the application
// ahead, the notification is missing: the check reports head_mismatch and
// notifies the core of the application's head.
func (r *Runner) checkHead() {
	app := r.d.Chain.Head()
	cur := r.lastHead.Load()
	if app == nil || cur == nil || app.Number.Cmp(cur.Number) <= 0 {
		r.headSuspect = nil
		return
	}
	r.appMu.Lock()
	waiting := r.headNote != nil
	r.appMu.Unlock()
	if waiting {
		r.headSuspect = nil
		return
	}
	if r.headSuspect != cur {
		r.headSuspect = cur // the core head of this check; decided at the next one
		return
	}
	r.headSuspect = nil
	r.emit(event.Record{Kind: event.Health, Fields: map[string]any{"what": "head_mismatch",
		"app_head": app.Number.String(), "core_head": cur.Number.String()}}, nil)
	r.NewHead(app)
}

// emit writes an event record; step is the core step it belongs to. The
// events of a step carry the moment the step started; the others the
// moment they are written.
func (r *Runner) emit(rec event.Record, step *uint64) {
	if r.d.Events == nil && r.modLogs == nil {
		return
	}
	at := event.Stamp{Wall: r.d.Clock.Now(), Mono: r.d.Clock.Mono(), Step: step}
	if step != nil {
		at.Wall, at.Mono = r.stepAt.Wall, r.stepAt.Mono
		rec.Fields = maps.Clone(rec.Fields)
		if rec.Fields == nil {
			rec.Fields = map[string]any{}
		}
		rec.Fields["engine_run"] = r.engineRun
	}
	if r.d.Events != nil {
		if err := r.d.Events.Write(rec, at); err != nil {
			r.log.Warn("event write failed", "kind", rec.Kind, "err", err)
		}
	}
	r.logEvent(rec, step)
}

// logEvent writes the catalog line of an event record when its module's
// level lets it through; a disabled line costs one level check.
func (r *Runner) logEvent(rec event.Record, step *uint64) {
	e, ok := logcat.EventEntry(string(rec.Kind))
	if !ok {
		return
	}
	lg := r.modLogs[e.Module]
	ctx := context.Background()
	if lg == nil || !lg.Enabled(ctx, e.Level) {
		return
	}
	attrs := make([]slog.Attr, 0, len(rec.Fields)+4)
	if rec.View != nil {
		attrs = append(attrs, slog.String("h", rec.View.Seq), slog.String("r", rec.View.Round))
	}
	if step != nil {
		attrs = append(attrs, slog.Uint64("step", *step))
	}
	keys := make([]string, 0, len(rec.Fields))
	for k := range rec.Fields { //wbft:unordered sorted below
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		attrs = append(attrs, slog.Any(k, rec.Fields[k]))
	}
	lg.LogAttrs(ctx, e.Level, e.Msg, attrs...)
}
