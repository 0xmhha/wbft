package node

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/0xmhha/wbft/app"
	"github.com/0xmhha/wbft/chain/validator/source"
	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/consensus"
	"github.com/0xmhha/wbft/consensus/privval"
	"github.com/0xmhha/wbft/consensus/runner"
	"github.com/0xmhha/wbft/consensus/wal"
	"github.com/0xmhha/wbft/crypto/ecdsa"
	"github.com/0xmhha/wbft/internal/fsys"
	"github.com/0xmhha/wbft/internal/signguard"
	"github.com/0xmhha/wbft/mempool"
	"github.com/0xmhha/wbft/observe/event"
	"github.com/0xmhha/wbft/observe/evidence"
	"github.com/0xmhha/wbft/observe/journal"
	"github.com/0xmhha/wbft/observe/logcat"
	"github.com/0xmhha/wbft/observe/metrics"
	"github.com/0xmhha/wbft/observe/participation"
	"github.com/0xmhha/wbft/observe/rejection"
	"github.com/0xmhha/wbft/p2p/transport"
	"github.com/0xmhha/wbft/rpc"
	"github.com/0xmhha/wbft/types"
)

// Directories and files under Config.DataDir.
const (
	walDir       = "wal"
	journalDir   = "journal"
	evidenceDir  = "evidence"
	rejectionDir = "rejections"
	partDir      = "participation"
	privvalDir   = "privval"
	stateFile    = "state"
)

// headPathsKept is how many recent head paths wbft_headerCopy knows, and
// eventsKept how many recent event records wbft_events serves.
const (
	headPathsKept = 8192
	eventsKept    = 10_000
)

// Node is a consensus node: it runs the consensus core for the application
// and offers the application the Consensus service.
type Node struct {
	cfg              Config
	d                Deps
	log              *slog.Logger
	fs               fsys.FS
	clock            runner.Clock
	buildIDs         atomic.Uint64
	coreImprovements consensus.ImprovementSet
	snaps            *source.Cache
	svc              *service

	// blackMu guards lastBlack, the blacklisted validators of the scope
	// that warnBlacklistedScope last reported.
	blackMu   sync.Mutex
	lastBlack []types.Address

	// ctl serialises Start and Stop; mu guards the fields below for short
	// reads and is never held while the application is called.
	ctl        sync.Mutex
	mu         sync.Mutex
	state      lifeState
	ctx        context.Context
	cancel     context.CancelFunc
	chainCfg   *types.Config
	info       app.InfoResponse
	signer     *privval.FileSigner
	wal        *wal.Log
	journal    *journal.FileWriter   // nil without a journal
	diagnostic *sessionFrameRecorder // caller-owned writer; never a replay journal
	ev         *event.Writer
	evq        *eventQueue // the writer of ev's records
	evid       *evidence.Store
	rej        *rejection.Store
	part       *participation.Recorder // nil when disabled
	paths      *headPaths              // the paths of recent heads (wbft_headerCopy)
	metrics    *metrics.Registry
	levels     *logcat.Levels // log levels by module
	logBase    slog.Handler   // where the modules' log lines go
	// eventMetrics derives metrics from the event records.
	eventMetrics *metrics.EventMetrics
	walFsync     *metrics.Histogram // wbft_wal_fsync_seconds
	refusals     *metrics.Counter   // wbft_privval_refusals_total
	cacheMisses  *metrics.Counter   // wbft_authority_cache_misses_total
	oversized    *metrics.Counter   // wbft_oversized_proposal_extras_total
	excluded     *metrics.Gauge     // wbft_epoch_excluded_candidates
	valMetrics   *validatorMetrics  // wbft_validator_*
	partDropped  *metrics.Counter   // wbft_participation_write_dropped_total
	evDropped    *metrics.Counter   // wbft_events_dropped_total
	evWriteErrs  *metrics.Counter   // wbft_events_write_errors_total
	ring         *eventRing         // the recent event records (wbft_events)
	r            *runner.Runner
	pool         *mempool.TxPool
	view         *chainView
	floor        *types.Height // the sign floor this start set or kept, or the one it cleared
	floorState   string        // set, kept or cleared (consensus-core.md 10.5; NODE_START sign_floor.status as the simulator writes it)
	done         chan struct{} // closed by Stop; ends the node's goroutines
	wg           sync.WaitGroup

	syncMu         sync.Mutex
	syncLatest     *app.SyncState // latest unhandled sync notification
	syncRequest    uint64         // identity of syncLatest; zero after sequence exhaustion
	syncRequests   uint64
	syncOperations uint64
	syncWake       chan struct{}
	// The state to handle before syncLatest, and its identity: the latest
	// unhandled success, kept when a later state supersedes it, or an end
	// whose start was refused (keepSyncEnd).
	syncEarlier        *app.SyncState
	syncEarlierRequest uint64
	firstSync          bool // a synchronisation completed in this process
	// The state of the improvements pause_on_resync and
	// limit_first_sync_stop, under syncMu: the core is stopped for a
	// synchronisation (resyncPaused) since the head resyncHead and the time
	// resyncSince, resyncSynced tells that the synchronisation reported a
	// head since then, and the stall timer resyncStall, due at resyncDue,
	// wakes the sync loop through resyncWake. resyncSpent is how long
	// synchronisations that ended without success and progress kept the core
	// stopped; once the limit is used (resyncStallUsed) no synchronisation
	// stops the core until the limit is renewed (noteSyncEnd).
	resyncPaused    bool
	resyncSynced    bool
	resyncStallUsed bool
	resyncHead      types.Height
	resyncSince     time.Duration
	resyncSpent     time.Duration
	resyncDue       time.Duration
	resyncStall     runner.Timer
	resyncWake      chan struct{}
}

type lifeState uint8

const (
	created lifeState = iota
	started
	stopped
)

// New returns a node that is not started.
func New(cfg Config, d Deps) (*Node, error) {
	cfg.RoundChangeRetry = cfg.RoundChangeRetry.Copy()
	if err := freezeObservation(&cfg); err != nil {
		return nil, err
	}
	if err := freezeReceiveFailureCache(&cfg); err != nil {
		return nil, err
	}
	if err := freezeDiagnostics(cfg, &d); err != nil {
		return nil, err
	}
	if cfg.CachePolicy != nil {
		limits := *cfg.CachePolicy
		if err := limits.Validate(); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrConfig, err)
		}
		if !cfg.Journal.Disabled {
			return nil, fmt.Errorf("%w: cache policy journal profile is not available", ErrConfig)
		}
		if _, ok := d.Transport.(transport.WriteSender); !ok {
			return nil, fmt.Errorf("%w: actual write completion is unavailable", ErrConfig)
		}
		cfg.CachePolicy = &limits
	}
	if d.App == nil || d.Authority == nil {
		return nil, fmt.Errorf("%w: App and Authority are required", ErrConfig)
	}
	if cfg.DataDir == "" {
		return nil, fmt.Errorf("%w: DataDir is required", ErrConfig)
	}
	if cfg.BLSKeyFile != "" && cfg.KeyFile == "" && d.key == nil {
		return nil, fmt.Errorf("%w: a BLS key file requires a node key", ErrConfig)
	}
	if _, native := d.Authority.(source.Native); native && !cfg.Standalone {
		return nil, fmt.Errorf("%w: a native authority source runs only in standalone mode", ErrConfig)
	}
	if cfg.NextHeight != nil {
		l := *cfg.NextHeight
		if l.Entries == 0 || l.Bytes == 0 || l.PerPeer == 0 || l.PerSource == 0 {
			return nil, fmt.Errorf("%w: next-height receive limits must be positive", ErrConfig)
		}
		cfg.NextHeight = &l
	}
	improvements, err := resolveImprovements(cfg.Improvements, consensus.NodeDefaults)
	if err != nil {
		return nil, err
	}
	if improvements.Has(consensus.IgnoreLocalBadBlocks) {
		if lb, ok := d.App.(app.LocalBadBlocks); !ok || !lb.ReportsLocalBadBlocks() {
			return nil, fmt.Errorf("%w: %s needs an application that records which bad blocks failed for a reason local to the node", ErrConfig, consensus.IgnoreLocalBadBlocks)
		}
	}
	if cfg.ValidatorHistory != nil && !improvements.Has(consensus.DeferValidatorStart) {
		return nil, fmt.Errorf("%w: validator history requires defer_validator_start", ErrConfig)
	}
	if improvements.Has(consensus.DeferValidatorStart) {
		limits := runner.DefaultValidatorHistoryLimits()
		if cfg.ValidatorHistory != nil {
			limits = *cfg.ValidatorHistory
		}
		if err := limits.Validate(); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrConfig, err)
		}
		cfg.ValidatorHistory = &limits
	}
	n := &Node{cfg: cfg, d: d, fs: d.fs, clock: d.clock, snaps: source.NewCache(source.DefaultCacheSize), paths: newHeadPaths(headPathsKept), ring: newEventRing(eventsKept),
		syncWake: make(chan struct{}, 1), resyncWake: make(chan struct{}, 1), coreImprovements: improvements}
	if n.fs == nil {
		n.fs = fsys.OS{}
	}
	if n.clock == nil {
		n.clock = runner.SystemClock()
	}
	base := slog.Handler(slog.NewTextHandler(io.Discard, nil))
	if d.Logger != nil {
		base = d.Logger.Handler()
	}
	n.logBase, n.levels = base, logcat.NewLevels()
	n.log = n.levels.Logger(logcat.Node, base)
	n.svc = &service{n: n}
	n.metrics = metrics.NewRegistry()
	n.eventMetrics = metrics.NewEventMetrics(n.metrics)
	n.registerStateMetrics()
	n.refusals = n.metrics.Counter("wbft_privval_refusals_total", "Signatures privval refused, sign floor skips included, by message code.", "code")
	n.cacheMisses = n.metrics.Counter("wbft_authority_cache_misses_total",
		"Authority snapshots of a parent missing from the cache, once per parent and verification, by context.", "context")
	n.oversized = n.metrics.Counter("wbft_oversized_proposal_extras_total",
		"Proposals whose header extra exceeds 100 KiB, by verification path.", "path")
	n.excluded = n.metrics.Gauge("wbft_epoch_excluded_candidates",
		"Candidates of the latest epoch header that are not validators (no BLS public key).")
	n.valMetrics = newValidatorMetrics(n.metrics)
	n.evDropped = n.metrics.Counter("wbft_events_dropped_total",
		"Event records dropped because the event writer's queue was full; a dropped record in the stream stands for them.")
	n.evWriteErrs = n.metrics.Counter("wbft_events_write_errors_total", "Event records the event file or the recent records failed to take.")
	n.partDropped = n.metrics.Counter("wbft_participation_write_dropped_total",
		"Participation inputs dropped because the recorder's queue was full, and records that could not be built or written.")
	n.walFsync = n.metrics.Histogram("wbft_wal_fsync_seconds", "Duration of the write-ahead log's fsyncs, by method.", fsyncBuckets, "method")
	if o := n.d.Diagnostics; o != nil && o.RuntimeSources {
		// Observe actual protocol entries before an application starts listening.
		// A late frame observer cannot reconstruct already-running loop entries.
		diagnostic := newSessionFrameRecorder(o.Writer, n.clock, n.wireOffset())
		diagnostic.runtimeEnabled, diagnostic.runtimeLimit = true, o.RuntimeRecords
		diagnostic.engine = n.engineState
		n.diagnostic = diagnostic
		n.d.Transport.(transport.Observed).SetFrameObserver(diagnostic)
	}
	return n, nil
}

// Metrics returns the node's metric registry (observe.md 5). The
// application serves it (metrics.Registry.Handler) or reads it (Gather)
// and may register its own metrics in it.
func (n *Node) Metrics() *metrics.Registry { return n.metrics }

// Consensus returns the service the application calls.
func (n *Node) Consensus() app.Consensus { return n.svc }

// Address returns the address of the node key, or the zero address for a
// node without a key. It is known after Start.
func (n *Node) Address() types.Address {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.signer == nil {
		return types.Address{}
	}
	return n.signer.Address()
}

// SignFloor returns the sign floor of the node key and true if one is set.
// It is known after Start.
func (n *Node) SignFloor() (types.Height, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.signer == nil {
		return types.Height{}, false
	}
	return n.signer.SignFloor()
}

// Mempool returns the transaction pool, or nil for a node without an
// admission hook or before Start.
func (n *Node) Mempool() mempool.Pool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.pool == nil {
		return nil
	}
	return n.pool
}

// Runner returns the consensus runner, or nil for a node without a key or
// before Start.
func (n *Node) Runner() *runner.Runner {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.r
}

// Start runs the start-up handshake and starts the consensus core:
//
//  1. read the application's Info and check its interface version;
//  2. parse and check the chain configuration;
//  3. open the write-ahead log and the sign state, and set the sign floor
//     of a taken-over key;
//  4. compare the application head with the log and the sign state, and
//     finalize again a decided block the application did not store; a node
//     without a signer also starts when the application is further behind;
//  5. load the authority snapshot of the head;
//  6. connect the transport and start the core at head + 1.
func (n *Node) Start(ctx context.Context) error {
	n.ctl.Lock()
	defer n.ctl.Unlock()
	n.mu.Lock()
	if n.state != created {
		n.mu.Unlock()
		return fmt.Errorf("%w: node was already started", ErrStartRefused)
	}
	n.state = started
	n.ctx, n.cancel = context.WithCancel(context.WithoutCancel(ctx))
	n.done = make(chan struct{})
	n.mu.Unlock()
	if err := n.start(ctx); err != nil {
		return errors.Join(err, n.close(""))
	}
	return nil
}

func (n *Node) start(ctx context.Context) error {
	// 0. Log settings: an unknown module refuses the start.
	settings := LogDefaults
	if n.cfg.Log != nil {
		settings = *n.cfg.Log
	}
	if _, err := n.levels.Apply(settings, "config", n.clock.Now()); err != nil {
		return refuse("%v", err)
	}

	// 1. Application info.
	info, err := n.d.App.Info(ctx)
	if err != nil {
		return fmt.Errorf("node: application info: %w", err)
	}
	if !info.SupportsMajor(app.Major) {
		return refuse("the application supports interface versions %v, not %d", info.AppMajors, app.Major)
	}
	n.mu.Lock()
	n.info = info
	n.mu.Unlock()
	head := n.d.App.Head()
	if head == nil {
		return refuse("the application has no head")
	}
	if g := n.d.App.HeaderByNumber(0); g == nil || codec.BlockHash(g) != info.GenesisHash {
		return refuse("the application's block 0 is not its genesis %x", info.GenesisHash)
	}

	// 2. Chain configuration.
	cfg, err := types.ParseChainConfig(info.ChainConfigJSON)
	if err != nil {
		return refuse("%v", err)
	}
	if keys, err := types.UnusedChainConfigKeys(info.ChainConfigJSON); err == nil && len(keys) > 0 {
		n.log.Warn("the chain configuration has keys that no node reads", "keys", strings.Join(keys, ","))
	}
	cfg, err = cfg.CheckedProposerPolicy()
	if err != nil {
		return refuse("%v", err)
	}
	if err := checkChainConfig(cfg); err != nil {
		return err
	}
	if err := n.checkCheckpoint(); err != nil {
		return err
	}
	if err := consensus.CheckInitialRoundBudget(cfg, n.coreImprovements); err != nil {
		return refuse("%v", err)
	}
	if err := n.cfg.RoundChangeRetry.Validate(cfg); err != nil {
		return refuse("%v", err)
	}
	if err := types.CheckConsensusRules(info.ChainConfigJSON); err != nil {
		return refuse("%v", err)
	}
	if info.ChainID != nil && cfg.ChainID != nil && info.ChainID.Cmp(cfg.ChainID) != 0 {
		return refuse("chain id %v of the application differs from %v of the chain configuration", info.ChainID, cfg.ChainID)
	}
	domain, err := types.DomainForConfig(cfg, info.GenesisHash)
	if err != nil {
		return refuse("round-change domain: %v", err)
	}
	selectedHistory := n.coreImprovements.Has(consensus.DeferValidatorStart) || domain != nil
	var selectedKey []byte
	var selectedSigner *privval.StateSnapshot
	var st runner.WALState
	if selectedHistory {
		// Resolve Self without opening sign state or changing its floor. Keep
		// this exact key for materialization after full profile validation.
		var self types.Address
		if n.cfg.KeyFile != "" || n.d.key != nil {
			selectedKey, err = n.loadSignerKey()
			if err != nil {
				return err
			}
			key, err := ecdsa.PrivateKeyFromBytes(selectedKey)
			if err != nil {
				return refuse("signing key: %v", err)
			}
			self = ecdsa.Address(key)
		}
		if err := n.validateCoreDiagnostic(consensus.Options{Config: cfg, Self: self,
			Improvements: n.coreImprovements, RoundChangeRetry: n.cfg.RoundChangeRetry, RoundChangeDomain: domain}); err != nil {
			return err
		}
		if domain != nil && self != (types.Address{}) {
			selectedSigner, err = privval.InspectSignState(n.fs, filepath.Join(n.cfg.DataDir, privvalDir, stateFile), self, domain)
			if err != nil {
				return refuse("sign state: %v", err)
			}
		}
		st, err = runner.InspectWALForConfig(n.fs, filepath.Join(n.cfg.DataDir, walDir), runner.Config{
			Core:      consensus.Options{Config: cfg, Self: self, Improvements: n.coreImprovements, RoundChangeRetry: n.cfg.RoundChangeRetry, RoundChangeDomain: domain},
			ReplayWAL: true, NextHeight: n.cfg.NextHeight, ValidatorHistory: n.cfg.ValidatorHistory})
		if err != nil {
			return fmt.Errorf("node: write-ahead log: %w", err)
		}
	}
	observation, err := n.openObservation(cfg, info.GenesisHash)
	if err != nil {
		return fmt.Errorf("node: observation configuration: %w", err)
	}
	rej, err := rejection.Open(n.fs, filepath.Join(n.cfg.DataDir, rejectionDir), rejection.Options{})
	if err != nil {
		return fmt.Errorf("node: rejection store: %w", err)
	}
	n.mu.Lock()
	n.chainCfg = cfg
	n.rej = rej
	n.view = &chainView{a: n.d.App, cfg: cfg, snaps: n.snaps, now: n.clock.Now, rej: rej, log: n.log, misses: n.cacheMisses, oversized: n.oversized, oversizedLog: &heightLog{}, emit: n.emit,
		futureTimeAllowance: n.coreImprovements.Has(consensus.UseFutureTimeAllowance), checkEpochInfoPresence: n.coreImprovements.Has(consensus.CheckEpochInfoPresence), observation: observation,
		checkpoint: n.cfg.Checkpoint}
	if n.coreImprovements.Has(consensus.IgnoreLocalBadBlocks) {
		n.view.badBlock = n.d.App.(app.LocalBadBlocks).IsBadBlockExceptLocal // checked by New
	}
	n.valMetrics.attach(n.d.App, n.view.ValidatorsAt, func(h types.Height) time.Duration {
		return time.Duration(cfg.ConfigAt(h).BlockPeriodSeconds) * time.Second //nolint:gosec // seconds of a config
	}, func(h types.Height) uint64 { return cfg.ConfigAt(h).EpochLength })
	n.mu.Unlock()

	runID := n.cfg.RunID
	if runID == "" {
		runID = fmt.Sprintf("run-%d", n.clock.Now().UnixNano())
	}

	// 3. Logs and sign state.
	if o := n.d.Diagnostics; o != nil {
		if o.Writer.CaptureRun() != runID {
			return refuse("diagnostic writer run changed")
		}
		n.mu.Lock()
		diagnostic := n.diagnostic
		n.mu.Unlock()
		if diagnostic == nil || !o.RuntimeSources {
			diagnostic = newSessionFrameRecorder(o.Writer, n.clock, n.wireOffset())
			diagnostic.runtimeEnabled, diagnostic.runtimeLimit = o.RuntimeSources, o.RuntimeRecords
		}
		n.mu.Lock()
		n.diagnostic = diagnostic
		n.mu.Unlock()
	}
	if n.cfg.KeyFile != "" || n.d.key != nil {
		if err := n.openSignerWithProfile(head, selectedKey, selectedSigner); err != nil {
			return err
		}
		n.warnBLSKeyMismatch(cfg, head)
	}
	var self types.Address
	if n.signer != nil {
		self = n.signer.Address()
	}
	core := consensus.Options{Config: cfg, Self: self, Improvements: n.coreImprovements, RoundChangeRetry: n.cfg.RoundChangeRetry, RoundChangeDomain: domain}
	if n.cfg.RoundChangeRetry != nil && n.signer == nil {
		return refuse("round-change retries require a signing validator")
	}
	if err := n.validateCoreDiagnostic(core); err != nil {
		return err
	}
	// The node always writes its events: to the recent records of
	// wbft_events and, when configured, to Deps.Events. One goroutine
	// writes them from a bounded queue, so that a slow event file does not
	// hold up the goroutine that emits (the consensus loop among them).
	var out io.Writer = n.ring
	if n.d.Events != nil {
		out = io.MultiWriter(n.d.Events, n.ring)
	}
	var reported atomic.Bool
	q := newEventQueue(out, eventsQueued, self, runID, func() { n.evDropped.Inc() }, func(err error) {
		n.evWriteErrs.Inc()
		if !reported.Swap(true) {
			n.log.Warn("event write failed; later failures are only counted", "err", err)
		}
	})
	ev := event.NewWriter(q, self, runID)
	ev.Observe(n.eventMetrics.Observe)
	ev.Observe(n.valMetrics.observe)
	if !n.cfg.Participation.Disabled {
		part, err := participation.Open(n.fs, filepath.Join(n.cfg.DataDir, partDir), participation.Options{
			KeepHeights: n.cfg.Participation.KeepHeights, Chain: n.d.App, ValidatorsAt: n.view.ValidatorsAt,
			Period: func(h types.Height) time.Duration {
				return time.Duration(cfg.ConfigAt(h).BlockPeriodSeconds) * time.Second //nolint:gosec // seconds of a config
			},
			Dropped: func() { n.partDropped.Inc() }, Log: n.Logger(logcat.Observe)})
		if err != nil {
			return fmt.Errorf("node: participation store: %w", err)
		}
		n.mu.Lock()
		n.part = part
		n.mu.Unlock()
		ev.Observe(part.Consume)
	}
	n.mu.Lock()
	n.evq = q
	n.mu.Unlock()
	evid, err := evidence.Open(n.fs, filepath.Join(n.cfg.DataDir, evidenceDir), evidence.Options{Now: n.clock.Now})
	if err != nil {
		return fmt.Errorf("node: evidence store: %w", err)
	}
	n.mu.Lock()
	n.evid = evid
	n.mu.Unlock()
	walOptions := wal.Options{KeepHeights: 2, Now: n.clock.Now, Synced: n.walSynced}
	var log *wal.Log
	var recov wal.Recovery
	if selectedHistory {
		log, recov, err = st.OpenValidatedWAL(walOptions)
	} else {
		log, recov, err = wal.Open(n.fs, filepath.Join(n.cfg.DataDir, walDir), walOptions)
	}
	if err != nil {
		return fmt.Errorf("node: write-ahead log: %w", err)
	}
	n.wal = log

	// 4. Handshake.
	if !selectedHistory {
		st, err = runner.InspectWALForConfig(n.fs, filepath.Join(n.cfg.DataDir, walDir), runner.Config{Core: core, ReplayWAL: true, NextHeight: n.cfg.NextHeight, ValidatorHistory: n.cfg.ValidatorHistory})
		if err != nil {
			return fmt.Errorf("node: write-ahead log: %w", err)
		}
	}
	var signHeight *types.Height
	if n.signer != nil {
		if h, ok := n.signer.LastHeight(); ok {
			signHeight = &h
		}
	}
	act, cr, err := runner.Handshake(head.Number, st, signHeight)
	var appBehind map[string]any
	switch act {
	case runner.Refuse:
		if n.signer != nil {
			return fmt.Errorf("%w: %w: %s", ErrStartRefused, err, behindHeights(head.Number, st.LastEnd, signHeight))
		}
		// A node without a signer runs no core and signs nothing: it can take
		// the missing blocks from the network. The log and the sign state stay
		// as they are for the start with a signer, which compares them again.
		// Without a sign height only the end of the log can be ahead.
		appBehind = map[string]any{"head": head.Number.String(), "wal_last_end": st.LastEnd.String()}
		n.log.Warn("the application is behind the write-ahead log; the node starts because it has no signer, and did not read the sign state. "+
			"Do not start it with a signer before its head is the head of the network", "head", head.Number.String(), "wal_last_end", st.LastEnd.String())
		act = runner.StartNormal
	case runner.Refinalize:
		if _, err := n.d.App.FinalizeBlock(ctx, app.FinalizeRequest{Block: cr.Block, Round: cr.Round}); err != nil {
			return fmt.Errorf("node: finalize the decided block %v again: %w", cr.Block.Header.Number, err)
		}
		head = n.d.App.Head()
	case runner.StartAfterRollback:
		n.log.Warn("the write-ahead log is one height ahead of the application", "head", head.Number)
	}

	// 5. Authority snapshot of the head.
	headHash := codec.BlockHash(head)
	if _, ok := n.snaps.Get(headHash); !ok {
		s, err := n.d.Authority.Snapshot(ctx, headHash)
		switch {
		case err == nil:
			n.snaps.Put(s)
		case n.signer != nil:
			return refuse("authority snapshot of the head %v: %v", head.Number, err)
		default:
			n.log.Warn("no authority snapshot of the head", "head", head.Number, "err", err)
		}
	}

	if err := n.startPool(ctx); err != nil {
		return err
	}

	// Publish the writer only after its run boundary. Application callbacks
	// can arrive during the startup handshake and must not take sequence zero.
	if err := ev.Write(event.Record{Kind: event.NodeStart, Fields: n.startFields(act, recov, appBehind)}, event.Stamp{Wall: n.clock.Now(), Mono: n.clock.Mono()}); err != nil {
		n.log.Warn("event write failed", "err", err)
	}
	n.mu.Lock()
	n.ev = ev
	n.mu.Unlock()
	n.logConfig(n.levels.Current())
	n.warnSameBlockTransitions(cfg)
	if n.signer == nil {
		return nil
	}

	// 6. Consensus core. With a journal, the transport's frames and peer
	// streams are recorded too.
	jw, err := n.openJournal(core, runID)
	if err != nil {
		return err
	}
	var dedup *transport.Dedup
	if n.d.Transport != nil {
		out := n.d.Transport
		var inbound func(types.Address, bool, bool)
		if jw != nil {
			rec := newFrameRecorder(jw, n.clock, n.wireOffset())
			inbound = rec.inbound
			rec.engine = n.engineState
			if o, ok := n.d.Transport.(transport.Observed); ok {
				o.SetFrameObserver(rec)
			}
			out = recordedTransport{Transport: n.d.Transport, rec: rec}
		}
		if rec := n.diagnostic; rec != nil {
			if !rec.runtimeEnabled {
				rec.engine = n.engineState
				n.d.Transport.(transport.Observed).SetFrameObserver(rec)
			}
			out = recordedWriteTransport{Transport: n.d.Transport, WriteSender: n.d.Transport.(transport.WriteSender), rec: rec}
		}
		suppressed := n.metrics.Counter("wbft_send_suppressed_total", "Sends left out because the peer's recent cache holds the message, by cause.", "cause")
		if n.cfg.CachePolicy == nil {
			hits := n.metrics.Counter("wbft_dedup_hits_total", "Received messages whose key was already in a dedup cache, by cache (known, peer_recent).", "cache")
			record := inbound
			inbound = func(peer types.Address, known, peerRecent bool) {
				if known {
					hits.Inc("known")
				}
				if peerRecent {
					hits.Inc("peer_recent")
				}
				if record != nil {
					record(peer, known, peerRecent)
				}
			}
		}
		options := transport.DedupOptions{Self: self, RoundChangeRetry: n.cfg.RoundChangeRetry != nil, RoundChangeDomain: domain, Suppressed: func(c event.SendCause) { suppressed.Inc(string(c)) }, Inbound: inbound}
		if policy := n.cfg.CachePolicy; policy != nil {
			write := policy.WriteOptions()
			if n.diagnostic != nil {
				write.Trace = n.diagnostic
			}
			options.KeyWithCode, options.RecordAfterSend, options.CompletedWrites = true, true, &write
			options.Inbound = nil // a read-loop hit is not a later core ACCEPT
			completed := n.metrics.Counter("wbft_cache_write_completed_total", "Successful local writes retained in the completed-write cache.", "code")
			options.WriteCompleted = func(code uint64) { completed.Inc(fmt.Sprintf("%#x", code)) }
		}
		if dedup, err = transport.NewDedup(out, options); err != nil {
			return err
		}
	}
	// The sink keeps the evidence records in the store, with or without an
	// event stream.
	sink := &evidenceSink{store: evid, log: n.log}
	if n.ev != nil {
		sink.next = n.ev
	}
	driver := &appDriver{a: n.d.App, ctx: n.ctx, failed: n.svc.OnImportFailed, emit: n.buildEventEmitter(), buildIDs: &n.buildIDs, diagnostic: n.diagnostic}
	if o := n.d.Diagnostics; o != nil {
		driver.applicationBytes = o.ApplicationBytes
	}
	deps := runner.Deps{Chain: n.view, App: driver, Transport: dedup, Net: n.d.Transport,
		Signer: n.signer, WAL: log, Clock: n.clock, Events: sink, Synchronising: n.synchronising,
		Faults: n.d.faults, Logger: n.levels.Logger(logcat.ConsensusRound, n.logBase), ModuleLogger: n.Logger,
		Refused: func(code uint64) { n.refusals.Inc(fmt.Sprintf("%#x", code)) }}
	if jw != nil {
		deps.Journal = jw
	}
	if n.view.observation != nil {
		deps.ObservationSeals = n.view.observation.observeSeals
	}
	if n.diagnostic != nil {
		n.diagnostic.connect(&deps, n.d.Diagnostics.WALRead)
	}
	config := runner.Config{Core: core, ReplayWAL: true, NextHeight: n.cfg.NextHeight, ValidatorHistory: n.cfg.ValidatorHistory}
	if policy := n.cfg.CachePolicy; policy != nil {
		receive := policy.ReceiveOptions()
		if n.diagnostic != nil {
			receive.Trace = n.diagnostic
		}
		config.ReceiveCache = &receive
		accepted := n.metrics.Counter("wbft_cache_receive_accepted_total", "Message inputs accepted by the core and retained in the receive cache.", "code")
		deps.ReceiveCacheRecorded = func(code uint64) { accepted.Inc(fmt.Sprintf("%#x", code)) }
	}
	n.connectReceiveFailures(&config, &deps)
	r, err := runner.New(config, deps)
	if err != nil {
		return err
	}
	n.mu.Lock()
	n.r = r
	n.mu.Unlock()
	if n.d.Transport != nil {
		n.d.Transport.SetReceiver(r.Receiver())
		if pe := n.d.Transport.PeerEvents(); pe != nil {
			n.wg.Add(1)
			go n.peerLoop(pe)
		}
	}
	n.wg.Add(1)
	go n.syncLoop()
	if err := r.Start(ctx, head.Number.AddUint64(1)); err != nil {
		return fmt.Errorf("node: start the consensus core: %w", err)
	}
	return nil
}

// openJournal opens the message journal of a validator unless it is
// disabled. Its segment records carry what rebuilds the core for replay.
func (n *Node) openJournal(core consensus.Options, runID string) (*journal.FileWriter, error) {
	if n.cfg.Journal.Disabled {
		return nil, nil
	}
	opt := journal.DefaultOptions(filepath.Join(n.cfg.DataDir, journalDir))
	opt.FS = n.fs
	if n.cfg.Journal.KeepHeights != 0 {
		opt.KeepHeights = n.cfg.Journal.KeepHeights
	}
	if n.cfg.Journal.MaxBytes != 0 {
		opt.MaxBytes = n.cfg.Journal.MaxBytes
	}
	opt.Observer = newJournalMetrics(n.metrics, n.log, n.clock.Now)
	n.mu.Lock()
	info := n.info
	n.mu.Unlock()
	id := journal.Identity{Self: core.Self, BLSPublicKey: n.signer.BLSPublicKey(), Run: runID, Commit: moduleVersion(),
		ChainID: info.ChainID, GenesisHash: info.GenesisHash, Mode: n.mode(), WireOffset: n.wireOffset(),
		Core: journal.CoreOptions{ProposerPolicyProfile: journal.CheckedProposerPolicyProfile, SyncTrace: n.syncTrace(), CacheTrace: journal.CacheTraceVersion, TimerTrace: journal.TimerTraceVersion, ChainConfig: info.ChainConfigJSON, Self: core.Self, Improvements: uint64(core.Improvements),
			BacklogLimit: uint64(core.BacklogLimit)}}
	if core.RoundChangeRetry != nil {
		id.Core.RoundChangeRetry = &journal.RoundChangeRetryOptions{Profile: journal.RoundChangeRetryProfile, MaxIntervalMs: core.RoundChangeRetry.MaxIntervalMs}
	}
	if core.RoundChangeDomain != nil {
		var err error
		id.Core.DomainBytes, err = codec.EncodeRoundChangeDomain(core.RoundChangeDomain)
		if err != nil {
			return nil, err
		}
		id.ChainID = core.RoundChangeDomain.ChainID()
	}
	if l := n.cfg.NextHeight; l != nil {
		id.Core.NextHeight = &journal.DeferredOptions{Profile: journal.DeferredInputProfile, Entries: l.Entries, Bytes: l.Bytes, PerPeer: l.PerPeer, PerSource: l.PerSource}
	}
	if observation := n.view.observation; observation != nil {
		var err error
		id.Core.Observation, err = observation.journalOptions(n.d.App.Head())
		if err != nil {
			return nil, fmt.Errorf("node: observation journal checkpoint: %w", err)
		}
	}
	jw, err := journal.Open(opt, id)
	if err != nil {
		return nil, fmt.Errorf("node: message journal: %w", err)
	}
	n.mu.Lock()
	n.journal = jw
	n.mu.Unlock()
	n.metrics.GaugeFunc("wbft_journal_bytes", "Total size of the message journal's segment files.", nil, func() []metrics.Value {
		b, err := jw.Bytes()
		if err != nil {
			return nil
		}
		return []metrics.Value{{V: float64(b)}}
	})
	return jw, nil
}

// mempoolMetrics are the mempool metrics of observe.md 5.1 that the pool
// reports; the sizes are read from the pool when the registry is gathered.
type mempoolMetrics struct {
	admissions     *metrics.Counter
	recheck        *metrics.Histogram
	inboundDropped *metrics.Counter
}

var (
	checkCodes   = map[mempool.CheckCode]string{mempool.CodeOK: "ok", mempool.CodeReject: "reject", mempool.CodeTemporary: "temporary"}
	checkOrigins = map[mempool.Origin]string{mempool.OriginLocal: "local", mempool.OriginRemote: "remote"}
	checkKinds   = map[mempool.CheckKind]string{mempool.CheckNew: "new", mempool.CheckRecheck: "recheck"}
)

func newMempoolMetrics(r *metrics.Registry) *mempoolMetrics {
	return &mempoolMetrics{
		admissions: r.Counter("wbft_mempool_admissions_total", "Transaction checks by result (ok, reject, temporary), origin (local, remote) and kind (new, recheck).",
			"code", "origin", "kind"),
		recheck: r.Histogram("wbft_mempool_recheck_seconds", "Duration of a recheck of the pool after a new head that ran to its end.",
			[]float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5}),
		inboundDropped: r.Counter("wbft_tx_inbound_dropped_total", "Transactions from peers not queued for admission because a queue was full."),
	}
}

func (m *mempoolMetrics) Checked(code mempool.CheckCode, origin mempool.Origin, kind mempool.CheckKind) {
	m.admissions.Inc(checkCodes[code], checkOrigins[origin], checkKinds[kind])
}
func (m *mempoolMetrics) Rechecked(d time.Duration) { m.recheck.Observe(d.Seconds()) }
func (m *mempoolMetrics) InboundDropped(n int)      { m.inboundDropped.Add(float64(n)) }

// journalMetrics are the journal metrics of observe.md 11.5 but
// wbft_journal_bytes, which is read when the registry is gathered. It also
// warns when the size limit leaves less than JournalMinRetention of
// records, at most once per journalWarnEvery.
type journalMetrics struct {
	records, dropped, truncated, pruned *metrics.Counter
	retained                            *metrics.Gauge
	log                                 *slog.Logger
	now                                 func() time.Time
	mu                                  sync.Mutex
	warned                              time.Time
}

// JournalMinRetention is the span of records below which the journal's size
// limit is reported as too small: a fault noticed the next day should
// still be in the journal (observe.md 11.5).
const JournalMinRetention = 24 * time.Hour

const journalWarnEvery = time.Hour

func newJournalMetrics(r *metrics.Registry, log *slog.Logger, now func() time.Time) *journalMetrics {
	return &journalMetrics{
		records:   r.Counter("wbft_journal_records_total", "Records written to the message journal, by kind (not counting the header records each segment repeats).", "kind"),
		dropped:   r.Counter("wbft_journal_dropped_total", "Journal records dropped because the writer's queue was full."),
		truncated: r.Counter("wbft_journal_truncated_total", "Received frames journaled without their payload (too large to keep)."),
		pruned:    r.Counter("wbft_journal_pruned_segments_total", "Journal segments removed by the retention rules."),
		retained:  r.Gauge("wbft_journal_retained_seconds", "Wall time span of the journal's closed segments after the size limit last removed segments."),
		log:       log, now: now,
	}
}

func (m *journalMetrics) Retained(span time.Duration) {
	m.retained.Set(span.Seconds())
	if span >= JournalMinRetention {
		return
	}
	m.mu.Lock()
	t := m.now()
	warn := m.warned.IsZero() || t.Sub(m.warned) >= journalWarnEvery
	if warn {
		m.warned = t
	}
	m.mu.Unlock()
	if warn {
		m.log.Warn("the journal's size limit keeps less than a day of records; raise max_bytes",
			"retained", span.Round(time.Second).String(), "min", JournalMinRetention.String())
	}
}

func (m *journalMetrics) Written(k journal.Kind) { m.records.Inc(k.String()) }
func (m *journalMetrics) Dropped(journal.Kind)   { m.dropped.Inc() }
func (m *journalMetrics) Truncated()             { m.truncated.Inc() }
func (m *journalMetrics) Pruned(n int)           { m.pruned.Add(float64(n)) }

// Logger returns a logger of module m (logcat.Register for application
// modules, before the node is made) that writes where the node's lines go,
// at the level the node's log settings give m.
func (n *Node) Logger(m logcat.Module) *slog.Logger { return n.levels.Logger(m, n.logBase) }

// LogLevels returns the log settings in force.
func (n *Node) LogLevels() logcat.Applied { return n.levels.Current() }

// SetLogLevels applies new log settings while the node runs (source: rpc,
// or config for a reload) and records them; an unknown module changes
// nothing and returns an error.
func (n *Node) SetLogLevels(s logcat.Settings, source string) (logcat.Applied, error) {
	a, err := n.levels.Apply(s, source, n.clock.Now())
	if err != nil {
		return logcat.Applied{}, err
	}
	n.logConfig(a)
	return a, nil
}

// logConfig records the settings in force: a LOG_CONFIG event, and a log
// line written whatever the level of the node module, so that a reader of
// the log alone knows which lines were turned off (observe.md 7.1).
func (n *Node) logConfig(a logcat.Applied) {
	modules := map[string]any{}
	for name, lv := range a.Modules { //wbft:unordered the event writer sorts keys
		modules[name] = lv.String()
	}
	f := map[string]any{"level": a.Base.String(), "modules": modules, "source": a.Source}
	if len(n.cfg.LogUnmapped) > 0 {
		f["unmapped"] = n.cfg.LogUnmapped
	}
	n.emit(event.Record{Kind: event.LogConfig, Fields: f})
	le := logcat.LogConfigEntry()
	r := slog.NewRecord(n.clock.Now(), le.Level, le.Msg, 0)
	// base_level, not level: a JSON line's own level is under "level".
	r.AddAttrs(slog.String("module", le.Module.Name()), slog.String("base_level", a.Base.String()), slog.Any("modules", modules),
		slog.String("source", a.Source))
	if n.chainCfg != nil {
		r.AddAttrs(slog.Any("rules_digest", n.chainCfg.RulesDigest()), slog.Any("rule_activations", n.chainCfg.RuleActivations()))
	}
	if len(n.cfg.LogUnmapped) > 0 {
		r.AddAttrs(slog.Any("unmapped", n.cfg.LogUnmapped))
	}
	_ = n.logBase.Handle(context.Background(), r)
}

// engineState is the state of the consensus engine as the frame dump
// records it: running, syncing (stopped while the application
// synchronises) or stopped.
func (n *Node) engineState() string {
	if r := n.Runner(); r != nil && r.Running() {
		return "running"
	}
	if n.synchronising() {
		return "syncing"
	}
	return "stopped"
}

// wireOffset is the offset of the istanbul codes on the wire: 0x10 in
// standalone mode, where the codes follow the devp2p base protocol, and 0 in
// embedded mode (observe.md 2.3).
func (n *Node) wireOffset() uint64 {
	if n.cfg.Standalone {
		return 0x10
	}
	return 0
}

// startPool creates and starts the transaction pool.
func (n *Node) startPool(ctx context.Context) error {
	if n.d.Admission == nil {
		return nil
	}
	reg, err := mempool.NewRegistry(n.d.Orderings...)
	if err != nil {
		return refuse("%v", err)
	}
	name := n.cfg.Mempool.Ordering
	if name == "" {
		name = mempool.FIFO
	}
	policy, err := reg.Get(name)
	if err != nil {
		return refuse("%v", err)
	}
	limits := n.cfg.Mempool.Limits
	if limits.Logger == nil {
		limits.Logger = n.levels.Logger(logcat.Mempool, n.logBase)
	}
	if limits.Observer == nil {
		limits.Observer = newMempoolMetrics(n.metrics)
	}
	pool, err := mempool.New(limits, n.d.Admission, policy, n.d.TxTransport)
	if err != nil {
		return err
	}
	if err := pool.Start(ctx); err != nil {
		return err
	}
	n.mu.Lock()
	n.pool = pool
	n.mu.Unlock()
	return nil
}

// loadSignerKey reads or copies key material without opening persistent state.
func (n *Node) loadSignerKey() ([]byte, error) {
	if n.d.key != nil {
		return bytes.Clone(n.d.key), nil
	}
	raw, err := n.fs.ReadFile(n.cfg.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("node: key file: %w", err)
	}
	key, err := privval.ParseKeyFile(raw)
	if err != nil {
		return nil, fmt.Errorf("node: key file: %w", err)
	}
	return key, nil
}

// openSignerWithProfile opens the sign state with the takeover guard and applies
// the takeover floor. A non-nil key is the exact read-only key used by the
// selected startup preflight.
func (n *Node) openSignerWithProfile(head *types.Header, key []byte, inspected *privval.StateSnapshot) error {
	dir := filepath.Join(n.cfg.DataDir, privvalDir)
	if inspected == nil {
		if err := n.fs.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	if key == nil {
		var err error
		key, err = n.loadSignerKey()
		if err != nil {
			return err
		}
	}
	blsKey, err := n.loadBLSKey()
	if err != nil {
		return err
	}
	options := privval.Options{FS: n.fs, Faults: n.d.faults, BLSSecret: blsKey}
	if rec := n.diagnostic; rec != nil {
		o := n.d.Diagnostics
		options.Sources = &privval.SourceOptions{Namespace: rec.CaptureRun(), Records: o.SignerRecords, Bytes: o.SignerBytes, Observe: rec.observeSigner}
	}
	if n.cfg.TakeoverGuard {
		k, err := ecdsa.PrivateKeyFromBytes(key)
		if err != nil {
			return refuse("signing key: %v", err)
		}
		options.Guard = signguard.New(signguard.Options{Self: ecdsa.Address(k), Config: n.chainCfg, Header: n.d.App.HeaderByNumber,
			ValidatorsAt: n.view.ValidatorsAt, Now: n.clock.Now, Mono: n.clock.Mono, Log: n.log})
	}
	var s *privval.FileSigner
	if inspected != nil {
		s, err = inspected.OpenKeySignerWithOptions(options, key)
	} else {
		s, err = privval.NewKeySignerWithOptions(options, key, filepath.Join(dir, stateFile))
	}
	if err != nil {
		return refuse("sign state: %v", err)
	}
	n.mu.Lock()
	n.signer = s
	n.mu.Unlock()
	if h, ok := s.SignFloor(); ok {
		n.floor, n.floorState = &h, "kept"
	}
	if !n.cfg.TakeoverGuard {
		n.log.Warn("the takeover guard is off: without the record of its signatures this validator may sign twice at heights that a former process with the same key signed; switch the guard on again as soon as the chain goes on")
		// Without the guard a floor that no signature followed is cleared
		// (consensus-core.md 10.5 3.): the way to restart a network that a
		// takeover of more than F validators halted (node-compat.md 4.4).
		if n.floor == nil {
			return nil
		}
		if err := s.ClearSignFloor(); err != nil {
			if errors.Is(err, privval.ErrSignStateNotEmpty) {
				return nil // a signature was recorded: the floor is below it
			}
			return fmt.Errorf("node: clear sign floor: %w", err)
		}
		n.floorState = "cleared"
		n.log.Warn("sign floor cleared: the takeover guard is off", "floor", n.floor.String())
		return nil
	}
	if head.Number.IsZero() {
		return nil
	}
	if !s.Empty() {
		return nil
	}
	f := head.Number.AddUint64(1)
	if err := s.InitSignFloor(f); err != nil {
		if errors.Is(err, privval.ErrSignStateNotEmpty) {
			n.log.Warn("sign floor not set: the sign state holds a signature")
			return nil
		}
		return fmt.Errorf("node: sign floor: %w", err)
	}
	n.floor, n.floorState = &f, "set"
	return nil
}

// mode is the node's mode as NODE_START and wbft_nodeInfo report it.
func (n *Node) mode() string {
	if n.cfg.Standalone {
		return "standalone"
	}
	return "embedded"
}

// improvements lists the enabled improvements with their source: the core's
// restart-safety rules and explicit node options, checked parent-chain lookup,
// effective proposer policy and integer thresholds, and the execution layer's.
func (n *Node) improvements() []rpc.Improvement {
	out := []rpc.Improvement{}
	if n.cfg.RoundChangeRetry != nil {
		out = append(out, rpc.Improvement{Name: "round_change_retry", Source: "node"})
	}
	for _, name := range n.coreImprovements.Names() {
		i, _ := consensus.ParseImprovement(name)
		source := "node"
		if consensus.NodeDefaults.Has(i) {
			source = "profile"
		}
		out = append(out, rpc.Improvement{Name: name, Source: source})
	}
	out = append(out, rpc.Improvement{Name: "parent_epoch_lookup", Source: "profile"})
	out = append(out, rpc.Improvement{Name: "integer_quorum", Source: "profile"})
	out = append(out, rpc.Improvement{Name: "checked_proposer_policy", Source: "profile"})
	n.mu.Lock()
	app := n.info.AppImprovements
	cfg := n.chainCfg
	n.mu.Unlock()
	if cfg != nil {
		if head := n.d.App.Head(); head != nil {
			names := make([]string, 0)
			at := head.Number.AddUint64(1)
			for name := range cfg.RuleActivations() { //wbft:unordered sorted below
				if cfg.Rules(name, at) {
					names = append(names, string(name))
				}
			}
			sort.Strings(names)
			for _, name := range names {
				out = append(out, rpc.Improvement{Name: name, Source: "chain"})
			}
		}
	}
	for _, name := range app {
		out = append(out, rpc.Improvement{Name: name, Source: "app"})
	}
	return out
}

// behindHeights names the heights of a refused handshake. signed is the
// highest signed height or the sign floor.
func behindHeights(head types.Height, lastEnd, signed *types.Height) string {
	out := fmt.Sprintf("the head is %v", head)
	if lastEnd != nil {
		out += fmt.Sprintf(", the log ended height %v", *lastEnd)
	}
	if signed != nil {
		out += fmt.Sprintf(", the sign state reaches height %v", *signed)
	}
	return out
}

func (n *Node) startFields(act runner.HandshakeAction, recov wal.Recovery, appBehind map[string]any) map[string]any {
	f := map[string]any{"impl": "wbft", "mode": n.mode(), "handshake": handshakeName(act), "improvements": n.improvements(),
		"log_profile":  logcat.ProfileID(),
		"wal_recovery": map[string]any{"records": recov.Records, "torn_bytes": recov.TornBytes, "corrupted": len(recov.Corrupted)}}
	if appBehind != nil {
		f["app_behind"] = appBehind
	}
	f["sign_floor"] = nil
	if n.floor != nil {
		f["sign_floor"] = map[string]any{"height": n.floor.String(), "status": n.floorState}
	}
	f["validator"] = n.signer != nil
	if n.cfg.CachePolicy != nil {
		f["transport_cache"] = map[string]any{"profile": transport.CachePolicyProfile, "limits": *n.cfg.CachePolicy, "active": n.signer != nil}
	}
	if n.cfg.ReceiveFailureCache != nil {
		f["receive_failure_cache"] = map[string]any{"profile": transport.ReceiveFailureProfile, "entries": n.cfg.ReceiveFailureCache.Entries, "active": n.signer != nil}
	}
	if n.chainCfg != nil {
		f["rules_digest"] = n.chainCfg.RulesDigest()
		f["rule_activations"] = n.chainCfg.RuleActivations()
	}
	return f
}

func handshakeName(a runner.HandshakeAction) string {
	switch a {
	case runner.StartNormal:
		return "start"
	case runner.Refinalize:
		return "refinalize"
	case runner.StartAfterRollback:
		return "start_after_rollback"
	}
	return "refuse"
}

// Stop stops the core, waits for a FinalizeBlock in progress and closes the
// logs. Notifications after Stop are dropped.
func (n *Node) Stop() error {
	n.ctl.Lock()
	defer n.ctl.Unlock()
	if !n.running() {
		return nil
	}
	return n.close("operator")
}

// close ends a started node; n.ctl is held. A nonempty stopReason records
// a terminal node boundary after its consensus workers, WAL and journal stop.
func (n *Node) close(stopReason string) error {
	finishRuntime := n.ObserveRuntimeCall(journal.RuntimeNodeStop)
	n.mu.Lock()
	n.state = stopped
	r := n.r
	n.mu.Unlock()
	var errs []error
	close(n.done)
	if r != nil {
		errs = append(errs, r.Close())
	}
	n.wg.Wait()
	// The sync loop has ended, so nothing arms the stall timer again.
	n.syncMu.Lock()
	n.endResyncPause()
	n.syncMu.Unlock()
	if n.pool != nil {
		n.pool.Stop()
	}
	n.cancel()
	if n.wal != nil {
		errs = append(errs, n.wal.Close())
		if n.diagnostic != nil && n.d.Diagnostics.WALReadOnStop {
			// Consensus workers have returned and the original WAL Close completed.
			// This extra, explicitly requested read is observation only: its result
			// never changes the original close error or any future restore input.
			_, _, source, _ := n.wal.ReadAllObserved(n.diagnostic.CaptureRun(), n.d.Diagnostics.WALRead)
			n.diagnostic.ObserveWALRead(journal.WALReadRec{Source: source, Mono: uint64(n.clock.Mono()), WallNs: uint64(n.clock.Now().UnixNano())})
		}
	}
	// The core has stopped: no record follows.
	if o, ok := n.d.Transport.(transport.Observed); ok && n.journal != nil {
		o.SetFrameObserver(nil)
	}
	if n.journal != nil {
		errs = append(errs, n.journal.Close())
	}
	if stopReason != "" && n.ev != nil {
		err := n.ev.Finish(event.Record{Kind: event.NodeStop, Fields: map[string]any{"reason": stopReason}}, func() event.Stamp {
			return event.Stamp{Wall: n.clock.Now(), Mono: n.clock.Mono()}
		})
		if err != nil {
			n.log.Warn("terminal event write failed", "err", err)
		}
	}
	if n.part != nil {
		n.part.Close()
	}
	// The queued event records are written before Stop returns: the
	// application may close the event file then.
	if n.evq != nil && !n.evq.Close(eventsCloseWait) {
		n.log.Warn("the event file did not take the queued event records in time; they may be lost", "wait", eventsCloseWait)
	}
	err := errors.Join(errs...)
	finishRuntime(err)
	return err
}

// flushEvents waits until the event records emitted so far are written to
// the event file and the recent records.
func (n *Node) flushEvents() {
	n.mu.Lock()
	q := n.evq
	n.mu.Unlock()
	if q != nil {
		q.flush()
	}
}

// participation returns the participation recorder, or nil.
func (n *Node) participation() *participation.Recorder {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.part
}

// running reports whether the node is started and not stopped.
func (n *Node) running() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.state == started
}

func (n *Node) emit(r event.Record) {
	n.mu.Lock()
	ev := n.ev
	n.mu.Unlock()
	if ev == nil {
		return
	}
	if err := ev.Write(r, event.Stamp{Wall: n.clock.Now(), Mono: n.clock.Mono()}); err != nil {
		n.log.Warn("event write failed", "err", err)
	}
}

// AppEvents returns the channel through which application modules put
// their records into the node's event stream (event.AppEmitter). Records
// emitted before Start, or when the node writes no events, are dropped.
func (n *Node) AppEvents() event.AppEmitter { return appEmitter{n} }

type appEmitter struct{ n *Node }

func (e appEmitter) Emit(kind event.Kind, fields map[string]any) {
	n := e.n
	if event.IsNodeKind(kind) {
		n.log.Warn("application event refused: the kind is the node's", "kind", string(kind))
		return
	}
	n.mu.Lock()
	ev := n.ev
	n.mu.Unlock()
	if ev == nil {
		return
	}
	r := event.Record{Kind: kind, Src: event.AppSrc, Fields: fields}
	if err := ev.Write(r, event.Stamp{Wall: n.clock.Now(), Mono: n.clock.Mono()}); err != nil {
		n.log.Warn("application event write failed", "kind", string(kind), "err", err)
	}
}

// peerLoop tells the core about reconnected peers.
func (n *Node) peerLoop(pe <-chan transport.PeerEvent) {
	defer n.wg.Done()
	for {
		select {
		case <-n.done:
			return
		case e, ok := <-pe:
			if !ok {
				return
			}
			if e.Attached {
				n.r.PeerConnected(e.Addr)
			}
		}
	}
}

// synchronising reports whether the application is synchronising.
func (n *Node) synchronising() bool {
	n.syncMu.Lock()
	defer n.syncMu.Unlock()
	return n.syncLatest != nil && n.syncLatest.Syncing
}

// syncLoop stops the core while the application synchronises and starts
// it again afterwards. After the first synchronisation of the process that
// completed, the core keeps running (SNET-SYNC-030).
func (n *Node) syncLoop() {
	defer n.wg.Done()
	for {
		select {
		case <-n.done:
			return
		case <-n.syncWake:
			n.handleSync()
		case <-n.resyncWake:
			n.handleResyncStall()
		}
	}
}

// evidenceSink stores the EVIDENCE records of the core (wbft_evidence) and
// passes every record on to the event stream, if any.
type evidenceSink struct {
	store *evidence.Store
	next  runner.EventSink
	log   *slog.Logger
}

func (s *evidenceSink) Write(r event.Record, at event.Stamp) error {
	if r.Kind == event.Evidence && r.View != nil {
		str := func(k string) string { v, _ := r.Fields[k].(string); return v }
		code, _ := r.Fields["code"].(uint64)
		if err := s.store.Add(evidence.Record{Height: r.View.Seq, Round: r.View.Round, Code: code, Kind: str("evidence_kind"),
			Source: str("source"), DigestA: str("digest_a"), DigestB: str("digest_b"), SigA: str("sig_a"), SigB: str("sig_b"),
			Time: at.Wall}); err != nil {
			s.log.Warn("evidence store write failed", "err", err)
		}
	}
	if s.next == nil {
		return nil
	}
	return s.next.Write(r, at)
}

// fsyncBuckets are the buckets of wbft_wal_fsync_seconds, from 100µs.
var fsyncBuckets = []float64{0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 1}

// walSynced records one fsync of the write-ahead log (wal.Options.Synced).
func (n *Node) walSynced(method string, d time.Duration) {
	n.walFsync.Observe(d.Seconds(), method)
}

// registerStateMetrics registers the metrics read from the node's parts
// when the registry is gathered (observe.md 5.1): the pool sizes and the
// bytes waiting in the receive queues.
func (n *Node) registerStateMetrics() {
	n.metrics.GaugeFunc("wbft_mempool_txs", "Pooled transactions by list.", []string{"list"}, func() []metrics.Value {
		s, ok := n.poolSizes()
		if !ok {
			return nil
		}
		return []metrics.Value{{Labels: []string{"executable"}, V: float64(s.ExecTxs)}, {Labels: []string{"queued"}, V: float64(s.QueuedTxs)}}
	})
	n.metrics.GaugeFunc("wbft_mempool_bytes", "Bytes of pooled transactions by list.", []string{"list"}, func() []metrics.Value {
		s, ok := n.poolSizes()
		if !ok {
			return nil
		}
		return []metrics.Value{{Labels: []string{"executable"}, V: float64(s.ExecBytes)}, {Labels: []string{"queued"}, V: float64(s.QueuedBytes)}}
	})
	n.metrics.GaugeFunc("wbft_backlog_messages", "Messages the core keeps for a later view, of all sources.", nil, func() []metrics.Value {
		r := n.Runner()
		if r == nil {
			return nil
		}
		return []metrics.Value{{V: float64(r.Snapshot().Backlog)}}
	})
	n.metrics.GaugeFunc("wbft_peer_inbound_queue_bytes", "Payload bytes waiting in the receive queues of all peers.", nil, func() []metrics.Value {
		r := n.Runner()
		if r == nil {
			return nil
		}
		return []metrics.Value{{V: float64(r.InboundBytes())}}
	})
}

func (n *Node) poolSizes() (mempool.PoolSizes, bool) {
	n.mu.Lock()
	p := n.pool
	n.mu.Unlock()
	if p == nil {
		return mempool.PoolSizes{}, false
	}
	return p.Sizes(), true
}
