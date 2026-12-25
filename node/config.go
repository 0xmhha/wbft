package node

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"strings"
	"time"

	"github.com/0xmhha/wbft/app"
	"github.com/0xmhha/wbft/chain/validator"
	"github.com/0xmhha/wbft/chain/validator/source"
	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/consensus"
	"github.com/0xmhha/wbft/consensus/runner"
	"github.com/0xmhha/wbft/internal/faultpoint"
	"github.com/0xmhha/wbft/internal/fsys"
	"github.com/0xmhha/wbft/mempool"
	"github.com/0xmhha/wbft/observe/logcat"
	"github.com/0xmhha/wbft/p2p/transport"
	"github.com/0xmhha/wbft/types"
)

// Config configures a Node.
type Config struct {
	// ValidatorHistory overrides the finite WAL history of an explicitly
	// selected defer_validator_start improvement. Nil uses its defaults.
	ValidatorHistory *runner.ValidatorHistoryLimits `json:",omitempty"`
	// RoundChangeRetry opts into bounded current-own retry attempts. The
	// maximum is explicit; subsequent restarts require matching WAL options.
	RoundChangeRetry *consensus.RoundChangeRetryOptions `json:",omitempty"`
	Observation      *ObservationConfig                 `json:",omitempty"`
	// CachePolicy enables code-aware accepted-input and actual-write caches.
	// Nil preserves the original policy. The compatible journal profile is
	// not available yet, so this runtime API requires Journal.Disabled.
	CachePolicy *transport.CachePolicyLimits `json:",omitempty"`
	// ReceiveFailureCache separately retains classified failed checks within
	// one published validation context. Nil preserves the original behavior.
	ReceiveFailureCache *ReceiveFailureCacheConfig `json:",omitempty"`
	// DataDir holds the durable state of the node: the write-ahead log in
	// wal/, the sign state in privval/state and the message journal in
	// journal/.
	DataDir string
	// KeyFile is the node key in the go-stablenet nodekey format (64 hex
	// characters). Empty runs a node that never signs: it verifies headers
	// but runs no consensus core.
	KeyFile string
	// BLSKeyFile is a file with the BLS secret key the node seals with, in 64
	// hex characters. Empty derives the key from the node key
	// (WBFT-CRYPTO-020). The key registered for the validator must be the
	// public key of this one, or its seals do not verify. It requires a node
	// key.
	BLSKeyFile string
	// Checkpoint is a block the operator trusts. The node refuses to start
	// when its stored chain has another block at that number, and its
	// header-only verification (import and synchronisation) refuses a header
	// at that number with another hash. Nil checks nothing.
	Checkpoint *types.Checkpoint
	// TakeoverGuard protects a key whose sign record is missing
	// (privval.takeover_guard). When the sign state is empty and the head is
	// above genesis, the node sets the sign floor at head + 1 and signs nothing
	// at that height. Until the state holds a signature that the chain proves
	// to be a new one, the node signs only at the first two heights of its
	// membership and above blocks from after its start (internal/signguard).
	// False signs without that proof and clears a floor that no signature
	// followed.
	TakeoverGuard bool
	// RunID names this run in the event records; empty derives one from the
	// start time.
	RunID string
	// Mempool configures the transaction pool; used when Deps.Admission is
	// set.
	Mempool MempoolConfig
	// Standalone runs the node in standalone mode, where the authority may
	// come from a native module of the application. In the default
	// (embedded) mode the node refuses an authority source marked as native
	// (source.Native): an embedded chain takes its authority from the state
	// it shares with the reference implementation.
	Standalone bool
	// Journal configures the message journal of a validator.
	Journal JournalConfig
	// Participation configures the participation records of the node.
	Participation ParticipationConfig
	// Log is the base log level and the levels of single modules
	// (observe.md 7.1); nil uses LogDefaults. An unknown module name
	// refuses the start.
	Log *logcat.Settings
	// LogUnmapped lists log settings of the application that name no
	// module (wbft-stablenet's --log.vmodule patterns of single files);
	// they are recorded with the settings in force (LOG_CONFIG unmapped).
	LogUnmapped []string
	// ResyncPauseMinGap and ResyncPauseMaxStall configure the improvement
	// pause_on_resync: a synchronisation after the first one that reports a
	// gap of at least ResyncPauseMinGap blocks (zero: 32) stops the core,
	// and the core starts again when the synchronisation has not advanced
	// the head for ResyncPauseMaxStall (zero: 30 s) or ends.
	// ResyncPauseMaxStall is also the limit of limit_first_sync_stop, for
	// the stop before the first successful synchronisation. They are ignored
	// without these improvements.
	ResyncPauseMinGap   uint64
	ResyncPauseMaxStall time.Duration
	// Improvements changes the node default set (consensus.NodeDefaults) of
	// local consensus behaviors: a name enables a behavior, and a name with a
	// leading '-' disables a default one. Empty keeps the defaults. Unknown
	// or repeated names, a name given in both forms, disabling a
	// restart-safety rule and disabling a behavior that is not a default
	// refuse construction.
	Improvements []string
	// NextHeight enables the separate next-sequence receive lane with explicit
	// limits. Nil preserves the original receiver. Its WAL profile requires a
	// compatible binary on every subsequent restart.
	NextHeight *runner.NextHeightLimits
}

// LogDefaults are the log settings of a node whose Config.Log is nil: every
// module at info.
var LogDefaults = logcat.Settings{Base: logcat.LevelInfo}

// JournalConfig configures the message journal (package observe/journal):
// the steps of the consensus core and the outcomes of received messages, in
// DataDir/journal, for analysis and replay. A validator keeps it unless
// Disabled is set (journal.DefaultEnabled); a node without a key runs no
// core and keeps none.
type JournalConfig struct {
	Disabled bool
	// KeepHeights and MaxBytes bound the journal; zero takes the defaults
	// of journal.DefaultOptions (100000 heights, 8 GiB).
	KeepHeights uint64
	MaxBytes    int64
}

// ParticipationConfig configures the participation records (package
// observe/participation, participation.md) in DataDir/participation: who
// proposed, sent and sealed what in each round of a height, served by
// wbft_participation. Every node keeps them unless Disabled is set; a node
// whose core does not run records what the headers tell.
type ParticipationConfig struct {
	Disabled bool
	// KeepHeights is the number of heights kept; zero keeps
	// participation.DefaultKeepHeights (100000).
	KeepHeights uint64
}

// MempoolConfig configures the transaction pool of a node.
type MempoolConfig struct {
	// Ordering names the ordering policy: "fifo" (the default) or one of
	// Deps.Orderings. An unknown name refuses the start.
	Ordering string
	// Limits bound the pool.
	Limits mempool.Config
}

// Deps are the collaborators of a Node.
type Deps struct {
	// Diagnostics forwards original source observations to a caller-owned
	// diagnostic writer. It does not enable functional journal replay.
	Diagnostics *DiagnosticOptions
	// App is the application. Required.
	App app.Application
	// Authority gives the authority snapshot of the head at start-up and
	// the epoch candidates during block execution. Required.
	Authority source.AuthoritySource
	// Transport carries consensus messages; nil runs a node without peers.
	Transport transport.Transport
	// Admission validates transactions for the pool; nil runs no pool.
	Admission mempool.AdmissionHook
	// TxTransport gossips transactions; nil keeps them local.
	TxTransport mempool.TxTransport
	// Orderings are ordering policies besides the built-in "fifo".
	Orderings []mempool.OrderingPolicy
	// Events receives the event records as JSON Lines; nil drops them.
	Events io.Writer
	// Logger is where the node's log lines go; nil discards. Each module
	// logs through it with a module attribute, at the level the log
	// settings give the module, so its handler should accept every level.
	Logger *slog.Logger

	// Test hooks: the file system, the fault handler, the clock and a key
	// given directly instead of KeyFile.
	fs     fsys.FS
	faults faultpoint.Handler
	clock  runner.Clock
	key    []byte
}

// Errors of the node.
var (
	// ErrConfig reports an unusable node configuration.
	ErrConfig = errors.New("node: invalid configuration")
	// ErrStartRefused reports a start-up check that refuses to start.
	ErrStartRefused = errors.New("node: start refused")
)

// resolveImprovements applies the configured names to the default set. A
// name enables its behavior; a name with a leading '-' disables a member of
// the default set other than a restart-safety rule. Each behavior may be
// named once.
func resolveImprovements(names []string, defaults consensus.ImprovementSet) (consensus.ImprovementSet, error) {
	set := defaults
	disabled := map[string]bool{}
	for _, entry := range names {
		name, disable := strings.CutPrefix(entry, "-")
		i, ok := consensus.ParseImprovement(name)
		if !ok {
			return 0, fmt.Errorf("%w: unknown or repeated consensus improvement %q", ErrConfig, entry)
		}
		if was, seen := disabled[name]; seen {
			if was == disable {
				return 0, fmt.Errorf("%w: unknown or repeated consensus improvement %q", ErrConfig, entry)
			}
			return 0, fmt.Errorf("%w: improvement %q is both enabled and disabled", ErrConfig, name)
		}
		disabled[name] = disable
		switch {
		case !disable:
			set = set.With(i)
		case consensus.RestartSafety.Has(i):
			return 0, fmt.Errorf("%w: restart-safety rule %q cannot be disabled", ErrConfig, name)
		case !defaults.Has(i):
			return 0, fmt.Errorf("%w: improvement %q is not enabled by default", ErrConfig, name)
		default:
			set = set.Without(i)
		}
	}
	return set, nil
}

// checkCheckpoint refuses a stored chain that has another block at the
// configured checkpoint's number. A number the chain has not reached is
// accepted: header-only verification checks it when it arrives.
func (n *Node) checkCheckpoint() error {
	cp := n.cfg.Checkpoint
	if cp == nil || !cp.Number.IsUint64() {
		return nil
	}
	h := n.d.App.HeaderByNumber(cp.Number.Big().Uint64())
	if h == nil {
		return nil
	}
	if hash := codec.BlockHash(h); hash != cp.Hash {
		return refuse("the stored chain conflicts with the configured checkpoint: block %s is %x, not %x", cp.Number, hash, cp.Hash)
	}
	return nil
}

func refuse(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrStartRefused, fmt.Sprintf(format, args...))
}

// checkChainConfig runs the start-up checks of the chain configuration that
// do not depend on an improvement.
func checkChainConfig(cfg *types.Config) error {
	if err := cfg.CheckProposerPolicy(); err != nil {
		return refuse("%v", err)
	}
	if err := cfg.CheckTransitions(); err != nil {
		return refuse("%v", err)
	}
	if err := cfg.CheckDurations(); err != nil {
		return refuse("%v", err)
	}
	if err := cfg.Init.Check(); err != nil {
		return refuse("%v", err)
	}
	return checkEpochSchedule(cfg)
}

// checkEpochSchedule validates every configured length and the distances
// between epoch boundaries without changing the schedule or its ordering.
func checkEpochSchedule(cfg *types.Config) error {
	length := cfg.Base().EpochLength
	if length < 2 {
		return refuse("base epoch length %d must be at least 2", length)
	}
	anchor := new(big.Int)
	divisor := new(big.Int).SetUint64(length)
	one := big.NewInt(1)
	for _, transition := range cfg.EpochTransitions() {
		if transition.Length < 2 {
			return refuse("epoch length %d at block %s must be at least 2", transition.Length, transition.Block)
		}
		if transition.Block.Sign() > 0 {
			distance := new(big.Int).Sub(transition.Block, anchor)
			distance.Mod(distance, divisor)
			if transition.Block.Cmp(one) == 0 || distance.Cmp(one) == 0 {
				return refuse("epoch transition at block %s follows an epoch boundary by one block", transition.Block)
			}
		}
		anchor.Set(transition.Block)
		divisor.SetUint64(transition.Length)
	}
	// Genesis is always a boundary, including configurations anchored before it.
	first, err := validator.IsEpochBlock(cfg, types.HeightFromUint64(1))
	if err != nil {
		return refuse("epoch schedule: %v", err)
	}
	if first {
		return refuse("epoch boundary at block 1 follows genesis by one block")
	}
	return nil
}
