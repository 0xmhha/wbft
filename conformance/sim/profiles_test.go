package sim

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0xmhha/wbft/consensus"
)

// The three lists below name every optional behaviour of the core once.
// TestProfileOptions fails for a behaviour that none of them names, so a new
// one cannot stay out of the profiles unnoticed.

// improvedOptions are the behaviours of the improved profile. When a seed
// fails with them, repeat it with the first two groups only, and then with
// halves of the list, to find the behaviour that makes it fail.
var improvedOptions = []consensus.Improvement{
	// The node defaults.
	consensus.OneRound0Proposal,
	consensus.BadBlockReleaseMark,

	// Changes that let a node leave a stalled height or round.
	consensus.WatchCommittedImport,
	consensus.ResetHeightState,
	consensus.AdvanceOnCommitHeaderFailure,
	consensus.FollowHigherRoundChanges,
	consensus.CapInitialRoundTimeout,
	consensus.UseFutureTimeAllowance,
	consensus.LimitFutureProposalWait,
	consensus.ResumeRoundProposals,

	// Local corrections.
	consensus.ScanReadyBacklog,
	consensus.CancelStaleRetries,
	consensus.BindPriorHead,
	consensus.BindPreparedCertificate,
	consensus.DropUnboundExtraSeals,
	consensus.RefreshRoundCertificates,
	consensus.ClearCurrentExtraSeals,
	consensus.ValidateRoundProposals,
	consensus.VerifyMergedPrevSeals,
	consensus.CheckEpochInfoPresence,
	consensus.KeepStoppedPeers,
	consensus.DisconnectInvalidSigners,
	consensus.DeferValidatorStart,
}

// unsimulatedOptions belong to the improved profile too, but the simulator
// has no code that reads them. The profile runs without them.
var unsimulatedOptions = map[consensus.Improvement]string{
	consensus.PrevSealByParentHash: "the simulated application does not pass it to the proposal header",
	consensus.Allow32ByteVanity:    "the simulated application sets no vanity",
	consensus.PauseOnResync:        "the simulator has no synchronisation",
}

// excludedOptions are not part of the improved profile.
var excludedOptions = map[consensus.Improvement]string{
	consensus.AdvanceOnCommitFailure:       "known liveness boundary, see TestAdvanceOnCommitFailureLockSplitBoundary",
	consensus.RequireInitialRoundBudget:    "checks the configuration before the start only",
	consensus.PreserveRoundDeadline:        "not recommended for the profile",
	consensus.BindFreshProposalAuthor:      "not recommended for the profile",
	consensus.DropLegacyInbound:            "not recommended for the profile",
	consensus.RequireLowSMessages:          "accepts fewer messages than the reference",
	consensus.RequireCanonicalRoundChanges: "accepts fewer messages than the reference",
	consensus.IgnoreLocalBadBlocks:         "not recommended for the profile",
	consensus.LimitFirstSyncStop:           "not recommended for the profile",
}

// otherSettings are recommended settings without a name in the option set.
// No profile sets them.
var otherSettings = map[string]string{
	"RoundChangeRetry": "the simulated transport does not enable it",
	"NextHeight":       "no recommended limits exist",
}

// withoutEffect are the behaviours of the improved profile that changed no run
// when they were measured: the scenarios of the profiles with four seeds each,
// one behaviour enabled at a time, compared with the default node by events,
// chain, decided rounds and simulated time. A passed profile only shows that
// these do no harm in the scenarios, not that they work. Measure again and
// change withoutEffectMeasured when the scenarios or the behaviours change.
var withoutEffect = []consensus.Improvement{
	consensus.ResetHeightState,
	consensus.FollowHigherRoundChanges,
	consensus.ResumeRoundProposals,
	consensus.ValidateRoundProposals,
	consensus.CapInitialRoundTimeout,
	consensus.UseFutureTimeAllowance,
	consensus.LimitFutureProposalWait,
	consensus.KeepStoppedPeers,
	consensus.VerifyMergedPrevSeals,
	consensus.CheckEpochInfoPresence,
	consensus.AdvanceOnCommitHeaderFailure,
	consensus.DisconnectInvalidSigners,
}

const withoutEffectMeasured = "2026-12-25 at commit 35f8441"

// enabledWithoutEffect names withoutEffect for the summary of a run.
func enabledWithoutEffect() string {
	var names []string
	for _, i := range withoutEffect {
		names = append(names, i.String())
	}
	return fmt.Sprintf("enabled, no effect observed in 40 runs (%s, each option alone): %s", withoutEffectMeasured, strings.Join(names, ", "))
}

// notCovered names every option and setting that no profile runs, so that the
// result of a run is not taken as a result about them.
func notCovered() string {
	var names []string
	for _, list := range []map[consensus.Improvement]string{unsimulatedOptions, excludedOptions} {
		for i, why := range list {
			names = append(names, fmt.Sprintf("%s (%s)", i, why))
		}
	}
	for name, why := range otherSettings {
		names = append(names, fmt.Sprintf("%s (%s)", name, why))
	}
	slices.Sort(names)
	return strings.Join(names, ", ")
}

// adversaryTemplates are the scenarios of the bundle with a faulty validator.
// Only TestBundle runs them, with the default node.
var adversaryTemplates = []string{"double_signer", "invalid_flood", "valid_flood", "inbound_overflow"}

// A profile gives every node of a scenario its options.
type profile struct {
	name string
	// improved reports for each of n nodes whether it runs the improved set;
	// the others run the node defaults.
	improved func(seed int64, n int) []bool
}

var profiles = []profile{
	{"node_defaults", func(_ int64, n int) []bool { return make([]bool, n) }},
	{"improved", func(_ int64, n int) []bool { return slices.Repeat([]bool{true}, n) }},
	{"mixed", mixedNodes},
}

// mixedNodes chooses half of the nodes with the seed, for an odd number one
// more or one less than the rest. Neither part has a quorum alone when all
// nodes are validators, so every decision needs votes of both.
func mixedNodes(seed int64, n int) []bool {
	r := seedRand(seed, 100)
	k := n / 2
	if n%2 == 1 {
		k += r.IntN(2)
	}
	improved := make([]bool, n)
	for _, i := range r.Perm(n)[:k] {
		improved[i] = true
	}
	return improved
}

func improvedSet() consensus.ImprovementSet {
	set := consensus.NodeDefaults
	for _, i := range improvedOptions {
		set = set.With(i)
	}
	return set
}

// apply sets the options of every node and keeps the other settings that the
// scenario gives its nodes.
func (p profile) apply(sc *Scenario) {
	improved := p.improved(sc.Seed, len(sc.Validators))
	for i := range sc.Validators {
		if i == len(sc.Nodes) {
			sc.Nodes = append(sc.Nodes, DefaultNode())
		}
		sc.Nodes[i].Options.Improvements = consensus.NodeDefaults
		if improved[i] {
			sc.Nodes[i].Options.Improvements, sc.Nodes[i].Profile = improvedSet(), "improved"
		}
	}
}

// seedCounts counts what became of the seeds of a scenario. Only pass is a
// result that supports the profile: the simulator refused an unsupported seed
// and a skipped one did not run.
type seedCounts struct{ pass, skip, unsupported, fail int }

func (c *seedCounts) add(o seedCounts) {
	c.pass += o.pass
	c.skip += o.skip
	c.unsupported += o.unsupported
	c.fail += o.fail
}

func (c seedCounts) String() string {
	return fmt.Sprintf("pass %d, skip %d, unsupported %d, fail %d", c.pass, c.skip, c.unsupported, c.fail)
}

// maxFailedSeeds ends a scenario; its other seeds count as skipped.
const maxFailedSeeds = 10

// firstSeed is the first seed of a run: WBFT_SIM_FIRST_SEED, or 0.
func firstSeed(t *testing.T) int64 {
	v := os.Getenv("WBFT_SIM_FIRST_SEED")
	if v == "" {
		return 0
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// run runs the seeds [first, first+n) of a scenario in parallel and reports
// each failed or unsupported seed with the command that repeats it.
func (p profile) run(t *testing.T, tpl Template, first int64, n int) (c seedCounts, st runStat) {
	keys := testValidators(t, 7)
	var mu sync.Mutex
	var wg sync.WaitGroup
	next := first
	for range runtime.GOMAXPROCS(0) {
		wg.Go(func() {
			for {
				mu.Lock()
				seed := next
				next++
				stop := seed >= first+int64(n) || c.fail >= maxFailedSeeds
				mu.Unlock()
				if stop {
					return
				}
				start := time.Now()
				sc := tpl.Make(seed, keys)
				p.apply(&sc)
				res, err := Run(context.Background(), sc, Output{})
				d := time.Since(start)
				repeat := fmt.Sprintf("repeat with WBFT_SIM_FIRST_SEED=%d WBFT_SIM_SEEDS=1 go test -count=1 -run '^TestProfiles$/^%s$/^%s$' -v ./conformance/sim/", seed, p.name, tpl.Name)
				mu.Lock()
				st.wall += d
				switch {
				case errors.Is(err, ErrScenario):
					c.unsupported++
					t.Errorf("unsupported: profile %s, scenario %s, seed %d: %v; %s", p.name, tpl.Name, seed, err, repeat)
				case err != nil:
					c.fail++
					t.Errorf("fail: profile %s, scenario %s, seed %d: %v; %s", p.name, tpl.Name, seed, err, repeat)
				case len(res.Violations) > 0:
					c.fail++
					t.Errorf("fail: profile %s, scenario %s, seed %d: %d violations, first %s (heads %v); %s", p.name, tpl.Name, seed, len(res.Violations), res.Violations[0], res.Heads, repeat)
				default:
					c.pass++
					st.crashes += res.Crashes
					for _, r := range res.Replays {
						if r.Replayed {
							st.replays++
						}
					}
					for _, r := range res.Rounds {
						st.maxRound = max(st.maxRound, r)
					}
				}
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	c.skip = n - c.pass - c.unsupported - c.fail
	return c, st
}

// TestProfiles runs the scenarios without a faulty validator with every
// profile and checks what TestBundle checks. WBFT_SIM_SEEDS sets the number
// of seeds of a scenario and WBFT_SIM_FIRST_SEED the first one, so a long run
// can be split. It passes only when every seed of every profile passed. The
// node defaults have no run of their own while they equal the default node,
// which TestBundle runs.
//
// The profile enables its options; it does not show that each scenario
// reaches the code of each option.
func TestProfiles(t *testing.T) {
	if testing.Short() {
		// The race-enabled short run of this package is near its time limit;
		// the simulation job runs this test without -short.
		t.Skip("simulation runs without -short")
	}
	first, n := firstSeed(t), seedCount(t, 4)
	var summary []string
	for _, p := range profiles {
		result := "not run"
		t.Run(p.name, func(t *testing.T) {
			if p.name == "node_defaults" && consensus.NodeDefaults == DefaultNode().Options.Improvements {
				result = "not run, they equal the default node of TestBundle"
				t.Skip(result)
			}
			var total seedCounts
			for _, tpl := range Bundle() {
				if slices.Contains(adversaryTemplates, tpl.Name) {
					continue
				}
				t.Run(tpl.Name, func(t *testing.T) {
					start := time.Now()
					c, st := p.run(t, tpl, first, n)
					total.add(c)
					t.Logf("profile %s, scenario %s, seeds %d to %d: %s; crashes %d, replays %d, max round %d; %s (all runs %s)",
						p.name, tpl.Name, first, first+int64(n)-1, c, st.crashes, st.replays, st.maxRound,
						time.Since(start).Round(time.Millisecond), st.wall.Round(time.Millisecond))
					if c.pass != n {
						t.Errorf("only %d of %d seeds passed", c.pass, n)
					}
				})
			}
			result = total.String()
		})
		summary = append(summary, p.name+": "+result)
	}
	t.Logf("summary, seeds %d to %d of each scenario:\n%s\noptions of improved: %s\n%s\nnot covered: %s\nscenarios not covered: %s",
		first, first+int64(n)-1, strings.Join(summary, "\n"), strings.Join(improvedSet().Names(), ", "), enabledWithoutEffect(), notCovered(), strings.Join(adversaryTemplates, ", "))
	if t.Failed() {
		t.Log("to find the behaviour behind a failed seed, repeat it with the first two groups of improvedOptions, then with halves of the list")
	}
}

// TestProfileOptions checks that the lists name every optional behaviour of
// this build once, and that the scenarios left to TestBundle are the ones
// with a faulty validator.
func TestProfileOptions(t *testing.T) {
	named := map[consensus.Improvement]int{}
	for _, i := range improvedOptions {
		named[i]++
	}
	for _, list := range []map[consensus.Improvement]string{unsimulatedOptions, excludedOptions} {
		for i, why := range list {
			named[i]++
			if why == "" {
				t.Errorf("%s has no reason", i)
			}
		}
	}
	for _, name := range consensus.KnownImprovements().Names() {
		i, _ := consensus.ParseImprovement(name)
		if named[i] != 1 {
			t.Errorf("%s is named %d times: name a new behaviour in improvedOptions, unsimulatedOptions or excludedOptions", name, named[i])
		}
		delete(named, i)
	}
	for i := range named {
		t.Errorf("%s is not a behaviour of this build", i)
	}
	for i := range excludedOptions {
		if improvedSet().Has(i) {
			t.Errorf("%s is excluded but in the improved set or a node default", i)
		}
	}

	for k, i := range withoutEffect {
		if !slices.Contains(improvedOptions, i) || slices.Contains(withoutEffect[:k], i) {
			t.Errorf("%s in withoutEffect is not an improved option or is there twice", i)
		}
	}

	var faulty []string
	for _, tpl := range Bundle() {
		if sc := tpl.Make(0, testValidators(t, 7)); len(sc.Adversaries) > 0 {
			faulty = append(faulty, tpl.Name)
		}
	}
	if !slices.Equal(faulty, adversaryTemplates) {
		t.Errorf("scenarios with a faulty validator: %v, want %v", faulty, adversaryTemplates)
	}
}

// TestMixedNodes checks the shares of the mixed profile: each part stays
// below a quorum of two thirds, and every node is in both parts for some seed.
func TestMixedNodes(t *testing.T) {
	for n := 4; n <= 7; n++ {
		in, out := make([]int, n), make([]int, n)
		for seed := int64(0); seed < 100; seed++ {
			k := 0
			for i, improved := range mixedNodes(seed, n) {
				if improved {
					in[i]++
					k++
				} else {
					out[i]++
				}
			}
			if 3*k >= 2*n || 3*(n-k) >= 2*n {
				t.Errorf("seed %d: %d of %d nodes are improved", seed, k, n)
			}
		}
		if slices.Contains(in, 0) || slices.Contains(out, 0) {
			t.Errorf("%d nodes: a node is always in the same part (%v, %v)", n, in, out)
		}
	}
}
