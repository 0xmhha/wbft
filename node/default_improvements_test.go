package node

import (
	"errors"
	"strings"
	"testing"

	"github.com/0xmhha/wbft/consensus"
)

// TestImprovementDisableSyntax checks the errors for names with a leading
// '-', which disable a behavior of the node default set.
func TestImprovementDisableSyntax(t *testing.T) {
	key := testKey(0)
	raw, genesis := testGenesis(t, key)
	for _, c := range []struct {
		names []string
		want  string
	}{
		{[]string{"-commit_watchdog"}, `improvement "commit_watchdog" is not enabled by default`},
		{[]string{"-one_round0_proposal"}, `restart-safety rule "one_round0_proposal" cannot be disabled`},
		{[]string{"-bad_block_release_mark"}, `restart-safety rule "bad_block_release_mark" cannot be disabled`},
		{[]string{"commit_watchdog", "-commit_watchdog"}, `improvement "commit_watchdog" is both enabled and disabled`},
		{[]string{"-unknown"}, `unknown or repeated consensus improvement "-unknown"`},
		{[]string{"-"}, `unknown or repeated consensus improvement "-"`},
	} {
		a := newTestApp(raw, genesis)
		_, err := New(Config{DataDir: "/data", Improvements: c.names}, Deps{App: a, Authority: a})
		if !errors.Is(err, ErrConfig) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: got %v, want an ErrConfig with %q", c.names, err, c.want)
		}
	}
}

// TestResolveImprovementsDisablesDefaults checks that a '-' name removes a
// behavior of the default set, with a default set larger than the
// restart-safety rules, and that an empty list keeps the defaults.
func TestResolveImprovementsDisablesDefaults(t *testing.T) {
	defaults := consensus.RestartSafety.With(consensus.WatchCommittedImport)
	got, err := resolveImprovements([]string{"-commit_watchdog", "keep_stopped_peers"}, defaults)
	if err != nil || got != consensus.RestartSafety.With(consensus.KeepStoppedPeers) {
		t.Fatalf("got %v %v", got.Names(), err)
	}
	if got, err = resolveImprovements(nil, defaults); err != nil || got != defaults {
		t.Fatalf("empty list: got %v %v", got.Names(), err)
	}
	for _, c := range []struct {
		names []string
		want  string
	}{
		{[]string{"-one_round0_proposal"}, `restart-safety rule "one_round0_proposal" cannot be disabled`},
		{[]string{"-keep_stopped_peers"}, `improvement "keep_stopped_peers" is not enabled by default`},
		{[]string{"-commit_watchdog", "commit_watchdog"}, `improvement "commit_watchdog" is both enabled and disabled`},
		{[]string{"-commit_watchdog", "-commit_watchdog"}, `unknown or repeated consensus improvement "-commit_watchdog"`},
	} {
		if _, err = resolveImprovements(c.names, defaults); !errors.Is(err, ErrConfig) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: got %v, want an ErrConfig with %q", c.names, err, c.want)
		}
	}

	key := testKey(0)
	raw, genesis := testGenesis(t, key)
	a := newTestApp(raw, genesis)
	n, err := New(Config{DataDir: "/data"}, Deps{App: a, Authority: a})
	if err != nil {
		t.Fatal(err)
	}
	if n.coreImprovements != consensus.NodeDefaults {
		t.Fatalf("a node without names runs %v, want the node defaults %v", n.coreImprovements.Names(), consensus.NodeDefaults.Names())
	}
}
