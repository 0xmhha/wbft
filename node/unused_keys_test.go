package node

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"github.com/0xmhha/wbft/internal/fsys"
)

// A chain configuration with keys that no node reads starts, with one
// warning that names them; one without such keys starts without it.
func TestStartWarnsUnusedChainConfigKeys(t *testing.T) {
	key := testKey(0)
	cj, g := testGenesis(t, key)
	var cfg map[string]any
	if err := json.Unmarshal(cj, &cfg); err != nil {
		t.Fatal(err)
	}
	cfg["anzeon"].(map[string]any)["wbft"].(map[string]any)["emptyBlockPeriodSeconds"] = 5
	extra, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		raw  []byte
		warn bool
	}{{extra, true}, {cj, false}} {
		a := newTestApp(c.raw, g)
		var logs bytes.Buffer
		n, err := New(Config{DataDir: "/data"}, Deps{App: a, Authority: a, fs: fsys.NewMem(), key: key, Logger: slog.New(slog.NewJSONHandler(&logs, nil))})
		if err != nil {
			t.Fatal(err)
		}
		a.cons = n.Consensus()
		if err := n.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		stop(t, n)
		got := strings.Count(logs.String(), `"keys":"anzeon.wbft.emptyBlockPeriodSeconds"`)
		if c.warn && got != 1 || !c.warn && strings.Contains(logs.String(), "keys that no node reads") {
			t.Fatalf("warning count %d, want warning %v: %s", got, c.warn, logs.String())
		}
	}
}
