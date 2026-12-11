package node

import (
	"bytes"
	"errors"
	"log/slog"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/0xmhha/wbft/chain/header"
	"github.com/0xmhha/wbft/chain/validator/source"
	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/observe/metrics"
	"github.com/0xmhha/wbft/types"
)

// TestOversizedProposalExtraCounted checks that a proposal whose header
// extra exceeds 100 KiB is counted by verification path and logged once per
// height, that a proposal with a smaller extra is not, and that the
// verification result is the one the header rules give without the count.
func TestOversizedProposalExtraCounted(t *testing.T) {
	key := testKey(0)
	cj, g := testGenesis(t, key)
	cfg, err := types.ParseChainConfig(cj)
	if err != nil {
		t.Fatal(err)
	}
	a := newTestApp(cj, g)
	reg := metrics.NewRegistry()
	var logs bytes.Buffer
	c := &chainView{a: a, cfg: cfg, snaps: source.NewCache(4), now: time.Now, log: slog.New(slog.NewJSONHandler(&logs, nil)),
		oversized: reg.Counter("wbft_oversized_proposal_extras_total", "", "path"), oversizedLog: &heightLog{}}
	block := func(vanity int) *types.Block {
		h := &types.Header{ParentHash: codec.BlockHash(g.Header), UncleHash: types.EmptyUncleHash, Difficulty: big.NewInt(1),
			Number: types.HeightFromUint64(1), GasLimit: g.Header.GasLimit, Time: g.Header.Time + 1, BaseFee: big.NewInt(1)}
		if err := codec.SetExtra(h, &types.WBFTExtra{VanityData: make([]byte, vanity), GasTip: big.NewInt(1)}); err != nil {
			t.Fatal(err)
		}
		return &types.Block{Header: h, Body: types.BodyRaw{{0xc0}, {0xc0}}}
	}
	count := func(path string) float64 {
		for _, f := range reg.Gather() {
			for _, s := range f.Samples {
				if s.Labels["path"] == path {
					return s.Value
				}
			}
		}
		return 0
	}

	small, large := block(32), block(101<<10)
	if len(large.Header.Extra) <= 100<<10 || len(small.Header.Extra) > 100<<10 {
		t.Fatalf("extra sizes %d %d", len(small.Header.Extra), len(large.Header.Extra))
	}
	if _, err := c.ValidateProposal(small); count("preprepare") != 0 || logs.Len() != 0 {
		t.Fatalf("a small extra counted or logged (%v): %s", err, logs.String())
	}
	_, want := header.VerifyProposal(c.env("preprepare"), large)
	if want == nil {
		t.Fatal("the test proposal verified")
	}
	for range 2 {
		if _, err := c.ValidateProposal(large); err == nil || !errors.Is(err, want) && err.Error() != want.Error() {
			t.Fatalf("verification result changed: %v, want %v", err, want)
		}
	}
	_, _ = c.ValidateRoundProposal(large)
	if count("preprepare") != 2 || count("local_reproposal") != 1 {
		t.Fatalf("counts %v %v", count("preprepare"), count("local_reproposal"))
	}
	if out := logs.String(); strings.Count(out, `"level":"WARN"`) != 1 || !strings.Contains(out, `"number":"1"`) || !strings.Contains(out, `"path":"preprepare"`) {
		t.Fatalf("an oversized extra not logged once for its height: %s", out)
	}
}
