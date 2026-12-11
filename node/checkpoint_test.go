package node

import (
	"context"
	"errors"
	"testing"

	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/internal/fsys"
	"github.com/0xmhha/wbft/types"
)

// A node refuses to start when its stored chain has another block at the
// configured checkpoint's number, and starts when it has that block or no
// block at that number yet. Its header-only verification applies the
// checkpoint.
func TestCheckpointStartAndVerification(t *testing.T) {
	key := testKey(0)
	cj, g := testGenesis(t, key)
	genesis := codec.BlockHash(g.Header)
	for _, c := range []struct {
		cp     types.Checkpoint
		refuse bool
	}{
		{types.Checkpoint{Number: types.HeightFromUint64(0), Hash: genesis}, false},
		{types.Checkpoint{Number: types.HeightFromUint64(1000), Hash: types.Hash{1}}, false},
		{types.Checkpoint{Number: types.HeightFromUint64(0), Hash: types.Hash{1}}, true},
	} {
		a := newTestApp(cj, g)
		cp := c.cp
		n, err := New(Config{DataDir: "/data", Checkpoint: &cp}, Deps{App: a, Authority: a, fs: fsys.NewMem(), key: key})
		if err != nil {
			t.Fatal(err)
		}
		a.cons = n.Consensus()
		err = n.Start(context.Background())
		if c.refuse {
			if !errors.Is(err, ErrStartRefused) {
				t.Fatalf("%+v: %v", c.cp, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%+v: %v", c.cp, err)
		}
		if n.view.env("header_only").Checkpoint == nil {
			t.Fatal("the checkpoint is not applied to header verification")
		}
		stop(t, n)
	}
}
