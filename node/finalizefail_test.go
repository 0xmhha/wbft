package node

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/0xmhha/wbft/app"
	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/types"
)

// finalizeErrApp is an application whose FinalizeBlock returns err and
// whose bad-block record holds the hash bad.
type finalizeErrApp struct {
	app.Application
	err error
	bad types.Hash
}

func (a finalizeErrApp) FinalizeBlock(context.Context, app.FinalizeRequest) (app.FinalizeResponse, error) {
	return app.FinalizeResponse{}, a.err
}

func (a finalizeErrApp) IsBadBlock(h types.Hash) bool { return h == a.bad }

// TestFinalizeImportFailure: an *app.ImportError from FinalizeBlock is
// reported as an import failure of the decided block on the sealed_locally
// path, recorded as bad when the application holds a bad-block record of
// the block, whatever the class of the error. Other errors and success
// report nothing; the error goes back to the runner unchanged.
func TestFinalizeImportFailure(t *testing.T) {
	b := &types.Block{Header: &types.Header{Number: types.HeightFromUint64(7)}}
	hash, another := codec.BlockHash(b.Header), types.Hash{1}
	invalid := &app.ImportError{Step: "H17", Class: "invalid", Err: fmt.Errorf("%w: seals", app.ErrInvalidBlock)}
	temporary := &app.ImportError{Step: "P4", Class: "temporary", Err: fmt.Errorf("%w: state pruned", app.ErrTemporary)}
	for _, c := range []struct {
		name    string
		err     error
		record  types.Hash // the block the application recorded as bad
		reports bool
		bad     bool
	}{
		{"invalid block with a record", fmt.Errorf("finalize: %w", invalid), hash, true, true},
		{"invalid block without a record", invalid, types.Hash{}, true, false},
		{"invalid block with a record of another block", invalid, another, true, false},
		{"temporary failure with a record", temporary, hash, true, true},
		{"temporary failure without a record", temporary, types.Hash{}, true, false},
		{"conflicting block", app.ErrConflictingBlock, hash, false, false},
		{"success", nil, types.Hash{}, false, false},
	} {
		var got []app.ImportFailure
		d := &appDriver{a: finalizeErrApp{err: c.err, bad: c.record}, ctx: context.Background(), failed: func(f app.ImportFailure) { got = append(got, f) }}
		if err := d.FinalizeBlock(b, types.Round{}); !errors.Is(err, c.err) && err != c.err {
			t.Fatalf("%s: error %v, want %v", c.name, err, c.err)
		}
		if (len(got) == 1) != c.reports || len(got) > 1 {
			t.Fatalf("%s: reports %+v", c.name, got)
		}
		if !c.reports {
			continue
		}
		f := got[0]
		if f.Path != app.SealedLocally || f.RecordedBad != c.bad || f.Number.Cmp(b.Header.Number) != 0 || f.Hash != hash || f.Err == nil {
			t.Errorf("%s: failure %+v, want recorded bad %v", c.name, f, c.bad)
		}
	}
}
