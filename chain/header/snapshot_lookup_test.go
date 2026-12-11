package header

import (
	"errors"
	"testing"

	"github.com/0xmhha/wbft/chain/validator/source"
	"github.com/0xmhha/wbft/types"
)

// lookupSnapshots is a snapshot reader that tells a parent state that is
// not kept ((nil, nil)) from a snapshot that cannot be built: its Lookup
// fails on call failAt (counting from 1) and answers from snaps otherwise.
// Get, which the header rules do not call when Lookup is there, never
// finds a snapshot.
type lookupSnapshots struct {
	snaps  staticSnapshots
	failAt int
	calls  int
}

func (s *lookupSnapshots) Get(types.Hash) (*source.AuthoritySnapshot, bool) { return nil, false }

func (s *lookupSnapshots) Lookup(h types.Hash) (*source.AuthoritySnapshot, error) {
	s.calls++
	if s.calls == s.failAt {
		return nil, errors.New("boom")
	}
	return s.snaps[h], nil
}

// TestHeaderOnlySnapshotBuildFailure: in header-only verification a parent
// state that is not kept skips the state steps as before, while a snapshot
// that cannot be built fails the step that looks it up, H15b, epoch_info or
// H21, with ErrSnapshotBuild. A reader without Lookup behaves as before.
func TestHeaderOnlySnapshotBuildFailure(t *testing.T) {
	b, h, _, env := epochProposalBuilder(t, 0)
	sealed := b.seal(h, 0, []int{0, 1, 2})
	held := env.Snapshots.(staticSnapshots)

	env.Snapshots = &lookupSnapshots{snaps: staticSnapshots{}}
	if err := VerifyHeader(env, sealed, nil, headerOnly); err != nil {
		t.Fatalf("parent state not kept: %v", err)
	}
	env.Snapshots = &lookupSnapshots{snaps: held}
	if err := VerifyHeader(env, sealed, nil, headerOnly); err != nil {
		t.Fatalf("parent snapshot found: %v", err)
	}
	for at, step := range []string{"H15b", "epoch_info", "H21"} {
		env.Snapshots = &lookupSnapshots{snaps: held, failAt: at + 1}
		err := VerifyHeader(env, sealed, nil, headerOnly)
		var se *StepError
		if !errors.Is(err, ErrSnapshotBuild) || stepOf(err) != step || !errors.As(err, &se) || step != "epoch_info" && se.Class != "ErrSnapshotBuild" {
			t.Errorf("lookup %d fails: %v (step %s), want ErrSnapshotBuild at %s", at+1, err, stepOf(err), step)
		}
	}
	env.Snapshots = staticSnapshots{}
	if err := VerifyHeader(env, sealed, nil, headerOnly); err != nil {
		t.Fatalf("a reader without Lookup and no snapshot: %v", err)
	}
}
