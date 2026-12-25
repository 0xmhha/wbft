package sim

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/0xmhha/wbft/chain/header"
	"github.com/0xmhha/wbft/observe/rejection"
	"github.com/0xmhha/wbft/types"
)

// A node that refuses a proposal, crashes, and refuses another one after its
// restart keeps the records of both runs, as the store of a real node does.
func TestRejectionsOverRestart(t *testing.T) {
	if testing.Short() {
		// The race-enabled short run of this package is near its time limit;
		// the simulation job runs this test without -short.
		t.Skip("simulation runs without -short")
	}
	vs := addressedValidators(t, 4)
	// The node proposes the block that is decided at height 4.
	i, crash := 1, 1500*time.Millisecond
	node := vs[i].address
	sc := Scenario{Name: "rejections", Seed: 1, Validators: vs, Until: Stop{Height: 5, Duration: 2 * time.Minute},
		App: AppModel{BadProposals: []BadProposal{{Height: 2, Proposer: round0Proposer(t, vs, 2)}}},
		Schedule: []NodeEvent{{At: crash, Node: node, Action: ActionCrash},
			{At: crash + 100*time.Millisecond, Node: node, Action: ActionRestart}}}
	for j, v := range vs {
		if j != i {
			sc.App.BadProposals = append(sc.App.BadProposals, BadProposal{Height: 4, Proposer: v.address})
		}
	}
	dir := t.TempDir()
	res, err := Run(context.Background(), sc, Output{RejectionsDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Violations) != 0 || res.Crashes != 1 {
		t.Fatalf("violations %v, %d crashes", res.Violations, res.Crashes)
	}
	var before, after int
	for _, r := range readRejections(t, dir, node) {
		want := "4 preprepare P4 PartB"
		if r.Time.Before(Epoch.Add(crash)) {
			before++
			want = "2 preprepare P4 PartB"
		} else {
			after++
		}
		if rejectionForm(r) != want || !strings.HasPrefix(r.Hash, "0x") || len(r.Hash) != 66 {
			t.Errorf("rejection %+v, want %s", r, want)
		}
	}
	if before != 1 || after == 0 {
		t.Fatalf("%d records before the crash and %d after it, want 1 and some", before, after)
	}
}

// The record of a failed import names the step and the class that an
// application reports: a failure of the node itself is temporary.
func TestRejectionOfFailedImport(t *testing.T) {
	if testing.Short() {
		// The race-enabled short run of this package is near its time limit;
		// the simulation job runs this test without -short.
		t.Skip("simulation runs without -short")
	}
	vs := addressedValidators(t, 4)
	p := round0Proposer(t, vs, 2)
	for _, tt := range []struct {
		name            string
		app             AppModel
		proposer, other string
	}{
		{"invalid block", AppModel{FailedImports: []FailedImport{{Height: 2, Proposer: p}}},
			"2 sealed_locally import invalid", "2 sealed_locally import invalid"},
		{"failed write at the proposer", AppModel{FailedImports: []FailedImport{{Height: 2, Proposer: p, NoRecordAtProposer: true}}},
			"2 sealed_locally cached execution temporary", "2 sealed_locally import invalid"},
		{"local cause", AppModel{LocalFailedImports: []LocalFailedImport{{Height: 2, Proposer: p}}},
			"2 sealed_locally import temporary", "2 sealed_locally import temporary"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			res, err := Run(context.Background(), Scenario{Name: "failed_import", Seed: 1, Validators: vs, App: tt.app,
				Until: Stop{Height: 3, Duration: 2 * time.Minute}}, Output{RejectionsDir: dir})
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Violations) != 0 {
				t.Fatalf("violations %v", res.Violations)
			}
			for _, v := range vs {
				want := tt.other
				if v.address == p {
					want = tt.proposer
				}
				if recs := readRejections(t, dir, v.address); len(recs) == 0 || rejectionForm(recs[0]) != want {
					t.Errorf("node %x: %+v, want %q first", v.address[:4], recs, want)
				}
			}
		})
	}
}

// The check of a received proposal and the check of a prepared block that the
// node proposes again have their own paths. A block from the future is not
// refused: the node waits for its time.
func TestRejectionOfProposalCheck(t *testing.T) {
	sc := Scenario{Name: "proposal_check", Seed: 1, Validators: addressedValidators(t, 4), Until: Stop{Height: 2, Duration: time.Minute}}
	res, err := Run(context.Background(), sc, Output{})
	if err != nil {
		t.Fatal(err)
	}
	s, err := newSimulation(sc)
	if err != nil {
		t.Fatal(err)
	}
	n := s.nodes[0] // at the genesis block, two seconds before block 1
	n.clock = &nodeClock{l: &s.l, origin: time.Unix(int64(res.Chain[1].Header.Time)-2, 0), live: func() bool { return true }}
	a := n.app
	for _, check := range []func(*types.Block) (time.Duration, error){a.ValidateProposal, a.ValidateRoundProposal} {
		if _, err := check(res.Chain[1]); !errors.Is(err, header.ErrFutureBlock) {
			t.Fatalf("block 1 before its time: %v", err)
		}
		if _, err := check(res.Chain[2]); err == nil {
			t.Fatal("block 2 passes at the genesis block")
		}
	}
	dir := t.TempDir()
	if err := writeOutput(Output{RejectionsDir: dir}, s.result()); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range readRejections(t, dir, n.v.address) {
		got = append(got, rejectionForm(r))
	}
	if want := []string{"2 preprepare V0a ErrUnknownAncestor", "2 local_reproposal V0a ErrUnknownAncestor"}; !slices.Equal(got, want) {
		t.Fatalf("rejections %q, want %q", got, want)
	}
}

// A run without a refused block leaves an empty store for every node, also
// when a proposal comes too early for a node with a slow clock.
func TestRejectionsOfNormalRun(t *testing.T) {
	if testing.Short() {
		// The race-enabled short run of this package is near its time limit;
		// the simulation job runs this test without -short.
		t.Skip("simulation runs without -short")
	}
	vs := addressedValidators(t, 4)
	dir := t.TempDir()
	res, err := Run(context.Background(), clockSkew(1, vs), Output{RejectionsDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Violations) != 0 {
		t.Fatalf("violations %v", res.Violations)
	}
	for _, v := range vs {
		if recs := readRejections(t, dir, v.address); len(recs) != 0 {
			t.Errorf("node %x: rejections %+v", v.address[:4], recs)
		}
	}
}

// addressedValidators returns n test validators that know their address.
func addressedValidators(t *testing.T, n int) []Validator {
	t.Helper()
	vs := testValidators(t, n)
	for i := range vs {
		var err error
		if vs[i], err = NewValidator(vs[i].ECDSA); err != nil {
			t.Fatal(err)
		}
	}
	return vs
}

func rejectionForm(r rejection.Record) string {
	return fmt.Sprintf("%s %s %s %s", r.Number, r.Path, r.Step, r.Class)
}

// readRejections returns the records of a node's store in dir.
func readRejections(t *testing.T, dir string, node types.Address) []rejection.Record {
	t.Helper()
	dir = filepath.Join(dir, fmt.Sprintf("%x", node[:]))
	if _, err := os.Stat(dir); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "rejections.jsonl"))
	if os.IsNotExist(err) {
		return nil
	} else if err != nil {
		t.Fatal(err)
	}
	var out []rejection.Record
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		var r rejection.Record
		if err := json.Unmarshal([]byte(l), &r); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}
