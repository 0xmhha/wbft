package rejection

import (
	"errors"
	"math/big"
	"os"
	"slices"
	"testing"

	"github.com/0xmhha/wbft/internal/fsys"
)

// TestStore keeps between half and all of the record limit, most recent
// last, finds records by block number and goes on counting after a
// reopen.
func TestStore(t *testing.T) {
	f := fsys.NewMem()
	s, err := Open(f, "/rej", Options{MaxRecords: 4})
	if err != nil {
		t.Fatal(err)
	}
	add := func(s *Store, n int64) {
		t.Helper()
		if err := s.Add(Record{Number: big.NewInt(n).String(), Step: "P3", Class: "ErrInvalidProposal", Path: "preprepare"}); err != nil {
			t.Fatal(err)
		}
	}
	for n := int64(1); n <= 5; n++ { // 1, 2 | 3, 4 | 5: the first file is gone
		add(s, n)
	}
	all, err := s.Range(big.NewInt(0), big.NewInt(100))
	if err != nil || len(all) != 3 || all[0].Number != "3" || all[2].Number != "5" || all[0].Step != "P3" {
		t.Fatalf("kept %+v %v", all, err)
	}
	if got, _ := s.Range(big.NewInt(4), big.NewInt(4)); len(got) != 1 || got[0].Number != "4" {
		t.Fatalf("range 4..4: %+v", got)
	}
	// A reopen counts the current file (5) and rotates after one more.
	s, err = Open(f, "/rej", Options{MaxRecords: 4})
	if err != nil {
		t.Fatal(err)
	}
	add(s, 6)
	add(s, 7) // rotates: 5, 6 | 7
	if all, _ := s.Range(big.NewInt(0), big.NewInt(100)); len(all) != 3 || all[0].Number != "5" || all[2].Number != "7" {
		t.Fatalf("after a reopen %+v", all)
	}
}

// TestStoreAfterPowerLoss loses the power after each record, before and after a
// new file replaces the full one: every record that Add stored is still there.
func TestStoreAfterPowerLoss(t *testing.T) {
	for last := int64(1); last <= 7; last++ {
		f := fsys.NewMem()
		s, err := Open(f, "/rej", Options{MaxRecords: 4})
		if err != nil {
			t.Fatal(err)
		}
		for n := int64(1); n <= last; n++ {
			if err := s.Add(Record{Number: big.NewInt(n).String(), Step: "P3"}); err != nil {
				t.Fatal(err)
			}
		}
		want, err := s.Range(big.NewInt(0), big.NewInt(100))
		if err != nil {
			t.Fatal(err)
		}
		f.Crash(nil)
		if s, err = Open(f, "/rej", Options{MaxRecords: 4}); err != nil {
			t.Fatal(err)
		}
		if got, err := s.Range(big.NewInt(0), big.NewInt(100)); err != nil || !slices.Equal(got, want) {
			t.Errorf("%d records: %+v after the power loss, %+v before; %v", last, got, want, err)
		}
	}
}

// noDirSync is a file system whose directory syncs fail.
type noDirSync struct{ *fsys.Mem }

var errDirSync = errors.New("directory sync failed")

func (noDirSync) SyncDir(string) error { return errDirSync }

// TestStoreFailedDirectorySync checks that Add reports a failed directory sync,
// for the first file and for the one after a rename, and that the full file stays.
func TestStoreFailedDirectorySync(t *testing.T) {
	m, o := fsys.NewMem(), Options{MaxRecords: 2} // one record for each file
	add := func(f fsys.FS) error {
		t.Helper()
		s, err := Open(f, "/rej", o)
		if err != nil {
			t.Fatal(err)
		}
		return s.Add(Record{Number: "1"})
	}
	if err := add(noDirSync{m}); !errors.Is(err, errDirSync) {
		t.Errorf("the first file: %v", err)
	}
	if err := add(m); err != nil {
		t.Fatal(err)
	}
	if err := add(noDirSync{m}); !errors.Is(err, errDirSync) {
		t.Errorf("after a rename: %v", err)
	}
	m.Crash(nil)
	s, err := Open(m, "/rej", o)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.Range(big.NewInt(0), big.NewInt(9)); err != nil || len(got) != 1 {
		t.Errorf("%+v after a crash, %v; want the record that was stored", got, err)
	}
}

// TestStoreAfterTornLine stops in the middle of a write: the records that follow
// after a new start are kept.
func TestStoreAfterTornLine(t *testing.T) {
	m := fsys.NewMem()
	for i, number := range []string{"1", "3", "4"} {
		s, err := Open(m, "/rej", Options{})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Add(Record{Number: number}); err != nil {
			t.Fatal(err)
		}
		if i > 0 {
			continue
		}
		f, err := m.OpenFile("/rej/"+current, os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write([]byte(`{"number":"2","ha`)); err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
	}
	s, err := Open(m, "/rej", Options{})
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.Range(big.NewInt(0), big.NewInt(9))
	if err != nil || len(got) != 3 || got[1].Number != "3" || got[2].Number != "4" {
		t.Fatalf("%+v, %v; want the records 1, 3 and 4", got, err)
	}
}
