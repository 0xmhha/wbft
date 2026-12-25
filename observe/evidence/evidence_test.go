package evidence

import (
	"errors"
	"math/big"
	"os"
	"path"
	"slices"
	"testing"
	"time"

	"github.com/0xmhha/wbft/internal/fsys"
)

// TestStore adds evidence across rotations and checks the range lookup,
// the removal of old rotated files, a torn last line and the numbering
// after a reopen.
func TestStore(t *testing.T) {
	f := fsys.NewMem()
	now := time.Unix(1_700_000_000, 0)
	o := Options{MaxFileBytes: 300, MaxAge: time.Hour, Now: func() time.Time { return now }}
	s, err := Open(f, "/ev", o)
	if err != nil {
		t.Fatal(err)
	}
	add := func(h int64) {
		t.Helper()
		if err := s.Add(Record{Height: big.NewInt(h).String(), Round: "0", Code: 2, Kind: "equivocation", Time: now}); err != nil {
			t.Fatal(err)
		}
	}
	for h := int64(1); h <= 6; h++ {
		add(h)
	}
	names, err := s.rotated()
	if err != nil || len(names) == 0 {
		t.Fatalf("no rotation: %v %v", names, err)
	}
	got, err := s.Range(big.NewInt(2), big.NewInt(4))
	if err != nil || len(got) != 3 || got[0].Height != "2" || got[2].Height != "4" {
		t.Fatalf("range 2..4: %+v %v", got, err)
	}
	// A torn last line (a crash during a write) is skipped.
	w, err := f.OpenFile(path.Join("/ev", current), os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte(`{"height":"9"`))
	_ = w.Close()
	if got, err := s.Range(big.NewInt(1), big.NewInt(9)); err != nil || len(got) != 6 {
		t.Fatalf("with a torn line: %d %v", len(got), err)
	}
	// Two hours later a reopen removes the rotated files (their records
	// are older than an hour) and goes on numbering after them.
	before := s.next
	now = now.Add(2 * time.Hour)
	s, err = Open(f, "/ev", o)
	if err != nil {
		t.Fatal(err)
	}
	if names, _ := s.rotated(); len(names) != 0 {
		t.Fatalf("old rotated files kept: %v", names)
	}
	if s.next != before {
		t.Fatalf("next rotated file %d, want %d", s.next, before)
	}
}

// TestStoreAfterPowerLoss loses the power after each record, before and after a
// new file replaces the full one: every record that Add stored is still there.
func TestStoreAfterPowerLoss(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	o := Options{MaxFileBytes: 300, Now: func() time.Time { return now }}
	for last := int64(1); last <= 7; last++ {
		f := fsys.NewMem()
		s, err := Open(f, "/ev", o)
		if err != nil {
			t.Fatal(err)
		}
		for h := int64(1); h <= last; h++ {
			if err := s.Add(Record{Height: big.NewInt(h).String(), Round: "0", Code: 2, Kind: "equivocation", Time: now}); err != nil {
				t.Fatal(err)
			}
		}
		if names, err := s.rotated(); err != nil || last == 7 && len(names) == 0 {
			t.Fatalf("no rotation: %v %v", names, err)
		}
		f.Crash(nil)
		if s, err = Open(f, "/ev", o); err != nil {
			t.Fatal(err)
		}
		got, err := s.Range(big.NewInt(0), big.NewInt(100))
		var heights []string
		for _, r := range got {
			heights = append(heights, r.Height)
		}
		if want := []string{"1", "2", "3", "4", "5", "6", "7"}[:last]; err != nil || !slices.Equal(heights, want) {
			t.Errorf("heights %v after the power loss, want %v; %v", heights, want, err)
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
	m, o := fsys.NewMem(), Options{MaxFileBytes: 1} // one record for each file
	add := func(f fsys.FS) error {
		t.Helper()
		s, err := Open(f, "/ev", o)
		if err != nil {
			t.Fatal(err)
		}
		return s.Add(Record{Height: "1", Time: time.Now()})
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
	s, err := Open(m, "/ev", o)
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
	for i, height := range []string{"1", "3", "4"} {
		s, err := Open(m, "/ev", Options{})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Add(Record{Height: height, Time: time.Now()}); err != nil {
			t.Fatal(err)
		}
		if i > 0 {
			continue
		}
		f, err := m.OpenFile(path.Join("/ev", current), os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write([]byte(`{"height":"2","ro`)); err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
	}
	s, err := Open(m, "/ev", Options{})
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.Range(big.NewInt(0), big.NewInt(9))
	if err != nil || len(got) != 3 || got[1].Height != "3" || got[2].Height != "4" {
		t.Fatalf("%+v, %v; want the records 1, 3 and 4", got, err)
	}
}
