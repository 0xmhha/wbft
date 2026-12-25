package fsys

import (
	"bytes"
	"errors"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, m *Mem, name string, data []byte, sync bool) {
	t.Helper()
	f, err := m.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(data); err != nil {
		t.Fatal(err)
	}
	if sync {
		if err := f.Sync(); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestMemCrash(t *testing.T) {
	m := NewMem()
	if err := m.MkdirAll("/d", 0o700); err != nil {
		t.Fatal(err)
	}
	write(t, m, "/d/a", []byte("synced"), true)
	write(t, m, "/d/b", []byte("never in dir"), true)
	if err := m.SyncDir("/d"); err != nil {
		t.Fatal(err)
	}
	write(t, m, "/d/a", []byte("-unsynced"), false)
	write(t, m, "/d/c", []byte("new"), true) // name not synced
	if err := m.Remove("/d/b"); err != nil {
		t.Fatal(err)
	}
	m.Crash(nil)
	if b, _ := m.ReadFile("/d/a"); !bytes.Equal(b, []byte("synced")) {
		t.Fatalf("a: %q", b)
	}
	if _, err := m.ReadFile("/d/b"); err != nil {
		t.Fatal("a removal without SyncDir must not survive")
	}
	if _, err := m.ReadFile("/d/c"); !IsNotExist(err) {
		t.Fatal("a creation without SyncDir must not survive")
	}
	// Torn writes keep a prefix of the unsynced tail.
	for seed := uint64(0); seed < 20; seed++ {
		m := NewMem()
		_ = m.MkdirAll("/d", 0o700)
		write(t, m, "/d/a", []byte("head"), true)
		_ = m.SyncDir("/d")
		write(t, m, "/d/a", []byte("tail-bytes"), false)
		m.Crash(rand.New(rand.NewPCG(seed, 0)))
		b, _ := m.ReadFile("/d/a")
		if !bytes.HasPrefix([]byte("headtail-bytes"), b) || len(b) < 4 {
			t.Fatalf("seed %d: %q", seed, b)
		}
	}
	// A lying disk loses synced data.
	m = NewMem()
	_ = m.MkdirAll("/d", 0o700)
	m.LieSync = true
	write(t, m, "/d/a", []byte("lost"), true)
	_ = m.SyncDir("/d")
	m.Crash(nil)
	if b, _ := m.ReadFile("/d/a"); len(b) != 0 {
		t.Fatalf("lying sync kept %q", b)
	}
}

func TestAtomicWrite(t *testing.T) {
	for _, fs := range []FS{NewMem(), OS{}} {
		dir := "/d"
		if _, ok := fs.(OS); ok {
			dir = t.TempDir()
		}
		_ = fs.MkdirAll(dir, 0o700)
		name := dir + "/f"
		for _, s := range []string{"one", "two"} {
			if err := WriteFileAtomic(fs, dir, name, []byte(s), 0o600); err != nil {
				t.Fatal(err)
			}
			if b, _ := fs.ReadFile(name); string(b) != s {
				t.Fatalf("%q", b)
			}
		}
		names, _ := fs.ReadDir(dir)
		if len(names) != 1 {
			t.Fatalf("entries: %v", names)
		}
	}
}

// watched calls dir before each directory sync, which fails with its error.
type watched struct {
	*Mem
	dir func() error
}

func (w watched) SyncDir(name string) error {
	if err := w.dir(); err != nil {
		return err
	}
	return w.Mem.SyncDir(name)
}

// TestAppendFileSync checks that the directory is synced while a new file is
// still empty and only then, that a failed directory sync is reported and leaves
// the file empty, and that the next call syncs the directory.
func TestAppendFileSync(t *testing.T) {
	m, syncs, failed := NewMem(), 0, errors.New("directory sync failed")
	fail := true
	fs := watched{Mem: m, dir: func() error {
		syncs++
		if b, err := m.ReadFile("/d/f"); err != nil || len(b) != 0 {
			t.Errorf("the directory is synced when the file has %q, %v", b, err)
		}
		if fail {
			return failed
		}
		return nil
	}}
	_ = m.MkdirAll("/d", 0o700)
	add := func(s string) error { return AppendFileSync(fs, "/d", "/d/f", []byte(s), 0o600) }
	if err := add("a"); !errors.Is(err, failed) {
		t.Fatalf("a failed directory sync returns %v", err)
	}
	fail = false
	for _, s := range []string{"b", "c"} {
		if err := add(s); err != nil {
			t.Fatal(err)
		}
	}
	m.Crash(nil)
	if b, err := m.ReadFile("/d/f"); err != nil || string(b) != "bc" || syncs != 2 {
		t.Fatalf("%q after a crash, %v, %d directory syncs; want bc and 2", b, err, syncs)
	}
	name := t.TempDir() + "/f"
	for range 2 {
		if err := AppendFileSync(OS{}, filepath.Dir(name), name, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if b, err := os.ReadFile(name); err != nil || string(b) != "xx" {
		t.Fatalf("%q, %v", b, err)
	}
}

// torn is a file system whose next write stores half of the data and fails.
type torn struct {
	*Mem
	fail, reads int
}

type tornFile struct {
	File
	fs *torn
}

var errWrite = errors.New("write failed")

func (f *torn) ReadFile(name string) ([]byte, error) { f.reads++; return f.Mem.ReadFile(name) }

func (f *torn) OpenFile(name string, flag int, perm fs.FileMode) (File, error) {
	file, err := f.Mem.OpenFile(name, flag, perm)
	return tornFile{file, f}, err
}

func (f tornFile) Write(p []byte) (int, error) {
	if f.fs.fail == 0 {
		return f.File.Write(p)
	}
	f.fs.fail--
	n, _ := f.File.Write(p[:len(p)/2])
	return n, errWrite
}

// TestLineFile checks that a line after a torn one starts on its own, after a new
// start and after failed writes, and that only these cases read the file.
func TestLineFile(t *testing.T) {
	f := &torn{Mem: NewMem()}
	_ = f.MkdirAll("/d", 0o700)
	write(t, f.Mem, "/d/f", []byte("one\ntw"), true)
	l := LineFile{FS: f, Dir: "/d", Name: "/d/f"}
	add := func(s string, want error) {
		t.Helper()
		if err := l.Append([]byte(s + "\n")); !errors.Is(err, want) {
			t.Fatalf("append %s: %v, want %v", s, err, want)
		}
	}
	add("three", nil)
	for range 100 {
		add("x", nil)
	}
	if f.reads != 1 {
		t.Errorf("%d reads for 101 lines, want 1", f.reads)
	}
	f.fail = 2
	add("four", errWrite)
	add("five", errWrite)
	add("six", nil)
	if err := f.Rename("/d/f", "/d/g"); err != nil {
		t.Fatal(err)
	}
	add("seven", nil)
	if f.reads != 3 {
		t.Errorf("%d reads, want one more after each failed write", f.reads)
	}
	b, _ := f.Mem.ReadFile("/d/g")
	if got, want := string(b), "one\ntw\nthree\n"+strings.Repeat("x\n", 100)+"fo\nfi\nsix\n"; got != want {
		t.Errorf("%q, want %q", got, want)
	}
	if b, _ := f.Mem.ReadFile("/d/f"); string(b) != "seven\n" {
		t.Errorf("%q in the new file", b)
	}
}
