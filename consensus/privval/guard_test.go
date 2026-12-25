package privval

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"sync"
	"testing"

	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/crypto/ecdsa"
	"github.com/0xmhha/wbft/internal/faultpoint"
	"github.com/0xmhha/wbft/internal/fsys"
	"github.com/0xmhha/wbft/types"
)

// tableGuard applies the rule of a node to a chain that is given by its block
// times and by the first height of the key's membership at each height.
type tableGuard struct {
	mu    sync.Mutex
	start int64 // start of the process
	time  func(n uint64) uint64
	first func(n uint64) uint64
	calls int
	kept  *int64 // of the last call
	hook  func()
	done  []uint64 // heights of the Settled calls
}

func (g *tableGuard) Settled(n types.Height) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.done = append(g.done, n.Big().Uint64())
	if g.hook != nil {
		g.hook()
	}
}

const guardMargin = 10

func (g *tableGuard) ProveVote(h types.Height, kept *int64) VoteProof {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.calls++
	g.kept = kept
	if g.hook != nil {
		g.hook()
	}
	n, start := h.Big().Uint64(), g.start
	if kept != nil {
		start = min(start, *kept)
	}
	s := g.first(n)
	switch {
	case n > 1 && int64(g.time(n-1)) > start+guardMargin,
		s < n && int64(g.time(min(s+1, n-1)))+guardMargin >= start:
		return VoteProof{Complete: true}
	case n <= s+1:
		return VoteProof{Free: true, Mark: types.HeightFromUint64(s - 1), Start: start}
	}
	return VoteProof{}
}

// oldChain has the block times 1, 2, 3, ... and one membership from height 1.
func oldChain(start int64) *tableGuard {
	return &tableGuard{start: start, time: func(n uint64) uint64 { return n }, first: func(uint64) uint64 { return 1 }}
}

// Every way to open a signer takes the guard.
var guardedOpeners = map[string]func(t *testing.T, opt Options) *FileSigner{
	"plain": func(t *testing.T, opt Options) *FileSigner {
		if err := opt.FS.MkdirAll("/pv", 0o700); err != nil {
			t.Fatal(err)
		}
		s, err := NewKeySignerWithOptions(opt, testKey(0), "/pv/state")
		if err != nil {
			t.Fatal(err)
		}
		return s
	},
	"domain": func(t *testing.T, opt Options) *FileSigner {
		opt.RoundChangeDomain = signerDomain(t, 3)
		s, err := NewKeySignerWithOptions(opt, testKey(0), "/pv/state")
		if err != nil {
			t.Fatal(err)
		}
		return s
	},
	"inspected domain": func(t *testing.T, opt Options) *FileSigner {
		key, _ := ecdsa.PrivateKeyFromBytes(testKey(0))
		snapshot, err := InspectSignState(opt.FS, "/pv/state", ecdsa.Address(key), signerDomain(t, 3))
		if err != nil {
			t.Fatal(err)
		}
		s, err := snapshot.OpenKeySignerWithOptions(opt, testKey(0))
		if err != nil {
			t.Fatal(err)
		}
		return s
	},
}

func eachOpener(t *testing.T, f func(t *testing.T, open func(fsys.FS, VoteGuard) *FileSigner)) {
	for name, opener := range guardedOpeners { //wbft:unordered independent subtests
		t.Run(name, func(t *testing.T) {
			f(t, func(store fsys.FS, g VoteGuard) *FileSigner {
				return opener(t, Options{FS: store, Guard: g})
			})
		})
	}
}

func prepare(n uint64) VoteRequest { return vote(codec.CodePrepare, view(n, 0), byte(n)) }

func sign(t *testing.T, s *FileSigner, req VoteRequest) VoteSignature {
	t.Helper()
	sig, err := s.SignVote(req)
	if err != nil {
		t.Fatalf("sign %d %v: %v", req.Msg.Code, req.Msg.View, err)
	}
	return sig
}

func stateFile(t *testing.T, store fsys.FS) []byte {
	t.Helper()
	raw, err := store.ReadFile("/pv/state")
	if fsys.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// expectState compares the state in memory. A negative number is "none".
func expectState(t *testing.T, s *FileSigner, settled bool, floor, start int, what string) {
	t.Helper()
	f, k := -1, -1
	_, reported := s.SignFloor()
	s.mu.Lock()
	if s.st.floor != nil {
		f = int(s.st.floor.Big().Int64())
	}
	if reported != (s.st.floor != nil && s.st.start == nil) {
		t.Fatalf("%s: floor reported %v", what, reported)
	}
	if s.st.start != nil {
		k = int(*s.st.start)
	}
	s.mu.Unlock()
	if s.Settled() != settled || f != floor || k != start {
		t.Fatalf("%s: settled %v, floor %d, start %d; want %v, %d, %d", what, s.Settled(), f, k, settled, floor, start)
	}
}

// A state without a record signs at the first two heights, keeps the mark and
// the start there, refuses until the chain proves more, and is settled then.
func TestGuardUnsettledToSettled(t *testing.T) {
	eachOpener(t, func(t *testing.T, open func(fsys.FS, VoteGuard) *FileSigner) {
		store := fsys.NewMem()
		s := open(store, oldChain(1000))
		expectState(t, s, false, -1, -1, "new state")
		first := sign(t, s, prepare(1))
		expectState(t, s, false, 0, 1000, "signed at 1")
		sign(t, s, vote(codec.CodeCommit, view(1, 0), 1))
		sign(t, s, prepare(2))
		expectState(t, s, false, 0, 1000, "signed at 2")
		if raw := stateFile(t, store); raw[0] != markedStateFormat {
			t.Fatalf("format %d with a kept start", raw[0])
		}
		if again := sign(t, s, prepare(1)); !again.Reused || !bytes.Equal(again.Signature, first.Signature) {
			t.Fatal("the stored vote was not returned")
		}
		before := stateFile(t, store)
		for _, req := range []VoteRequest{prepare(3), prepare(900), roundChange(1011, 1, nil, 0)} {
			refused(t, s, req, ErrUnproven)
			refused(t, s, req, ErrBelowSignFloor)
		}
		if !IsRefusal(ErrUnproven) || !bytes.Equal(before, stateFile(t, store)) {
			t.Fatal("a refusal wrote the state")
		}
		// A later process counts from the kept start: 1011 is after 1000 + 10,
		// and not after its own start.
		s = open(store, oldChain(5000))
		expectState(t, s, false, 0, 1000, "after a restart")
		refused(t, s, prepare(1011), ErrUnproven)
		sign(t, s, prepare(1012))
		expectState(t, s, true, -1, -1, "proved by the time")
		if raw := stateFile(t, store); raw[0] == markedStateFormat {
			t.Fatal("a settled state keeps the marked format")
		}
		s = open(store, oldChain(1<<40))
		expectState(t, s, true, -1, -1, "settled after a restart")
		sign(t, s, prepare(1013))
	})
}

// The floor of a take-over comes first, a stored vote and the double-sign rules
// come before the guard.
func TestGuardOrder(t *testing.T) {
	eachOpener(t, func(t *testing.T, open func(fsys.FS, VoteGuard) *FileSigner) {
		store := fsys.NewMem()
		s := open(store, oldChain(1000))
		if err := s.InitSignFloor(types.HeightFromUint64(1)); err != nil {
			t.Fatal(err)
		}
		if _, err := s.SignVote(prepare(1)); !errors.Is(err, ErrBelowSignFloor) || errors.Is(err, ErrUnproven) {
			t.Fatalf("at the floor: %v", err)
		}
		refused(t, s, prepare(3), ErrUnproven)
		expectState(t, s, false, 1, -1, "refused")
		stored := sign(t, s, prepare(2))
		expectState(t, s, false, 1, 1000, "a higher floor is not lowered to the mark")

		// A guard that proves nothing.
		s = open(store, &tableGuard{start: 1000, time: func(uint64) uint64 { return 0 }, first: func(uint64) uint64 { return 0 }})
		if again := sign(t, s, prepare(2)); !again.Reused || !bytes.Equal(again.Signature, stored.Signature) {
			t.Fatal("the stored vote was not returned")
		}
		if _, err := s.SignVote(vote(codec.CodePrepare, view(2, 0), 99)); !errors.Is(err, ErrDoubleSign) {
			t.Fatalf("another block at height 2: %v", err)
		}
		if _, err := s.SignVote(vote(codec.CodeCommit, view(2, 0), 2)); !errors.Is(err, ErrUnproven) {
			t.Fatalf("new vote without a proof: %v", err)
		}
	})
}

// A mark that is not below the vote would hide the vote. Such an answer proves
// nothing.
func TestGuardMarkAboveVote(t *testing.T) {
	store := fsys.NewMem()
	s := guardedOpeners["plain"](t, Options{FS: store, Guard: fixedGuard{Free: true, Mark: types.HeightFromUint64(5), Start: 1}})
	refused(t, s, prepare(5), ErrUnproven)
	if !s.Empty() || stateFile(t, store) != nil {
		t.Fatal("the vote changed the state")
	}
}

// The signer itself never raises a kept start.
func TestGuardKeepsSmallerStart(t *testing.T) {
	store := fsys.NewMem()
	open := guardedOpeners["plain"]
	free := func(start int64) fixedGuard { return fixedGuard{Free: true, Start: start} }
	sign(t, open(t, Options{FS: store, Guard: free(5)}), prepare(1))
	s := open(t, Options{FS: store, Guard: free(9)})
	sign(t, s, prepare(2))
	expectState(t, s, false, 0, 5, "later start")
}

// The guard corrects the start of its process when the clock was slow at first.
// The start that this process stored before must not take the correction back.
// After a restart the stored start counts, even though it is too early.
func TestGuardClockCorrected(t *testing.T) {
	eachOpener(t, func(t *testing.T, open func(fsys.FS, VoteGuard) *FileSigner) {
		chain := func(start int64) *tableGuard {
			g := oldChain(start)
			g.time = func(n uint64) uint64 { return 500 + n } // block 499, which a former process had, is from 999
			return g
		}
		store := fsys.NewMem()
		g := chain(900) // it is 1000
		s := open(store, g)
		sign(t, s, prepare(1))
		expectState(t, s, false, 0, 900, "slow clock")
		g.start = 1000
		refused(t, s, prepare(500), ErrUnproven)
		if g.kept != nil {
			t.Fatal("the guard got the start of its own process:", *g.kept)
		}
		sign(t, s, prepare(2))
		expectState(t, s, false, 0, 900, "a stored start is never raised")
		refused(t, s, prepare(500), ErrUnproven)

		g = chain(1000)
		s = open(store, g)
		sign(t, s, prepare(500))
		if g.kept == nil || *g.kept != 900 {
			t.Fatal("start from the file", g.kept)
		}
		expectState(t, s, true, -1, -1, "after a restart")
	})
}

// The start of a clock before 1970 is negative and stays so in the file.
func TestGuardNegativeStart(t *testing.T) {
	eachOpener(t, func(t *testing.T, open func(fsys.FS, VoteGuard) *FileSigner) {
		store := fsys.NewMem()
		sign(t, open(store, oldChain(-1000)), prepare(1))
		g := oldChain(1000)
		s := open(store, g)
		expectState(t, s, false, 0, -1000, "from the file")
		sign(t, s, prepare(3))
		if g.kept == nil || *g.kept != -1000 {
			t.Fatal("kept", g.kept)
		}
	})
}

type fixedGuard VoteProof

func (g fixedGuard) ProveVote(types.Height, *int64) VoteProof { return VoteProof(g) }
func (g fixedGuard) Settled(types.Height)                     {}

// The guard hears once, after the write and without the lock of the signer,
// that the state is settled.
func TestGuardHearsSettled(t *testing.T) {
	eachOpener(t, func(t *testing.T, open func(fsys.FS, VoteGuard) *FileSigner) {
		store := &failingFS{FS: fsys.NewMem()}
		g := oldChain(1000)
		g.time = func(n uint64) uint64 {
			if n < 2 {
				return n
			}
			return 2000 + n
		}
		s := open(store, g)
		g.hook = func() { _ = s.Empty() }
		sign(t, s, prepare(1))
		sign(t, s, prepare(2))
		if len(g.done) != 0 {
			t.Fatal("settled at", g.done)
		}
		store.down = true
		if _, err := s.SignVote(prepare(3)); err == nil || len(g.done) != 0 {
			t.Fatal(err, g.done)
		}
		store.down = false
		sign(t, s, prepare(4))
		sign(t, s, prepare(5))
		if len(g.done) != 1 || g.done[0] != 4 {
			t.Fatal("settled at", g.done)
		}
		again := oldChain(1000)
		sign(t, open(store, again), prepare(6))
		if len(again.done) != 0 {
			t.Fatal("a settled state was reported again")
		}
	})
}

// The key leaves the set after its first membership (1 to 9) without a settled
// vote and comes back at 21. The kept start of the first membership stays when
// it is the smaller one: since then every vote of the key is in this state, so
// only a process that ended before it matters. A smaller start of the present
// process replaces it: both are later than the end of that process, and the
// first one can come from a clock that was ahead.
func TestGuardSecondMembership(t *testing.T) {
	eachOpener(t, func(t *testing.T, open func(fsys.FS, VoteGuard) *FileSigner) {
		back := func(start int64) *tableGuard {
			g := oldChain(start)
			g.first = func(n uint64) uint64 {
				if n < 21 {
					return 1
				}
				return 21
			}
			// Blocks 1 and 2 are from time 1 and 2, block 20 is from 4000.
			g.time = func(n uint64) uint64 {
				if n < 10 {
					return n
				}
				return 3980 + n
			}
			return g
		}
		for _, c := range []struct{ first, second, kept int }{
			{first: 9000, second: 5000, kept: 5000},
			{first: 4500, second: 5000, kept: 4500},
		} {
			store := fsys.NewMem()
			s := open(store, back(int64(c.first)))
			sign(t, s, prepare(1))
			sign(t, s, prepare(2))
			expectState(t, s, false, 0, c.first, "first membership")

			s = open(store, back(int64(c.second)))
			sign(t, s, prepare(21))
			expectState(t, s, false, 20, c.kept, "second membership: the mark is raised, the smaller start stays")
			sign(t, s, prepare(22))
			expectState(t, s, false, 20, c.kept, "second free height")
			refused(t, s, prepare(23), ErrUnproven)
		}

		// With the kept start 1000 the chain proves the vote at 21 at once: a
		// process that ended before 1000 cannot have voted on a block of 4000.
		store := fsys.NewMem()
		s := open(store, back(1000))
		sign(t, s, prepare(1))
		s = open(store, back(5000))
		sign(t, s, prepare(21))
		expectState(t, s, true, -1, -1, "the kept start proves the second membership")
	})
}

// failingFS refuses to open files for writing while down is set.
type failingFS struct {
	fsys.FS
	down bool
}

var errDiskDown = errors.New("test: the disk refuses writes")

func (f *failingFS) OpenFile(name string, flag int, perm fs.FileMode) (fsys.File, error) {
	if f.down && flag&(os.O_WRONLY|os.O_RDWR) != 0 {
		return nil, errDiskDown
	}
	return f.FS.OpenFile(name, flag, perm)
}

// After a failed write the state in memory is the state on the disk: no mark,
// no start and no settled state that the file does not have.
func TestGuardFailedWrite(t *testing.T) {
	eachOpener(t, func(t *testing.T, open func(fsys.FS, VoteGuard) *FileSigner) {
		store := &failingFS{FS: fsys.NewMem()}
		g := oldChain(1000)
		s := open(store, g)
		fail := func(what string, f func() error, settled bool, floor, start int) {
			t.Helper()
			before := stateFile(t, store)
			store.down = true
			if err := f(); !errors.Is(err, errDiskDown) || IsRefusal(err) {
				t.Fatalf("%s: %v", what, err)
			}
			store.down = false
			expectState(t, s, settled, floor, start, what)
			if !bytes.Equal(before, stateFile(t, store)) {
				t.Fatalf("%s: the file changed", what)
			}
			expectState(t, open(store, g), settled, floor, start, what+", reopened")
		}
		signAt := func(n uint64) func() error {
			return func() error {
				sig, err := s.SignVote(prepare(n))
				if err != nil && (sig.Signature != nil || sig.Seal != nil) {
					t.Fatal("a signature was returned with an error")
				}
				return err
			}
		}
		fail("first mark", signAt(1), false, -1, -1)
		if !s.Empty() {
			t.Fatal("the state holds the vote that was not written")
		}
		sign(t, s, prepare(1))
		g.start = 900
		fail("smaller start", signAt(2), false, 0, 1000)
		sign(t, s, prepare(2))
		expectState(t, s, false, 0, 900, "smaller start written")
		fail("settled", signAt(1012), false, 0, 900)
		s = open(store, g)
		refused(t, s, prepare(500), ErrUnproven)
		if g.kept == nil || *g.kept != 900 {
			t.Fatal("the guard did not get the start that is on the disk")
		}
		fail("clear", s.ClearSignFloor, false, 0, 900)
		sign(t, s, prepare(1012))
		expectState(t, s, true, -1, -1, "written")
	})
}

// A settled state is never restricted again, and its signer never asks the
// guard. A file of a version without the guard is settled by its signature.
func TestGuardSettledIsNotAsked(t *testing.T) {
	for _, c := range []struct{ floor, highest uint64 }{{100, 5000001}, {101, 102}, {0, 1}} {
		store := fsys.NewMem()
		s := newTestSigner(t, store)
		if c.floor > 0 {
			if err := s.InitSignFloor(types.HeightFromUint64(c.floor)); err != nil {
				t.Fatal(err)
			}
		}
		mustSign(t, s, prepare(c.highest))
		file := stateFile(t, store)
		if file[0] != stateFormat {
			t.Fatalf("format %d without a guard", file[0])
		}
		g := oldChain(1 << 40)
		g.first = func(uint64) uint64 { return c.highest }
		s = guardedOpeners["plain"](t, Options{FS: store, Guard: g})
		if !s.Settled() {
			t.Fatalf("floor %d, highest %d: not settled", c.floor, c.highest)
		}
		mustSign(t, s, prepare(c.highest+1))
		mustSign(t, s, prepare(c.highest+500))
		if g.calls != 0 {
			t.Fatalf("a settled signer asked the guard %d times", g.calls)
		}
	}
}

// ClearSignFloor ends the unsettled state: the operator takes the risk. The
// state stays settled when the guard is on again.
func TestGuardClearSignFloor(t *testing.T) {
	eachOpener(t, func(t *testing.T, open func(fsys.FS, VoteGuard) *FileSigner) {
		store := fsys.NewMem()
		s := open(store, oldChain(1000))
		sign(t, s, prepare(1))
		s = open(store, nil)
		expectState(t, s, false, 0, 1000, "without a guard")
		if err := s.ClearSignFloor(); err != nil {
			t.Fatal(err)
		}
		expectState(t, s, true, -1, -1, "cleared")
		if err := s.ClearSignFloor(); !errors.Is(err, ErrSignStateNotEmpty) {
			t.Fatalf("clear a settled state: %v", err)
		}
		sign(t, s, prepare(3))
		s = open(store, oldChain(1000))
		expectState(t, s, true, -1, -1, "the guard is on again")
		sign(t, s, prepare(4))
	})
}

// A signer without a guard signs, and leaves the mark for a later guard.
func TestNoGuardKeepsMark(t *testing.T) {
	store := fsys.NewMem()
	open := guardedOpeners["plain"]
	sign(t, open(t, Options{FS: store, Guard: oldChain(1000)}), prepare(1))
	s := open(t, Options{FS: store})
	mustSign(t, s, prepare(3))
	expectState(t, s, false, 0, 1000, "without a guard")
	s = open(t, Options{FS: store, Guard: oldChain(1000)})
	refused(t, s, prepare(4), ErrUnproven)
}

func TestMarkedStateFile(t *testing.T) {
	eachOpener(t, func(t *testing.T, open func(fsys.FS, VoteGuard) *FileSigner) {
		store := fsys.NewMem()
		s := open(store, oldChain(0x0102030405060708))
		sign(t, s, prepare(1))
		good := stateFile(t, store)
		if !bytes.Equal(good[:markedHeader], []byte{3, 1, 2, 3, 4, 5, 6, 7, 8}) {
			t.Fatalf("header %x", good[:markedHeader])
		}
		inner := good[markedHeader:]
		// The versions before the guard read the first byte as the format of
		// the whole file and refuse to start.
		if _, err := decodeState(good); !errors.Is(err, ErrStateFormat) {
			t.Fatalf("read without the header: %v", err)
		}
		// The same file without a signature, and without a floor.
		noVote := fsys.NewMem()
		if err := open(noVote, nil).InitSignFloor(types.HeightFromUint64(1)); err != nil {
			t.Fatal(err)
		}
		noFloor := fsys.NewMem()
		sign(t, open(noFloor, nil), prepare(1))
		highFloor := fsys.NewMem()
		s = open(highFloor, nil)
		sign(t, s, prepare(1))
		next := s.st.clone()
		one := types.HeightFromUint64(1)
		next.floor = &one
		if err := s.commit(next); err != nil {
			t.Fatal(err)
		}
		for name, data := range map[string][]byte{ //wbft:unordered independent cases
			"only the header": good[:markedHeader],
			"short header":    good[:4],
			"cut":             good[:len(good)-1],
			"header twice":    append(bytes.Clone(good[:markedHeader]), good...),
			"no signature":    append(bytes.Clone(good[:markedHeader]), stateFile(t, noVote)...),
			"no floor":        append(bytes.Clone(good[:markedHeader]), stateFile(t, noFloor)...),
			"floor too high":  append(bytes.Clone(good[:markedHeader]), stateFile(t, highFloor)...),
		} {
			bad := fsys.NewMem()
			_ = bad.MkdirAll("/pv", 0o700)
			f, _ := bad.OpenFile("/pv/state", os.O_WRONLY|os.O_CREATE, 0o600)
			_, _ = f.Write(data)
			_ = f.Close()
			opt := Options{FS: bad}
			if inner[0] == domainStateFormat {
				opt.RoundChangeDomain = signerDomain(t, 3)
			}
			if _, err := NewKeySignerWithOptions(opt, testKey(0), "/pv/state"); !errors.Is(err, ErrStateCorrupt) && !errors.Is(err, ErrStateFormat) {
				t.Errorf("%s: %v", name, err)
			}
		}
	})
}

// The guard may call the signer, and many callers may sign at the same time.
func TestGuardRunsUnlocked(t *testing.T) {
	store := fsys.NewMem()
	g := oldChain(1000)
	s := guardedOpeners["plain"](t, Options{FS: store, Guard: g})
	g.hook = func() {
		_, _ = s.SignFloor()
		_, _ = s.LastHeight()
		_ = s.Empty()
		_ = s.Settled()
	}
	var wg sync.WaitGroup
	for i := range uint64(8) {
		wg.Go(func() {
			for r := range uint64(6) {
				_, err := s.SignVote(vote(codec.CodePrepare, view(1+i%2, r), byte(i)))
				if err != nil && !IsRefusal(err) {
					t.Error(err)
				}
				if _, err := s.SignVote(prepare(3 + i)); !errors.Is(err, ErrUnproven) {
					t.Errorf("height %d: %v", 3+i, err)
				}
			}
		})
	}
	wg.Wait()
	expectState(t, s, false, 0, 1000, "after the callers")
}

// A crash around the write leaves the state before the vote or the state with
// the vote, its mark and its start; never a mark without them.
func TestGuardCrashAroundPersist(t *testing.T) {
	for _, point := range []string{faultpoint.PrivvalBeforePersist, faultpoint.PrivvalAfterPersist} {
		for k := range 3 {
			store := fsys.NewMem()
			hits := 0
			handler := func(name string) {
				if faultpoint.Enabled && name == point {
					if hits == k {
						panic(crash{at: name})
					}
					hits++
				}
			}
			s := guardedOpeners["plain"](t, Options{FS: store, Faults: handler, Guard: oldChain(1000)})
			signed := 0
			func() {
				defer func() {
					if r := recover(); r != nil {
						if _, ok := r.(crash); !ok {
							panic(r)
						}
					}
				}()
				for _, n := range []uint64{1, 2, 1012} {
					sign(t, s, prepare(n))
					signed++
				}
			}()
			written := signed
			if faultpoint.Enabled && point == faultpoint.PrivvalAfterPersist {
				written++
			}
			s = guardedOpeners["plain"](t, Options{FS: store, Guard: oldChain(2000)})
			switch what := point + ", reopened"; written {
			case 0:
				expectState(t, s, false, -1, -1, what)
			case 1, 2:
				expectState(t, s, false, 0, 1000, what)
				refused(t, s, vote(codec.CodePrepare, view(uint64(written), 0), 99), ErrDoubleSign)
			default:
				expectState(t, s, true, -1, -1, what)
			}
		}
	}
}
