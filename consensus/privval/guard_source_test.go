package privval

import (
	"bytes"
	"errors"
	"testing"

	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/codec/rlp"
	"github.com/0xmhha/wbft/internal/fsys"
	"github.com/0xmhha/wbft/types"
)

var guardSourceLimits = SourceLimits{Lifetimes: 8, Operations: 128, Records: 256, Bytes: 16 << 20}

// guardedTranscript signs through the whole life of an unsettled state and
// returns the observed operations: refusals, marks, a smaller start, failed
// writes, a restart, the settled state, and an emptied floor.
func guardedTranscript(t *testing.T, opener func(*testing.T, Options) *FileSigner) []Source {
	t.Helper()
	var sources []Source
	store := &failingFS{FS: fsys.NewMem()}
	open := func(g VoteGuard) *FileSigner {
		return opener(t, Options{FS: store, Guard: g, Sources: &SourceOptions{Namespace: "guarded-signer", Records: 64, Bytes: 4 << 20,
			Observe: func(s Source) { sources = append(sources, s) }}})
	}
	failed := func(s *FileSigner, req VoteRequest) {
		t.Helper()
		store.down = true
		if _, err := s.SignVote(req); !errors.Is(err, errDiskDown) {
			t.Fatal(err)
		}
		store.down = false
	}
	g := oldChain(1000)
	s := open(g)
	refused(t, s, prepare(7), ErrUnproven)
	failed(s, prepare(1))
	sign(t, s, prepare(1))
	sign(t, s, prepare(1))
	sign(t, s, vote(codec.CodeCommit, view(1, 0), 1))
	refused(t, s, vote(codec.CodeCommit, view(1, 0), 9), ErrDoubleSign)
	refused(t, s, roundChange(1, 1, nil, 0), ErrDoubleSign)
	g.start = 900
	failed(s, prepare(2))
	sign(t, s, prepare(2))
	refused(t, s, prepare(3), ErrUnproven)
	s = open(oldChain(2000))
	refused(t, s, prepare(900), ErrUnproven)
	failed(s, prepare(1012))
	sign(t, s, prepare(1012))
	sign(t, s, prepare(1013))

	// The start floor of a take-over, a mark above it, and an operator who
	// clears the mark.
	store.FS = fsys.NewMem()
	g = oldChain(1000)
	g.first = func(n uint64) uint64 { return 21 }
	s = open(g)
	if err := s.InitSignFloor(types.HeightFromUint64(5)); err != nil {
		t.Fatal(err)
	}
	refused(t, s, prepare(5), ErrBelowSignFloor)
	sign(t, s, prepare(21))
	sign(t, s, vote(codec.CodeCommit, view(21, 0), 21))
	sign(t, s, prepare(22))
	if err := s.InitSignFloor(types.HeightFromUint64(30)); !errors.Is(err, ErrSignStateNotEmpty) {
		t.Fatal(err)
	}
	if err := s.ClearSignFloor(); err != nil {
		t.Fatal(err)
	}
	sign(t, s, prepare(23))
	if err := s.ClearSignFloor(); !errors.Is(err, ErrSignStateNotEmpty) {
		t.Fatal(err)
	}
	return sources
}

func TestGuardedSourcesAreConsistent(t *testing.T) {
	for name, opener := range guardedOpeners { //wbft:unordered independent subtests
		t.Run(name, func(t *testing.T) {
			sources := guardedTranscript(t, opener)
			results := map[string]int{}
			for _, s := range sources {
				if err := ValidateSource(s); err != nil {
					t.Fatal(s.Action, s.Result, err)
				}
				results[s.Result]++
			}
			if results["unproven"] != 3 || results["below_floor"] != 1 || results["double_sign"] != 2 || results["persist_error"] != 3 || results["state_not_empty"] != 2 {
				t.Fatal("results", results)
			}
			report, err := CheckSources(sources, guardSourceLimits)
			if err != nil || report.Status != "consistent" || report.Lifetimes != 3 || report.Refused != 11 || report.Reused != 1 || report.Signed != 9 {
				t.Fatal(report, err)
			}
		})
	}
}

// Each case changes a copy of an observed operation; no signer runs.
func TestGuardedSourcesReject(t *testing.T) {
	eachProfile := map[string]func(*testing.T, Options) *FileSigner{"plain": guardedOpeners["plain"], "domain": guardedOpeners["domain"]}
	for name, opener := range eachProfile { //wbft:unordered independent subtests
		sources := guardedTranscript(t, opener)
		// find returns the vote of a kind at height n with a result.
		find := func(list []Source, code codec.Code, n uint64, result string) int {
			for i, s := range list {
				if s.Action != "vote" || s.Result != result || s.RequestCode != uint64(code) {
					continue
				}
				m, err := codec.DecodeMessage(codec.Code(s.RequestCode), s.Request)
				if err != nil {
					t.Fatal(err)
				}
				if m.View.Sequence.CmpUint64(n) == 0 {
					return i
				}
			}
			t.Fatalf("no %s vote %d at %d", result, code, n)
			return 0
		}
		at := func(list []Source, n uint64, result string) int { return find(list, codec.CodePrepare, n, result) }
		// edit changes the decoded state of the bytes and keeps their profile.
		edit := func(raw []byte, f func(*state)) []byte {
			key := newTestSigner(t, fsys.NewMem())
			var st state
			var err error
			if name == "domain" {
				key.domain = signerDomain(t, 3)
				st, err = decodeDomainState(raw, key.domain, key.addr)
			} else {
				var start *uint64
				var file []byte
				start, file, _ = unwrapStart(raw)
				if st, err = decodeState(file); err == nil {
					err = st.keepStart(start)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			f(&st)
			out, err := key.encodeState(st)
			if err != nil {
				t.Fatal(err)
			}
			return out
		}
		// after changes the state that an operation wrote, and the state that
		// the next operation starts from.
		after := func(list []Source, i int, f func(*state)) {
			list[i].Write = edit(list[i].Write, f)
			list[i].After = bytes.Clone(list[i].Write)
			if list[i+1].Action != "initial" {
				list[i+1].Before = bytes.Clone(list[i].Write)
			}
		}
		height := func(n uint64) *types.Height { h := types.HeightFromUint64(n); return &h }
		start := func(n uint64) *uint64 { return &n }
		for what, change := range map[string]func([]Source){ //wbft:unordered independent cases
			"settled to unsettled": func(l []Source) {
				after(l, at(l, 1013, "ok"), func(st *state) { st.floor, st.start = height(1012), start(1) })
			},
			"floor of a settled state": func(l []Source) {
				after(l, at(l, 1013, "ok"), func(st *state) { st.floor = height(1012) })
			},
			"higher start": func(l []Source) {
				after(l, at(l, 2, "ok"), func(st *state) { st.start = start(1001) })
			},
			"floor below the free heights": func(l []Source) {
				after(l, at(l, 21, "ok"), func(st *state) { st.floor = height(18) })
			},
			"lower floor": func(l []Source) {
				after(l, find(l, codec.CodeCommit, 21, "ok"), func(st *state) { st.floor = height(19) })
			},
			"kept start of a settled state": func(l []Source) {
				i := at(l, 1013, "ok")
				l[i].Write = append([]byte{3, 0, 0, 0, 0, 0, 0, 0, 1}, l[i].Write...)
				l[i].After = bytes.Clone(l[i].Write)
			},
			"unproven for a signed vote": func(l []Source) {
				i := at(l, 22, "ok")
				l[i].Result = "unproven"
			},
			"unproven for a settled state": func(l []Source) {
				i := at(l, 1013, "ok")
				l[i].Result, l[i].Signature, l[i].Seal, l[i].WriteAttempted, l[i].Write, l[i].WriteResult, l[i].After = "unproven", nil, nil, 0, nil, "", l[i].Before
			},
			"unproven for a double sign": func(l []Source) {
				l[find(l, codec.CodeCommit, 1, "double_sign")].Result = "unproven"
			},
			"unproven below the floor": func(l []Source) {
				l[at(l, 5, "below_floor")].Result = "unproven"
			},
			"double sign for unproven": func(l []Source) {
				l[at(l, 7, "unproven")].Result = "double_sign"
			},
			"mark of a failed write in the state": func(l []Source) {
				i := at(l, 1, "persist_error")
				l[i].After = bytes.Clone(l[i].Write)
				l[i+1].Before = bytes.Clone(l[i].Write)
			},
			"failed write with a wrong mark": func(l []Source) {
				i := at(l, 2, "persist_error")
				l[i].Write = edit(l[i].Write, func(st *state) { st.start = start(5000) })
			},
		} {
			t.Run(name+"/"+what, func(t *testing.T) {
				raw, err := rlp.Encode(sources)
				if err != nil {
					t.Fatal(err)
				}
				var copied []Source
				if err := rlp.DecodeStrict(raw, &copied); err != nil {
					t.Fatal(err)
				}
				change(copied)
				if report, err := CheckSources(copied, guardSourceLimits); err == nil || report.Status != "inconsistent" {
					t.Fatal("accepted", report, err)
				}
			})
		}
	}
}

// A kept start without a signature and a floor below it is no state.
func TestSourceKeptStartNeedsMark(t *testing.T) {
	header := []byte{3, 0, 0, 0, 0, 0, 0, 0, 1}
	for name, opener := range guardedOpeners { //wbft:unordered independent subtests
		t.Run(name, func(t *testing.T) {
			var sources []Source
			s := opener(t, Options{FS: fsys.NewMem(), Sources: &SourceOptions{Namespace: "guarded-signer", Records: 64, Bytes: 4 << 20,
				Observe: func(s Source) { sources = append(sources, s) }}})
			sign(t, s, prepare(1))
			for _, raw := range [][]byte{sources[0].Before, sources[1].After} {
				if _, err := decodeSourceState(sources[0], raw, 64); err != nil {
					t.Fatal(err)
				}
				if _, err := decodeSourceState(sources[0], append(bytes.Clone(header), raw...), 64); err == nil {
					t.Fatal("accepted")
				}
			}
		})
	}
}
