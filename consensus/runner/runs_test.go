package runner

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"testing"
	"time"

	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/consensus"
	"github.com/0xmhha/wbft/consensus/privval"
	"github.com/0xmhha/wbft/consensus/wal"
	"github.com/0xmhha/wbft/observe/journal"
	"github.com/0xmhha/wbft/types"
)

// runsProfiles are the profiles of the core with a replay of their own rules.
func runsProfiles() map[string]func(*tnode) {
	return map[string]func(*tnode){
		"default":    func(*tnode) {},
		"prior head": func(n *tnode) { n.opts.Improvements = n.opts.Improvements.With(consensus.BindPriorHead) },
		"retry": func(n *tnode) {
			n.noJournal = true
			n.opts.RoundChangeRetry = &consensus.RoundChangeRetryOptions{MaxIntervalMs: 8000}
		},
	}
}

// TestReplayBehindAnEndOfTheHeight: after the application lost its last block
// the node votes at that height again. A later start replays what every run at
// the height did and has the core of the last one.
func TestReplayBehindAnEndOfTheHeight(t *testing.T) {
	for name, profile := range runsProfiles() {
		for _, starts := range []int{1, 2, 3} {
			t.Run(fmt.Sprintf("%s, %d more starts", name, starts), func(t *testing.T) {
				n := atHeight10(t, profile)
				k, head := n.k, n.chain.head
				a := block(t, 10, 1, k.addrs[0], codec.BlockHash(head))
				n.deliver(0, codec.CodePreprepare, k.preprepare(t, 0, view(10, 0), a))
				n.importHead(a.Header)
				// A run at height 11 is not part of height 10.
				n.crash()
				n.boot()
				n.loseHead(head)
				n.boot()
				if v := n.r.Vars(); v.State != consensus.Preprepared || v.LockedRound != nil {
					t.Fatalf("first start one height back: %+v", v)
				}
				n.deliver(0, codec.CodePrepare, k.vote(t, 0, codec.CodePrepare, view(10, 0), a))
				n.deliver(2, codec.CodePrepare, k.vote(t, 2, codec.CodePrepare, view(10, 0), a))
				if n.r.Vars().LockedRound == nil {
					t.Fatal("no lock")
				}
				commit := n.net.own(codec.CodeCommit)[0]
				for i := range starts {
					want := n.image()
					n.crash()
					n.net.sent = nil
					n.boot()
					if info := n.r.LastReplay(); !info.Replayed || info.Stopped != "" || !n.image().equal(want) {
						t.Fatalf("start %d: replay %+v, core %+v, want %+v", i+1, info, n.image(), want)
					}
					if sent := n.net.own(codec.CodeCommit); len(sent) != 1 || !bytes.Equal(sent[0], commit) {
						t.Fatalf("start %d: %d COMMITs, want the first one again", i+1, len(sent))
					}
					// The run adds a record of its own for the next start.
					n.deliver(3, codec.CodeCommit, k.vote(t, 3, codec.CodeCommit, view(10, 0), a))
				}
				n.advance(2 * time.Second)
				rcs := n.net.own(codec.CodeRoundChange)
				if len(rcs) != 1 || len(n.refused) != 0 {
					t.Fatalf("ROUND-CHANGEs %d, refused %#x", len(rcs), n.refused)
				}
				if m, err := codec.DecodeMessage(codec.CodeRoundChange, rcs[0]); err != nil || m.PreparedDigest != codec.BlockHash(a.Header) {
					t.Fatalf("ROUND-CHANGE without the lock: %v", err)
				}
			})
		}
	}
}

// TestReplayPastACutStep: a crash cut the last step of a run short, and the
// next run went on without it. A later start does the same.
func TestReplayPastACutStep(t *testing.T) {
	for _, cuts := range []int{1, 2} {
		t.Run(fmt.Sprintf("%d cut", cuts), func(t *testing.T) {
			n := atHeight10(t)
			k := n.k
			a := block(t, 10, 1, k.addrs[0], codec.BlockHash(n.chain.head))
			n.deliver(0, codec.CodePreprepare, k.preprepare(t, 0, view(10, 0), a))
			n.deliver(0, codec.CodePrepare, k.vote(t, 0, codec.CodePrepare, view(10, 0), a))
			for peer := 2; peer < 2+cuts; peer++ {
				n.deliver(peer, codec.CodePrepare, k.vote(t, peer, codec.CodePrepare, view(10, 0), a))
				if n.r.Vars().LockedRound == nil {
					t.Fatal("no lock")
				}
				n.crash()
				n.cutLastOwn(codec.CodeCommit)
				n.boot()
				if info, v := n.r.LastReplay(), n.r.Vars(); !info.Replayed || v.State != consensus.Preprepared {
					t.Fatalf("start after the cut: %+v, %s", info, v.State)
				}
			}
			// The peer sends its PREPARE again.
			n.deliver(3, codec.CodePrepare, k.vote(t, 3, codec.CodePrepare, view(10, 0), a))
			want := n.image()
			if n.r.Vars().LockedRound == nil {
				t.Fatal("no lock")
			}
			for i := range 2 {
				n.crash()
				n.boot()
				if info := n.r.LastReplay(); !info.Replayed || info.Stopped != "" || !n.image().equal(want) {
					t.Fatalf("start %d: replay %+v, core %+v, want %+v", i+1, info, n.image(), want)
				}
			}
		})
	}
}

// TestCutStepRefusedWithFailedReplayProfiles: profiles that refuse a start
// after a failed replay still refuse the one after a cut step.
func TestCutStepRefusedWithFailedReplayProfiles(t *testing.T) {
	for name, profile := range runsProfiles() {
		t.Run(name, func(t *testing.T) {
			n := atHeight10(t, profile)
			reachPrepared(t, n, block(t, 10, 1, n.k.addrs[0], codec.BlockHash(n.chain.head)))
			n.crash()
			n.cutLastOwn(codec.CodeCommit)
			if err := n.tryBoot(); (err != nil) != (name != "default") {
				t.Fatalf("start after a cut step: %v, replay %+v, core %+v", err, n.r.LastReplay(), n.r.Vars())
			}
		})
	}
}

// TestRestoreSourcesOfSeveralRuns: the independent check follows a replay of
// several runs, and only such a replay has the second record version.
func TestRestoreSourcesOfSeveralRuns(t *testing.T) {
	const lost, cut, plain = "lost block", "cut step", "one run after another"
	for _, mode := range []string{lost, cut, plain} {
		t.Run(mode, func(t *testing.T) {
			k := newKeys(t, 4)
			n := newTNode(t, k, 1)
			n.noJournal = true
			head := n.chain.head
			n.chain.head = block(t, 8, 0, k.addrs[2], types.Hash{}).Header
			config := []byte(`{"anzeon":{"wbft":{"requestTimeoutSeconds":2,"blockPeriodSeconds":1,"epochLength":1099511627776,"proposerPolicy":0}}}`)
			var writer *journal.FileWriter
			runs := 0
			// Every process has a journal run of its own.
			boot := func() {
				t.Helper()
				var err error
				runs++
				writer, err = journal.Open(journal.Options{FS: n.jfs, Dir: "/runs", Synchronous: true}, journal.Identity{Run: fmt.Sprintf("run-%d", runs), Core: journal.CoreOptions{ChainConfig: config, Self: n.opts.Self, Improvements: uint64(n.opts.Improvements), BacklogLimit: uint64(n.opts.BacklogLimit), TimerTrace: journal.TimerTraceVersion}})
				if err != nil {
					t.Fatal(err)
				}
				w := writer
				o := &restoreRecorder{receiveDispositionRecorder{writer: w}}
				n.walReadSources, n.coreSteps, n.timerSources, n.internalSources, n.inboxSources, n.signerCalls = o, o, o, o, o, o
				n.walReadSourceLimits = wal.ReadSourceLimits{Frames: 1024, Bytes: 8 << 20}
				n.signerSources = &privval.SourceOptions{Namespace: o.CaptureRun(), Records: 1024, Bytes: 8 << 20, Observe: func(source privval.Source) {
					w.Put(journal.Record{Body: &journal.SignerRec{Source: source, Mono: uint64(n.clock.Mono()), WallNs: uint64(n.clock.Now().UnixNano())}})
				}}
				n.boot()
			}
			crash := func() {
				t.Helper()
				n.crash()
				if err := writer.Close(); err != nil {
					t.Fatal(err)
				}
			}
			boot()
			n.importHead(head)
			a := block(t, 10, 1, k.addrs[0], codec.BlockHash(head))
			n.deliver(0, codec.CodePreprepare, k.preprepare(t, 0, view(10, 0), a))
			if mode == lost {
				n.importHead(a.Header)
				crash()
				n.chain.head = head
				boot()
			}
			n.deliver(0, codec.CodePrepare, k.vote(t, 0, codec.CodePrepare, view(10, 0), a))
			n.deliver(2, codec.CodePrepare, k.vote(t, 2, codec.CodePrepare, view(10, 0), a))
			crash()
			if mode == cut {
				n.cutLastOwn(codec.CodeCommit)
				boot()
				n.deliver(3, codec.CodePrepare, k.vote(t, 3, codec.CodePrepare, view(10, 0), a))
				crash()
			}
			boot()
			crash()
			boot()
			if n.r.Vars().LockedRound == nil {
				t.Fatal("lock lost")
			}
			crash()
			records, err := journal.ReadAll(n.jfs, "/runs")
			if err != nil {
				t.Fatal(err)
			}
			var versions []uint64
			for _, r := range records {
				if s, ok := r.Body.(*journal.RestoreRec); ok {
					versions = append(versions, s.Version)
				}
			}
			want := map[string][]uint64{lost: {1, 1, 2, 2}, cut: {1, 1, 2, 2}, plain: {1, 1, 1}}[mode]
			if !slices.Equal(versions, want) {
				t.Errorf("record versions %v, want %v", versions, want)
			}
			limits := journal.CoreSourceLimits{Records: 4096, Runs: 16, Steps: 4096, Environments: 4096, Outputs: 16384, Bytes: 32 << 20}
			report, err := journal.CheckRestoreSources(records, limits)
			if err != nil || report.Status != "consistent" || report.Runs != uint64(len(want)) {
				t.Fatalf("check %+v: %v", report, err)
			}
			// The check of a record with the other version fails.
			for i := range records {
				if s, ok := records[i].Body.(*journal.RestoreRec); ok && s.Replayed == 1 {
					changed := *s
					changed.Version = 3 - s.Version
					other := slices.Clone(records)
					other[i].Body = &changed
					if report, err := journal.CheckRestoreSources(other, limits); err == nil || report.Status != "inconsistent" {
						t.Errorf("version %d for %d accepted: %+v", changed.Version, s.Version, report)
					}
				}
			}
		})
	}
}

// TestReplayEndsAtAnotherStart: a run start of the height behind its end
// continues the plan only when head, validators and prior source are those
// the plan started from.
func TestReplayEndsAtAnotherStart(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(n *tnode, b *boundaryRec)
		goesOn bool
	}{
		{"same", func(*tnode, *boundaryRec) {}, true},
		{"new core", func(_ *tnode, b *boundaryRec) { b.Replayed = false }, false},
		{"other head", func(n *tnode, b *boundaryRec) {
			b.Head = block(n.t, 9, 7, n.k.addrs[3], types.Hash{}).Header
			b.PriorSource, _ = consensus.NewPriorHeadSource(b.Head, b.PriorSource.Validators)
		}, false},
		{"other validators", func(n *tnode, b *boundaryRec) { b.Validators = newKeys(n.t, 3).vs }, false},
		{"other prior source", func(_ *tnode, b *boundaryRec) {
			p := *b.PriorSource
			p.Validators = nil
			b.PriorSource = &p
		}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			n := atHeight10(t, runsProfiles()["prior head"])
			head := n.chain.head
			a := block(t, 10, 1, n.k.addrs[0], codec.BlockHash(head))
			n.deliver(0, codec.CodePreprepare, n.k.preprepare(t, 0, view(10, 0), a))
			n.importHead(a.Header)
			n.loseHead(head)
			n.boot()
			n.prepares(a, 0, 2)
			r := n.r
			n.crash()
			recs, _, err := wal.ReadAll(n.fs, "/wal")
			if err != nil {
				t.Fatal(err)
			}
			log, _, err := wal.Open(n.fs, "/changed", wal.Options{})
			if err != nil {
				t.Fatal(err)
			}
			changed := 0
			for _, rec := range recs {
				if rec.Kind == walRunStart {
					b, _, err := decodeRunnerBoundary(rec)
					if err != nil {
						t.Fatal(err)
					}
					if b.From.Cmp(types.HeightFromUint64(10)) == 0 {
						changed++
						c.change(n, &b)
						if rec, err = r.encodeRunnerBoundary(walRunStart, b); err != nil {
							t.Fatal(err)
						}
					}
				}
				if _, err := log.Append(rec); err != nil {
					t.Fatal(err)
				}
			}
			if changed != 1 {
				t.Fatalf("%d run starts", changed)
			}
			if err := log.Sync(); err != nil {
				t.Fatal(err)
			}
			r.d.WAL = log
			plan, err := r.planReplay(types.HeightFromUint64(10))
			if err != nil {
				t.Fatal(err)
			}
			if got := plan.untilEnd < len(plan.steps); got != c.goesOn {
				t.Errorf("%d steps, %d before the end of the height, goes on %t, want %t", len(plan.steps), plan.untilEnd, got, c.goesOn)
			}
		})
	}
}

// TestReplayTries: the number of tries is bounded and logged.
func TestReplayTries(t *testing.T) {
	for _, c := range replayLogs {
		t.Run(c.name, func(t *testing.T) {
			n := atHeight10(t)
			head := n.chain.head
			c.run(t, n, head, block(t, 10, 1, n.k.addrs[0], codec.BlockHash(head)))
			var out bytes.Buffer
			n.logger = slog.New(slog.NewJSONHandler(&out, nil))
			n.boot()
			var line struct {
				Tries, Dropped, Steps, Replayed int
				Complete                        bool
			}
			found := false
			for _, l := range bytes.Split(out.Bytes(), []byte("\n")) {
				if bytes.Contains(l, []byte("several runs of one height")) {
					if err := json.Unmarshal(l, &line); err != nil {
						t.Fatal(err)
					}
					found = true
				}
			}
			if want := map[string]int{"cut step before a run": 2, "lost block, one run": 1, "lost block, two runs": 1}[c.name]; found != (want > 0) || line.Tries != want || found && !line.Complete {
				t.Errorf("logged %t: %+v, want %d tries", found, line, want)
			}
			if !n.r.LastReplay().Replayed {
				t.Error("not replayed")
			}
		})
	}
}
