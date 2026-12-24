package runner

import (
	"bytes"
	"encoding/json"
	"errors"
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
		"next height": func(n *tnode) {
			n.noJournal = true
			n.nextHeight = &NextHeightLimits{Entries: 4, Bytes: 1 << 20, PerPeer: 4, PerSource: 4}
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

// TestReplayPastACutStepAndAnotherHeight: a crash cut the last step of a run
// short, and the node then started at the next height before the application
// lost its last block. That start does not show that the step was complete.
func TestReplayPastACutStepAndAnotherHeight(t *testing.T) {
	for _, above := range []int{1, 2} {
		t.Run(fmt.Sprintf("%d starts above", above), func(t *testing.T) {
			n := atHeight10(t)
			head := n.chain.head
			a := block(t, 10, 1, n.k.addrs[0], codec.BlockHash(head))
			reachPrepared(t, n, a)
			n.crash()
			n.cutLastOwn(codec.CodeCommit)
			for range above {
				n.chain.head = a.Header
				n.boot()
				n.crash()
			}
			n.chain.head = head
			n.boot()
			if info, v := n.r.LastReplay(), n.r.Vars(); !info.Replayed || v.State != consensus.Preprepared {
				t.Fatalf("start after the cut: %+v, %s", info, v.State)
			}
			n.prepares(a, 3)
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

// TestReplayPastAStepWithoutItsAnswer: the cut step is the one that validates
// a proposal, and the answer of the application did not reach the disk.
func TestReplayPastAStepWithoutItsAnswer(t *testing.T) {
	for _, lost := range []bool{false, true} {
		t.Run(fmt.Sprintf("lost block %t", lost), func(t *testing.T) {
			n := atHeight10(t)
			head := n.chain.head
			a := block(t, 10, 1, n.k.addrs[0], codec.BlockHash(head))
			if lost {
				n.importHead(a.Header)
				n.loseHead(head)
				n.boot()
			}
			propose := func() { n.deliver(0, codec.CodePreprepare, n.k.preprepare(t, 0, view(10, 0), a)) }
			propose()
			n.crash()
			n.cutLast(walEnv)
			n.boot()
			if v := n.r.Vars(); v.State != consensus.AcceptRequest {
				t.Fatalf("start after the cut: %s", v.State)
			}
			propose()
			n.prepares(a, 0, 2)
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

// TestShorterPlan: when a record behind the end of the height cannot be
// replayed, the start uses the records before the end, as the version before
// did, and warns. It does not refuse the start, and a message kept for the
// next height stays, because that one is read from the whole log.
func TestShorterPlan(t *testing.T) {
	const cut, unread = "wal replay of several runs of one height", "wal record behind the end of the height cannot be read; replaying the records before the end"
	for _, cause := range []string{cut, unread} {
		for name, profile := range runsProfiles() {
			t.Run(name+", "+cause, func(t *testing.T) {
				n := atHeight10(t, profile)
				k, head := n.k, n.chain.head
				a := block(t, 10, 1, k.addrs[0], codec.BlockHash(head))
				n.deliver(0, codec.CodePreprepare, k.preprepare(t, 0, view(10, 0), a))
				n.importHead(a.Header)
				n.loseHead(head)
				n.boot()
				shorter := n.image()
				if n.nextHeight != nil {
					n.deliver(2, codec.CodePrepare, k.vote(t, 2, codec.CodePrepare, view(11, 0), block(t, 11, 2, k.addrs[0], codec.BlockHash(a.Header))))
				}
				n.prepares(a, 0)
				longer := n.image()
				n.prepares(a, 2)
				if n.r.Vars().LockedRound == nil {
					t.Fatal("no lock")
				}
				if cause == unread {
					if _, err := n.log.Append(wal.Record{Format: walFormat, Kind: walOwnMsg, Body: []byte{1}}); err != nil {
						t.Fatal(err)
					}
					if err := n.log.Sync(); err != nil {
						t.Fatal(err)
					}
				}
				n.crash()
				if cause == cut {
					n.cutLastOwn(codec.CodeCommit)
				}
				var out bytes.Buffer
				n.logger = slog.New(slog.NewJSONHandler(&out, nil))
				n.boot()
				want, level := shorter, "WARN"
				if cause == cut && name == "default" {
					want, level = longer, "INFO"
				}
				if info := n.r.LastReplay(); !info.Replayed || info.Stopped != "" || !n.image().equal(want) {
					t.Errorf("replay %+v, core %+v, want %+v", info, n.image(), want)
				}
				lines := logLines(t, &out, cause)
				if len(lines) != 1 || lines[0]["level"] != level || (lines[0]["err"] != nil) != (level == "WARN") {
					t.Errorf("logged %v, want one line of level %s", lines, level)
				}
				if n.nextHeight != nil {
					if entries, _ := n.r.NextHeightUsage(); entries != 1 {
						t.Errorf("%d messages for the next height, want 1", entries)
					}
				}
				// The peers send their votes again.
				n.prepares(a, 0, 2)
				if n.r.Vars().LockedRound == nil || len(n.refused) != 0 {
					t.Errorf("lock %v, refused %#x", n.r.Vars().LockedRound, n.refused)
				}
				n.importHead(a.Header)
				if n.nextHeight != nil {
					if entries, _ := n.r.NextHeightUsage(); entries != 0 || n.r.Vars().View.Sequence.Cmp(types.HeightFromUint64(11)) != 0 {
						t.Errorf("%d messages for the next height left at %v", entries, n.r.Vars().View)
					}
				}
			})
		}
	}
}

// logLines returns the JSON log lines with the message msg.
func logLines(t *testing.T, out *bytes.Buffer, msg string) (lines []map[string]any) {
	t.Helper()
	for l := range bytes.Lines(out.Bytes()) {
		var line map[string]any
		if err := json.Unmarshal(l, &line); err != nil {
			t.Fatal(err)
		}
		if line["msg"] == msg {
			lines = append(lines, line)
		}
	}
	return lines
}

// TestCutOfAStep: which failed step counts as cut by the crash. The own
// message is the last record of a step, and a step has at most one.
func TestCutOfAStep(t *testing.T) {
	short := fmt.Errorf("step: %w", errReplayShort)
	noOwn := fmt.Errorf("step: %w", ownShortError{codec.CodeCommit})
	other := errors.New("other own message")
	sent := []ownRec{{Code: uint64(codec.CodePrepare), Payload: []byte{1}}}
	for _, c := range []struct {
		name string
		step walStep
		err  error
		want bool
	}{
		{"inside a run", walStep{end: runGoesOn}, short, false},
		{"answer missing before a run", walStep{end: runJoined}, short, true},
		{"own message missing before a run", walStep{end: runJoined}, noOwn, true},
		{"other message before a run", walStep{end: runJoined}, other, false},
		{"answer missing, own message there", walStep{end: runJoined, own: sent}, short, false},
		{"last of one run", walStep{end: runLast}, other, true},
		{"last of one run, own message there", walStep{end: runLast, own: sent}, short, true},
	} {
		if got := c.step.cut(c.err); got != c.want {
			t.Errorf("%s: cut %t, want %t", c.name, got, c.want)
		}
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

// restoreNode is a node that records the sources of its starts. Every process
// has a journal run of its own.
type restoreNode struct {
	*tnode
	writer *journal.FileWriter
	runs   int
}

// restoreLimits are more than the tests here need.
var restoreLimits = journal.CoreSourceLimits{Records: 4096, Runs: 16, Steps: 4096, Environments: 4096, Outputs: 16384, Bytes: 32 << 20}

func newRestoreNode(t *testing.T, profile func(*tnode)) *restoreNode {
	t.Helper()
	n := &restoreNode{tnode: newTNode(t, newKeys(t, 4), 1)}
	profile(n.tnode)
	n.noJournal = true
	return n
}

func (n *restoreNode) start() error {
	n.t.Helper()
	n.runs++
	core := journal.CoreOptions{Self: n.opts.Self, Improvements: uint64(n.opts.Improvements), BacklogLimit: uint64(n.opts.BacklogLimit), TimerTrace: journal.TimerTraceVersion,
		ChainConfig: []byte(`{"anzeon":{"wbft":{"requestTimeoutSeconds":2,"blockPeriodSeconds":1,"epochLength":1099511627776,"proposerPolicy":0}}}`)}
	if o := n.opts.RoundChangeRetry; o != nil {
		core.RoundChangeRetry = &journal.RoundChangeRetryOptions{Profile: journal.RoundChangeRetryProfile, MaxIntervalMs: o.MaxIntervalMs}
	}
	w, err := journal.Open(journal.Options{FS: n.jfs, Dir: "/runs", Synchronous: true}, journal.Identity{Run: fmt.Sprintf("run-%d", n.runs), Core: core})
	if err != nil {
		n.t.Fatal(err)
	}
	n.writer = w
	o := &restoreRecorder{receiveDispositionRecorder{writer: w}}
	n.walReadSources, n.coreSteps, n.timerSources, n.internalSources, n.inboxSources, n.signerCalls = o, o, o, o, o, o
	n.walReadSourceLimits = wal.ReadSourceLimits{Frames: 1024, Bytes: 8 << 20}
	n.signerSources = &privval.SourceOptions{Namespace: o.CaptureRun(), Records: 1024, Bytes: 8 << 20, Observe: func(source privval.Source) {
		w.Put(journal.Record{Body: &journal.SignerRec{Source: source, Mono: uint64(n.clock.Mono()), WallNs: uint64(n.clock.Now().UnixNano())}})
	}}
	return n.tryBoot()
}

func (n *restoreNode) boot() {
	n.t.Helper()
	if err := n.start(); err != nil {
		n.t.Fatal(err)
	}
}

func (n *restoreNode) crash() {
	n.t.Helper()
	n.tnode.crash()
	if err := n.writer.Close(); err != nil {
		n.t.Fatal(err)
	}
}

// records returns the journal and the places of its restore records.
func (n *restoreNode) records() (records []journal.Record, restores []int) {
	n.t.Helper()
	records, err := journal.ReadAll(n.jfs, "/runs")
	if err != nil {
		n.t.Fatal(err)
	}
	for i, r := range records {
		if _, ok := r.Body.(*journal.RestoreRec); ok {
			restores = append(restores, i)
		}
	}
	return records, restores
}

// TestRestoreSourcesOfSeveralRuns: the independent check follows a replay of
// several runs, and only such a replay has the second record version.
func TestRestoreSourcesOfSeveralRuns(t *testing.T) {
	// A bad record ends the steps behind the lost block; the cut step is one
	// from before it.
	bad := func(kind uint8) func(*restoreNode, *types.Header, *types.Block) {
		return func(n *restoreNode, head *types.Header, a *types.Block) {
			n.deliver(0, codec.CodePreprepare, n.k.preprepare(n.t, 0, view(10, 0), a))
			n.prepares(a, 0, 2)
			n.crash()
			n.cutLastOwn(codec.CodeCommit)
			n.boot()
			n.prepares(a, 3)
			n.importHead(a.Header)
			n.crash()
			n.chain.head = head
			n.boot()
			n.deliver(3, codec.CodeCommit, n.k.vote(n.t, 3, codec.CodeCommit, view(10, 0), a))
			if _, err := n.log.Append(wal.Record{Format: walFormat, Kind: kind, Body: []byte{1}}); err != nil {
				n.t.Fatal(err)
			}
			if err := n.log.Sync(); err != nil {
				n.t.Fatal(err)
			}
			n.crash()
		}
	}
	for _, c := range []struct {
		name     string
		versions []uint64
		strict   bool // the profiles that refuse a start after a failed replay start too
		lock     bool
		run      func(n *restoreNode, head *types.Header, a *types.Block)
	}{
		{"one run after another", []uint64{1, 1, 1}, true, true, func(n *restoreNode, _ *types.Header, a *types.Block) {
			n.deliver(0, codec.CodePreprepare, n.k.preprepare(n.t, 0, view(10, 0), a))
			n.prepares(a, 0, 2)
			n.crash()
		}},
		{"lost block", []uint64{1, 1, 2, 2}, true, true, func(n *restoreNode, head *types.Header, a *types.Block) {
			n.deliver(0, codec.CodePreprepare, n.k.preprepare(n.t, 0, view(10, 0), a))
			n.importHead(a.Header)
			n.crash()
			n.chain.head = head
			n.boot()
			n.prepares(a, 0, 2)
			n.crash()
		}},
		{"cut step", []uint64{1, 1, 2, 2}, false, true, func(n *restoreNode, _ *types.Header, a *types.Block) {
			n.deliver(0, codec.CodePreprepare, n.k.preprepare(n.t, 0, view(10, 0), a))
			n.prepares(a, 0, 2)
			n.crash()
			n.cutLastOwn(codec.CodeCommit)
			n.boot()
			n.prepares(a, 3)
			n.crash()
		}},
		{"cut step and a start at another height", []uint64{1, 1, 1, 2, 2}, false, true, func(n *restoreNode, head *types.Header, a *types.Block) {
			n.deliver(0, codec.CodePreprepare, n.k.preprepare(n.t, 0, view(10, 0), a))
			n.prepares(a, 0, 2)
			n.crash()
			n.cutLastOwn(codec.CodeCommit)
			n.chain.head = a.Header
			n.boot()
			n.crash()
			n.chain.head = head
			n.boot()
			n.prepares(a, 3)
			n.crash()
		}},
		// The profiles that drop no step replay the records before the end.
		{"cut step behind a lost block", []uint64{1, 1, 2, 2}, true, false, func(n *restoreNode, head *types.Header, a *types.Block) {
			n.deliver(0, codec.CodePreprepare, n.k.preprepare(n.t, 0, view(10, 0), a))
			n.importHead(a.Header)
			n.crash()
			n.chain.head = head
			n.boot()
			n.prepares(a, 0, 2)
			n.crash()
			n.cutLastOwn(codec.CodeCommit)
		}},
		{"cut step before and a bad message record behind a lost block", []uint64{1, 1, 2, 2, 2}, false, true, bad(walOwnMsg)},
		{"cut step before and a bad input record behind a lost block", []uint64{1, 1, 2, 2, 2}, false, true, bad(walInput)},
		// A version that asked the environment less left this log.
		{"step without its answer but with its message", []uint64{1, 1, 2, 2}, true, false, func(n *restoreNode, head *types.Header, a *types.Block) {
			n.prepares(a, 0)
			n.importHead(a.Header)
			n.crash()
			n.chain.head = head
			n.boot()
			n.deliver(0, codec.CodePreprepare, n.k.preprepare(n.t, 0, view(10, 0), a))
			n.crash()
			n.removeLast(walEnv)
		}},
	} {
		for name, profile := range runsProfiles() {
			// The check does not support the messages for the next height.
			if name != "default" && !c.strict || name == "next height" {
				continue
			}
			t.Run(c.name+", "+name, func(t *testing.T) {
				n := newRestoreNode(t, profile)
				head := n.chain.head
				n.chain.head = block(t, 8, 0, n.k.addrs[2], types.Hash{}).Header
				n.boot()
				n.importHead(head)
				c.run(n, head, block(t, 10, 1, n.k.addrs[0], codec.BlockHash(head)))
				n.boot()
				n.crash()
				n.boot()
				if got := n.r.Vars().LockedRound != nil; got != c.lock {
					t.Fatalf("lock %t, want %t", got, c.lock)
				}
				n.crash()
				records, restores := n.records()
				var versions []uint64
				for _, i := range restores {
					versions = append(versions, records[i].Body.(*journal.RestoreRec).Version)
				}
				if !slices.Equal(versions, c.versions) {
					t.Errorf("record versions %v, want %v", versions, c.versions)
				}
				report, err := journal.CheckRestoreSources(records, restoreLimits)
				if err != nil || report.Status != "consistent" || report.Runs != uint64(len(c.versions)) {
					t.Fatalf("check %+v: %v", report, err)
				}
				// The check of a record with the other version fails.
				for _, i := range restores {
					changed := *records[i].Body.(*journal.RestoreRec)
					changed.Version = 3 - changed.Version
					other := slices.Clone(records)
					other[i].Body = &changed
					if report, err := journal.CheckRestoreSources(other, restoreLimits); err == nil || report.Status != "inconsistent" {
						t.Errorf("version %d of a start with replay %d accepted: %+v", changed.Version, changed.Replayed, report)
					}
				}
			})
		}
	}
}

// TestRestoreSourcesWithoutADroppedStep: a profile that refuses a start after
// a failed replay drops no step, so a record that says so is refused, in both
// record versions.
func TestRestoreSourcesWithoutADroppedStep(t *testing.T) {
	for name, profile := range runsProfiles() {
		if name == "default" || name == "next height" {
			continue
		}
		t.Run(name, func(t *testing.T) {
			n := newRestoreNode(t, profile)
			head := n.chain.head
			n.chain.head = block(t, 8, 0, n.k.addrs[2], types.Hash{}).Header
			n.boot()
			n.importHead(head)
			reachPrepared(t, n.tnode, block(t, 10, 1, n.k.addrs[0], codec.BlockHash(head)))
			n.crash()
			n.cutLastOwn(codec.CodeCommit)
			if err := n.start(); err == nil {
				t.Fatal("start after a cut step")
			}
			n.crash()
			// The start that drops the step is the one on a log without it.
			n.cutLast(walInput)
			n.boot()
			n.crash()
			records, restores := n.records()
			if len(restores) != 3 {
				t.Fatalf("%d starts", len(restores))
			}
			refused, without := *records[restores[1]].Body.(*journal.RestoreRec), records[restores[2]].Body.(*journal.RestoreRec)
			records = slices.Clone(records[:restores[1]+1])
			if refused.Installed != 0 || len(refused.Attempts) != 1 || len(without.Attempts) != 1 || refused.Version != journal.RestoreSourceVersion {
				t.Fatalf("refused start %+v", refused)
			}
			refused.Attempts = append(slices.Clone(refused.Attempts), without.Attempts[0])
			refused.Installed, refused.Replayed, refused.Steps = 1, 1, without.Steps
			refused.Snapshot, refused.Generations, refused.Own = without.Snapshot, without.Generations, without.Own
			for refused.Version = range journal.RestoreRunsSourceVersion + 1 {
				if refused.Version == 0 {
					continue
				}
				records[restores[1]].Body = &refused
				if report, err := journal.CheckRestoreSources(records, restoreLimits); err == nil || report.Reason != "unexpected_restore_retry" {
					t.Errorf("version %d: a dropped step accepted: %+v, %v", refused.Version, report, err)
				}
			}
		})
	}
}

// TestReplayEndsAtAnotherStart: a run start of the height behind its end
// continues the plan only when head, validators and prior source are those
// the plan started from.
func TestReplayEndsAtAnotherStart(t *testing.T) {
	const startAbove = "same, with a start at the next height in between"
	for _, c := range []struct {
		name   string
		change func(n *tnode, b *boundaryRec)
		goesOn bool
	}{
		{"same", func(*tnode, *boundaryRec) {}, true},
		{startAbove, func(*tnode, *boundaryRec) {}, true},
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
			if c.name == startAbove {
				n.crash()
				n.boot()
			}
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
			// Records of the same run follow the step before the end.
			if c.goesOn && plan.steps[plan.untilEnd-1].end != runGoesOn {
				t.Error("the step before the end of the height counts as cut")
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
