//go:build wbft_faults

package sim

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math/big"
	"math/rand/v2"
	"os"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/codec/rlp"
	"github.com/0xmhha/wbft/conformance/stepdriver"
	"github.com/0xmhha/wbft/consensus"
	"github.com/0xmhha/wbft/consensus/privval"
	"github.com/0xmhha/wbft/consensus/runner"
	"github.com/0xmhha/wbft/consensus/wal"
	"github.com/0xmhha/wbft/internal/faultpoint"
	"github.com/0xmhha/wbft/observe/journal"
	"github.com/0xmhha/wbft/observe/logcat"
	"github.com/0xmhha/wbft/types"
)

// oneHeight keeps the nodes of a simulation at one height and crashes one of
// them there several times. All messages are honest; the test only loses
// some: until the last crash, no node gets a COMMIT of the height, except
// the node ahead, which decides the block and hands it to the crashing node
// when the seed asks for the loss of the block.
type oneHeight struct {
	s      *simulation
	r      *rand.Rand
	n      *node // crashes
	ahead  *node // decides the height; nil without the loss of the block
	height uint64

	starts   int  // still to do
	entered  bool // the node reached the height
	released bool // nothing is lost any more
	give     bool // the node may get the block of the height
	point    string
	hit      int
	run      int // incarnation the plan below belongs to

	last  string // the point of the last crash
	vars  *wantVars
	log   *bytes.Buffer             // log lines of all nodes
	sent  map[sentKey][]sentMessage // different messages, in order
	votes []signedVote              // every vote the signers signed
	vote  signedVote                // the vote that the signer of n works on
	// retries holds the views for which a node sent a ROUND-CHANGE with a
	// prepared block of the same round.
	retries map[*node]map[string]bool
	lost    bool // the lock, in a case that is known to lose it
	stats   oneHeightStats
}

type oneHeightStats struct {
	seeds, starts, losses, afterLoss, refusedStarts, killed int
	above, restores                                         int // starts at the next height, starts that the check of the journal followed
	runs, cut, shorter, lostLocks                           int // replays of several runs
	locks, vars, steps, resent, newer, retries              int // comparisons
	unlogged, refused                                       int // signatures
	points                                                  map[string]int
}

func (a *oneHeightStats) add(b oneHeightStats) {
	a.seeds++
	a.starts += b.starts
	a.losses += b.losses
	a.afterLoss += b.afterLoss
	a.refusedStarts += b.refusedStarts
	a.killed += b.killed
	a.above += b.above
	a.restores += b.restores
	a.runs += b.runs
	a.cut += b.cut
	a.shorter += b.shorter
	a.lostLocks += b.lostLocks
	a.locks += b.locks
	a.vars += b.vars
	a.steps += b.steps
	a.resent += b.resent
	a.newer += b.newer
	a.retries += b.retries
	a.unlogged += b.unlogged
	a.refused += b.refused
	for p, k := range b.points {
		a.points[p] += k
	}
}

func (a oneHeightStats) String() string {
	return fmt.Sprintf(`%d seeds, %d starts in one height, %d with the loss of its block, %d later ones, %d refused, %d at the next height in between; %d crashes of the process only; crashes %v
	%d replays of several runs, %d cut steps dropped, %d with the shorter plan, %d of these without a lock that the log holds
	%d starts with a lock in the log, %d cores compared, %d journal steps replayed, %d starts checked with their sources
	%d messages sent again, %d ROUND-CHANGEs with a newer prepared block than before, %d with one of their own round, all from the retry timer; %d votes refused by the signer, %d of these for a vote it signed and the log does not hold`,
		a.seeds, a.starts, a.losses, a.afterLoss, a.refusedStarts, a.above, a.killed, a.points,
		a.runs, a.cut, a.shorter, a.lostLocks, a.locks, a.vars, a.steps, a.restores, a.resent, a.newer, a.retries, a.refused, a.unlogged)
}

// sentKey is a signer and a view.
type sentKey struct {
	node       types.Address
	code       uint64
	seq, round string
}

type sentMessage struct {
	*codec.Message
	payload []byte
}

// signedVote is a vote that a signer signed. A crash after the signer stored
// the vote leaves it without a signature here.
type signedVote struct {
	node types.Address
	code codec.Code
	view types.View
	sig  []byte
}

// wantVars are the variables of the core at a crash that followed the log
// record of an own message.
type wantVars struct {
	head uint64
	json []byte
}

// ownMessage is the log record of an own message (kind 4).
type ownMessage struct {
	Code    uint64
	Payload []byte
	Refused uint64
	Seq     *big.Int
	Round   *big.Int
}

func newOneHeight(s *simulation, log *bytes.Buffer, r *rand.Rand, loss bool) *oneHeight {
	o := &oneHeight{s: s, r: r, height: uint64(2 + r.IntN(3)), starts: 1 + r.IntN(3), log: log, sent: map[sentKey][]sentMessage{}, retries: map[*node]map[string]bool{}, stats: oneHeightStats{points: map[string]int{}}}
	i := r.IntN(len(s.nodes))
	o.n = s.nodes[i]
	if loss {
		o.starts = 2 + r.IntN(2)
		o.ahead = s.nodes[(i+1+r.IntN(len(s.nodes)-1))%len(s.nodes)]
	}
	s.probe = probe{crash: o.crash, signing: o.signing, signed: o.signed, sent: o.send, lostMessage: o.lostMessage, lostBlock: o.lostBlock}
	s.l.after(0, o.watch)
	return o
}

func (o *oneHeight) lostMessage(dst *node, code uint64, payload []byte) bool {
	if o.released || dst == o.ahead || codec.Code(code) != codec.CodeCommit {
		return false
	}
	m, err := codec.DecodeMessage(codec.CodeCommit, payload)
	return err == nil && m.View.Sequence.Cmp(types.HeightFromUint64(o.height)) == 0
}

func (o *oneHeight) lostBlock(from, dst *node, b *types.Block) bool {
	if o.released || index(b.Header) != o.height {
		return false
	}
	return dst != o.n || from != o.ahead || !o.give
}

// watch waits for the node to reach the height.
func (o *oneHeight) watch() {
	if o.n.head()+1 == o.height && o.n.alive {
		o.entered = true
		o.next()
		return
	}
	o.s.l.after(time.Millisecond, o.watch)
}

// next chooses the next crash of the running node.
func (o *oneHeight) next() {
	o.point, o.hit, o.give, o.run = "", 0, false, o.n.inc
	run := o.n.inc
	at := ms(o.r, 20, 6000)
	if o.ahead != nil && (o.starts <= 1 && o.stats.losses == 0 || o.r.IntN(2) == 0) {
		// The node gets the block of the height and crashes right after.
		o.s.l.after(at, func() { o.give = o.give || o.run == run && !o.released })
		switch o.r.IntN(3) {
		case 0:
			o.point = faultpoint.EndHeightBefore
		case 1:
			o.point = faultpoint.EndHeightAfter
		default:
			o.imported(run)
		}
		at = 10 * time.Second
	} else if o.r.IntN(5) > 0 {
		points := []string{faultpoint.PrivvalBeforePersist, faultpoint.PrivvalAfterPersist, faultpoint.WALBeforeOwnMsg,
			faultpoint.WALAfterOwnMsg, faultpoint.SendBefore, faultpoint.SendAfter}
		o.point, o.hit = points[o.r.IntN(len(points))], o.r.IntN(3)
	}
	o.s.l.after(at, func() {
		if o.n.alive && o.n.inc == run {
			o.down("time")
			o.n.crash()
		}
	})
}

// imported crashes the node a little after it took over the block.
func (o *oneHeight) imported(run int) {
	switch {
	case !o.n.alive || o.n.inc != run:
	case o.n.head() < o.height:
		o.s.l.after(time.Millisecond, func() { o.imported(run) })
	default:
		o.s.l.after(ms(o.r, 0, 3), func() {
			if o.n.alive && o.n.inc == run {
				o.down("after import")
				o.n.crash()
			}
		})
	}
}

func (o *oneHeight) crash(n *node, point string) bool {
	if n != o.n || !o.entered || o.run != n.inc || point != o.point {
		return false
	}
	if o.hit > 0 {
		o.hit--
		return false
	}
	if point == faultpoint.WALAfterOwnMsg || point == faultpoint.SendBefore || point == faultpoint.SendAfter {
		o.vars = &wantVars{n.head(), o.varsJSON()}
	}
	if point == faultpoint.PrivvalAfterPersist {
		o.votes = append(o.votes, o.vote)
	}
	o.down(point)
	return true
}

// down plans what follows a crash. A crash loses the records since the last
// sync, or it happens while the log writes them: a power loss then keeps a
// random part of them, the end of the process alone keeps all.
func (o *oneHeight) down(point string) {
	o.lose()
	o.run, o.give, o.last = 0, false, point
	o.stats.points[point]++
	o.s.l.after(ms(o.r, 5, 1500), o.restart)
}

// lose chooses which records since the last sync the crash loses. The journal
// is not under test: it stays, so that every run can be checked at the end.
func (o *oneHeight) lose() {
	if o.n.alive {
		if err := o.n.jw.Sync(); err != nil {
			o.s.violate("test", o.n.v.address, "sync the journal: %v", err)
		}
	}
	if k := o.r.IntN(3); o.n.alive && k > 0 {
		err := o.n.log.Flush()
		if k == 2 && err == nil {
			o.stats.killed++
			err = o.n.log.Sync()
		}
		if err != nil {
			o.s.violate("test", o.n.v.address, "%v", err)
		}
	}
}

// loseHead takes the newest block away, as a crash before the application
// wrote it.
func (a *app) loseHead() {
	h := index(a.chain.head.Header)
	delete(a.chain.byHash, codec.BlockHash(a.chain.head.Header))
	delete(a.chain.byNum, h)
	a.chain.head = a.chain.byNum[h-1]
}

// startAbove lets the application of the node take over the block of the
// height while the node is down. The node then starts at the next height, and
// its log has no end of this one. It crashes soon and loses the block.
func (o *oneHeight) startAbove() bool {
	n := o.n
	if o.ahead == nil || n.head()+1 != o.height || o.r.IntN(3) > 0 {
		return false
	}
	b := o.ahead.app.chain.byNum[o.height]
	if b == nil {
		return false
	}
	if err := n.app.importBlock(b, "synced"); err != nil {
		o.s.violate("test", n.v.address, "%v", err)
	}
	o.stats.above++
	n.start()
	o.s.l.after(ms(o.r, 1, 300), func() {
		if n.alive {
			o.lose()
			n.crash()
		}
		o.s.l.after(ms(o.r, 5, 1500), o.restart)
	})
	return true
}

func (o *oneHeight) restart() {
	if o.startAbove() {
		return
	}
	n := o.n
	if last, ok := n.signer.LastHeight(); n.head() == o.height && ok && last.Cmp(types.HeightFromUint64(o.height)) <= 0 && o.ahead != nil {
		n.app.loseHead()
		o.stats.losses++
	} else if o.stats.losses > 0 {
		o.stats.afterLoss++
	}
	o.starts--
	o.stats.starts++
	round, digest := o.loggedCommit()
	failures, lines := len(o.s.viol), o.log.Len()
	n.start()
	if !n.alive && len(o.s.viol) == failures+1 && o.refused(o.s.viol[failures]) {
		o.s.viol = o.s.viol[:failures]
		o.stats.refusedStarts++
		o.starts = 0
	}
	if n.alive && n.head()+1 == o.height {
		o.check(round, digest, string(o.log.Bytes()[lines:]))
	}
	o.vars = nil
	if o.starts > 0 && n.head()+1 == o.height {
		if n.alive {
			o.next()
		} else {
			o.down("start")
		}
		return
	}
	o.s.l.after(ms(o.r, 0, 6000), func() { o.released = true })
}

// refused reports a start that the profile of the node refuses: the crash cut
// the records of the last step short.
func (o *oneHeight) refused(v Violation) bool {
	switch o.last {
	case faultpoint.SendBefore, faultpoint.SendAfter, faultpoint.WALAfterOwnMsg:
		return false
	}
	return o.bindsPrior() && v.Kind == "start" && strings.Contains(v.Detail, "the log does not hold")
}

// loggedCommit returns the round and block of the last own COMMIT of the
// height in the log.
func (o *oneHeight) loggedCommit() (round *types.Round, digest types.Hash) {
	o.ownMessages(func(m *codec.Message) {
		if m.Code == codec.CodeCommit && m.View.Sequence.Cmp(types.HeightFromUint64(o.height)) == 0 && (round == nil || m.View.Round.Cmp(*round) > 0) {
			round, digest = &m.View.Round, m.Digest
		}
	})
	return round, digest
}

// ownMessages calls f for every own message in the log that was not refused.
// The own message is the last record of its step.
func (o *oneHeight) ownMessages(f func(*codec.Message)) {
	recs, _, err := wal.ReadAll(o.n.fs, walDir)
	if err != nil {
		o.s.violate("test", o.n.v.address, "read the log: %v", err)
	}
	for i, rec := range recs {
		if i > 0 && recs[i-1].Kind == 4 && (rec.Kind == 3 || rec.Kind == 4) {
			o.s.violate("own_not_last", o.n.v.address, "record %d of kind %d behind an own message", i, rec.Kind)
		}
		var own ownMessage
		if rec.Kind != 4 {
			continue
		}
		err := rlp.DecodeStrict(rec.Body, &own)
		if err == nil && own.Refused == 0 {
			var m *codec.Message
			if m, err = codec.DecodeMessage(codec.Code(own.Code), own.Payload); err == nil {
				f(m)
			}
		}
		if err != nil {
			o.s.violate("test", o.n.v.address, "own message in the log: %v", err)
		}
	}
}

// check compares the core after a start with what the log held.
func (o *oneHeight) check(round *types.Round, digest types.Hash, log string) {
	v := o.n.r.Vars()
	o.lost = false
	if round != nil {
		o.stats.locks++
		if v.LockedRound == nil || v.LockedRound.Cmp(*round) < 0 || v.LockedRound.Cmp(*round) == 0 && *v.LockedBlock != digest {
			// Known limit: a profile that refuses a start after a failed
			// replay drops no cut step (Runner.replayRuns) and replays the
			// records from before the block only.
			m := runsLine.FindStringSubmatch(log)
			o.lost = o.bindsPrior() && m != nil && strings.Contains(m[4], "the log does not hold")
		}
		if o.lost {
			o.stats.lostLocks++
		} else if v.LockedRound == nil || v.LockedRound.Cmp(*round) < 0 || v.LockedRound.Cmp(*round) == 0 && *v.LockedBlock != digest {
			o.s.violate("lock_lost", o.n.v.address, "start %d at height %d, %d losses: lock %v, the log holds an own COMMIT of round %v", o.stats.starts, o.height, o.stats.losses, v.LockedRound, round)
		}
	}
	if w := o.vars; w != nil && w.head == o.n.head() {
		o.stats.vars++
		if got := o.varsJSON(); !bytes.Equal(got, w.json) {
			i := 0
			for i < min(len(got), len(w.json)) && got[i] == w.json[i] {
				i++
			}
			i = max(0, i-60)
			o.s.violate("other_core", o.n.v.address, "start %d at height %d: ...%.200s, before the crash ...%.200s", o.stats.starts, o.height, got[i:], w.json[i:])
		}
	}
}

// varsJSON returns the variables of the running core. A start does not bring
// back what the core of the first run knew of the height before (the late
// votes for its block), so this is left out.
func (o *oneHeight) varsJSON() []byte {
	v := *o.n.r.Vars()
	v.PriorRound, v.PriorProposal, v.ExtraPrepareSeals, v.ExtraCommitSeals = types.Round{}, nil, nil, nil
	b, err := json.Marshal(struct {
		Sequence, Round string
		Locked          string
		Vars            any
	}{v.View.Sequence.String(), v.View.Round.String(), fmt.Sprint(v.LockedRound), v})
	if err != nil {
		o.s.violate("test", o.n.v.address, "%v", err)
	}
	return b
}

// send checks every message that a node sends. A signer sends the same bytes
// for a view again, also after a crash. Only a ROUND-CHANGE may differ from
// the one before it: a retry that expired late arms the retry timer for the
// current round, and the node may have a newer prepared block when that timer
// expires (WBFT-SM-081 and WBFT-SM-090, an exception of WBFT-SM-087). The
// later message must then carry a strictly higher prepared round and its
// block, and the signer must have signed both: it signs another ROUND-CHANGE
// of a view when its prepared round is not below the one it signed before
// (FileSigner.SignVote). The prepared round of a ROUND-CHANGE is below its
// round, or equal to it when the retry timer sent it (WBFT-SM-090, see
// checkRetries).
// Nodes also pass on messages of others, always as they were sent.
func (o *oneHeight) send(n *node, code uint64, payload []byte) {
	v, err := consensus.RecoverWithDomain(codec.Code(code), payload, nil, nil)
	if err != nil {
		o.s.violate("test", n.v.address, "message of code %d: %v", code, err)
		return
	}
	k := sentKey{v.Source, code, v.Msg.View.Sequence.String(), v.Msg.View.Round.String()}
	sent := o.sent[k]
	if p := v.Msg.PreparedRound; code == uint64(codec.CodeRoundChange) && v.Source == n.v.address && p != nil && p.Cmp(v.Msg.View.Round) >= 0 {
		if p.Cmp(v.Msg.View.Round) > 0 {
			o.s.violate("prepared_round", v.Source, "view (%s, %s) prepared %v", k.seq, k.round, p)
		}
		if o.retries[n] == nil {
			o.retries[n] = map[string]bool{}
		}
		o.retries[n][fmt.Sprint(v.Msg.View)] = false
	}
	same := func(m sentMessage) bool { return bytes.Equal(m.payload, payload) }
	switch {
	case v.Source != n.v.address:
		if !slices.ContainsFunc(sent, same) {
			o.s.violate("other_bytes", n.v.address, "code %d view (%s, %s) of %s passed on", code, k.seq, k.round, v.Source)
		}
		return
	case len(sent) > 0 && same(sent[len(sent)-1]):
		o.stats.resent++
		return
	case !slices.ContainsFunc(o.votes, func(w signedVote) bool { return w.node == v.Source && bytes.Equal(w.sig, v.Msg.Signature) }):
		o.s.violate("other_bytes", v.Source, "code %d view (%s, %s) without a signature of the signer", code, k.seq, k.round)
	case len(sent) > 0 && newerPrepared(sent[len(sent)-1].Message, v.Msg):
		o.stats.newer++
	case len(sent) > 0:
		o.s.violate("other_bytes", v.Source, "code %d view (%s, %s) prepared %v, before %v", code, k.seq, k.round, v.Msg.PreparedRound, sent[len(sent)-1].PreparedRound)
	}
	o.sent[k] = append(sent, sentMessage{v.Msg, bytes.Clone(payload)})
}

// checkRetries replays the journal of every node that sent a ROUND-CHANGE with
// a prepared block of its own round, and checks that its retry timer sent it
// (WBFT-SM-090).
func (o *oneHeight) checkRetries(res *Result) error {
	for n, views := range o.retries {
		err := o.trace(n, res, func(s stepdriver.StepResult) error {
			for _, out := range s.Outputs {
				b, ok := out.(consensus.Broadcast)
				if !ok || b.Msg.Code != codec.CodeRoundChange || b.Msg.PreparedRound == nil || b.Msg.PreparedRound.Cmp(b.Msg.View.Round) < 0 {
					continue
				}
				if in, ok := s.Input.(consensus.Timeout); !ok || in.Kind != consensus.RetryTimer {
					return fmt.Errorf("engine run %d step %d: %T sent the ROUND-CHANGE of view %v with a prepared block of its round", s.EngineRun, s.Step, s.Input, b.Msg.View)
				}
				if view := fmt.Sprint(b.Msg.View); !views[view] {
					views[view] = true
					o.stats.retries++
				}
			}
			return nil
		})
		if err != nil {
			return fmt.Errorf("node %s: %w", n.v.address, err)
		}
		for view, found := range views {
			if !found {
				return fmt.Errorf("node %s: no step sent the ROUND-CHANGE of view %s with a prepared block of its round", n.v.address, view)
			}
		}
	}
	return nil
}

// newerPrepared reports whether m is a ROUND-CHANGE with a newer prepared
// block than old, another ROUND-CHANGE of the view.
func newerPrepared(old, m *codec.Message) bool {
	return m.Code == codec.CodeRoundChange && m.PreparedRound != nil && m.PreparedBlock != nil && codec.BlockHash(m.PreparedBlock.Header) == m.PreparedDigest &&
		(old.PreparedRound == nil || m.PreparedRound.Cmp(*old.PreparedRound) > 0)
}

func TestNewerPrepared(t *testing.T) {
	block := func(n uint64) *types.Block {
		return &types.Block{Header: &types.Header{Number: types.HeightFromUint64(n)}}
	}
	change := func(round int, b *types.Block) *codec.Message {
		m := &codec.Message{Code: codec.CodeRoundChange, PreparedBlock: b}
		if round >= 0 {
			r := types.RoundFromUint64(uint64(round))
			m.PreparedRound = &r
		}
		if b != nil {
			m.PreparedDigest = codec.BlockHash(b.Header)
		}
		return m
	}
	other := change(2, block(1))
	other.PreparedDigest = types.Hash{1}
	prepare := change(2, block(1))
	prepare.Code = codec.CodePrepare
	for _, c := range []struct {
		name   string
		old, m *codec.Message
		want   bool
	}{
		{"first block", change(-1, nil), change(0, block(1)), true},
		{"higher round", change(0, block(1)), change(2, block(1)), true},
		{"same round, other block", change(2, block(1)), change(2, block(2)), false},
		{"lower round", change(2, block(1)), change(0, block(1)), false},
		{"block gone", change(2, block(1)), change(-1, nil), false},
		{"none in both", change(-1, nil), change(-1, nil), false},
		{"round without its block", change(0, block(1)), change(2, nil), false},
		{"round with another block", change(0, block(1)), other, false},
		{"other code", change(0, block(1)), prepare, false},
	} {
		if got := newerPrepared(c.old, c.m); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

func (o *oneHeight) signing(n *node, m *codec.Message) {
	if n == o.n {
		o.vote = signedVote{node: n.v.address, code: m.Code, view: m.View}
	}
}

// signed notes the votes that the signers signed, and checks that a signer
// refuses a vote only for one that it signed and the log does not hold: the
// crash came between the two.
func (o *oneHeight) signed(n *node, req privval.VoteRequest, signature []byte, err error) {
	if err == nil {
		o.votes = append(o.votes, signedVote{n.v.address, req.Msg.Code, req.Msg.View, bytes.Clone(signature)})
		return
	}
	if !privval.IsRefusal(err) {
		return
	}
	o.stats.refused++
	if n == o.n {
		logged := map[string]bool{}
		o.ownMessages(func(m *codec.Message) { logged[string(m.Signature)] = true })
		for _, w := range o.votes {
			if w.node == n.v.address && w.view.Sequence.Cmp(req.Msg.View.Sequence) == 0 && !logged[string(w.sig)] &&
				(w.code == req.Msg.Code && w.view.Round.Cmp(req.Msg.View.Round) == 0 || w.code == codec.CodeCommit && req.Msg.Code == codec.CodeRoundChange) {
				o.stats.unlogged++
				return
			}
		}
		if o.lost {
			return
		}
	}
	o.s.violate("refused", n.v.address, "code %d view (%s, %s): %v", req.Msg.Code, req.Msg.View.Sequence, req.Msg.View.Round, err)
}

// replayJournal feeds the journal of the crashing node to a new core, as
// wbft-replay does.
func (o *oneHeight) replayJournal(res *Result) error {
	return o.trace(o.n, res, func(s stepdriver.StepResult) error {
		o.stats.steps++
		if !s.Match {
			return fmt.Errorf("engine run %d step %d: other outputs", s.EngineRun, s.Step)
		}
		own := 0
		for _, out := range s.Outputs {
			if _, ok := out.(consensus.Broadcast); ok {
				own++
			}
		}
		if own > 1 {
			return fmt.Errorf("engine run %d step %d: %d own messages", s.EngineRun, s.Step, own)
		}
		return nil
	})
}

// trace feeds the journal of a node to a new core and calls f for every step.
func (o *oneHeight) trace(n *node, res *Result, f func(stepdriver.StepResult) error) error {
	src, err := NewChainSource(res.Chain)
	if err != nil {
		return err
	}
	r, err := journal.OpenReader(n.fs, journalDir)
	if err != nil {
		return err
	}
	if err := stepdriver.RunTrace(r, stepdriver.TraceOptions{Blocks: src}, f); err != nil {
		return fmt.Errorf("replay of the journal: %w", err)
	}
	return nil
}

// restoreSources writes what a start read and installed to the journal.
type restoreSources struct {
	run     string
	journal journal.Writer
}

func (r restoreSources) CaptureRun() string { return r.run }
func (r restoreSources) ObserveWALRead(s journal.WALReadRec) {
	r.journal.Put(journal.Record{Body: &s})
}
func (r restoreSources) ObserveRestore(s journal.RestoreRec) {
	r.journal.Put(journal.Record{Body: &s})
}

// checkRestores follows every start of the crashing node with the independent
// check of the journal.
func (o *oneHeight) checkRestores() error {
	// A start that is refused leaves its last records in the buffer.
	if err := o.n.jw.Sync(); err != nil {
		return err
	}
	records, err := journal.ReadAll(o.n.fs, journalDir)
	if err != nil {
		return err
	}
	if o.stats.refusedStarts > 0 {
		// The refused start is the last one, and has no core to compare.
		i := len(records) - 1
		for ; i >= 0; i-- {
			if _, ok := records[i].Body.(*journal.RestoreRec); ok {
				break
			}
		}
		if i < 0 || records[i].Body.(*journal.RestoreRec).Installed != 0 {
			return fmt.Errorf("no record of the refused start")
		}
		records = records[:i]
	}
	report, err := journal.CheckRestoreSources(records, journal.CoreSourceLimits{Records: 1 << 20, Runs: 1 << 10, Steps: 1 << 20, Environments: 1 << 20, Outputs: 1 << 20, Bytes: 1 << 30})
	if err != nil || report.Status != "consistent" {
		return fmt.Errorf("check of the restore sources: %+v, %v", report, err)
	}
	if want := o.n.inc - o.stats.refusedStarts; report.Runs != uint64(want) {
		return fmt.Errorf("check of the restore sources: %d starts, want %d", report.Runs, want)
	}
	o.stats.restores += int(report.Runs)
	return nil
}

func (o *oneHeight) bindsPrior() bool {
	return o.n.spec.Options.Improvements.Has(consensus.BindPriorHead)
}

var runsLine = regexp.MustCompile(`msg="wal replay of several runs of one height" .*steps=(\d+) steps_until_end=(\d+) dropped=(\d+) (err=.*)?tries=(\d+) .*complete=(\w+)`)

// countRuns reads the log lines of the replays of several runs.
func (o *oneHeight) countRuns() error {
	for _, m := range runsLine.FindAllStringSubmatch(o.log.String(), -1) {
		dropped, _ := strconv.Atoi(m[3])
		tries, _ := strconv.Atoi(m[5])
		o.stats.runs++
		o.stats.cut += dropped
		if m[4] != "" {
			o.stats.shorter++
		}
		// The default profile leaves out the cut steps, so the runs of one
		// height always fit together there.
		if tries > dropped+2 || tries > o.n.inc+3 || m[6] != "true" || m[4] != "" && !o.bindsPrior() {
			return fmt.Errorf("start with %s", m[0])
		}
	}
	return nil
}

// TestCrashAtFaultPointsInOneHeight crashes a node one to three times in one
// height at random points: before and after the signature, the log record and
// the sending of an own message, and between inputs. With an odd seed the
// node also takes over the block of the height from a node ahead, and its
// application loses the block in the crash. Some of these nodes start at the
// next height in between, because the application got the block while the node
// was down. Every run must keep the checks of the simulator (agreement, no
// second vote in a view, no replay that differs, progress), send no message
// with other bytes than the first time, and hold the lock after every start
// whose log holds the own COMMIT. The journal of the node must replay, and for
// one of five seeds the independent check must follow every start.
//
// The other nodes bind the seals of the height before to their head
// (bind_prior_head): some of them take over a block of another round than
// their own. One of four crashing nodes uses the option too. It drops no cut
// step: with one from before the block it refuses the start, and with a later
// one it starts without the lock of the later runs. This is the only case in
// which a lock may be missing.
func TestCrashAtFaultPointsInOneHeight(t *testing.T) {
	seeds := seedCount(t, 60)
	first := 0
	if v := os.Getenv("WBFT_SIM_FIRST_SEED"); v != "" {
		var err error
		if first, err = strconv.Atoi(v); err != nil {
			t.Fatal(err)
		}
	}
	keys := testValidators(t, 4)
	var mu sync.Mutex
	var failed []string
	total := oneHeightStats{points: map[string]int{}}
	profiles := map[bool]*oneHeightStats{false: {points: map[string]int{}}, true: {points: map[string]int{}}}
	next := first
	var wg sync.WaitGroup
	start := time.Now()
	for range runtime.GOMAXPROCS(0) {
		wg.Go(func() {
			for {
				mu.Lock()
				seed := next
				next++
				stop := seed >= first+seeds || len(failed) > 20
				mu.Unlock()
				if stop {
					return
				}
				o, err := runOneHeight(keys, int64(seed))
				mu.Lock()
				if err != nil {
					failed = append(failed, fmt.Sprintf("seed %d: %v", seed, err))
				}
				if o != nil {
					for _, v := range o.s.viol {
						failed = append(failed, fmt.Sprintf("seed %d: %s", seed, v))
					}
					total.add(o.stats)
					profiles[o.bindsPrior()].add(o.stats)
				}
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	t.Logf("seeds %d to %d in %s", first, first+seeds-1, time.Since(start).Round(time.Millisecond))
	t.Logf("default profile: %s", profiles[false])
	t.Logf("with bind_prior_head: %s", profiles[true])
	for _, f := range failed {
		t.Error(f)
	}
	if seeds >= 60 && (total.losses == 0 || total.afterLoss == 0 || total.locks == 0 || total.vars == 0 || total.runs == 0 || total.cut == 0 || total.above == 0 || total.restores == 0) {
		t.Error("a case was never reached")
	}
}

func runOneHeight(keys []Validator, seed int64) (*oneHeight, error) {
	r := seedRand(seed, 78)
	log := new(bytes.Buffer)
	sc := base("one height", seed, keys, 4, 7)
	sc.Log, sc.LogOut = &logcat.Settings{Base: logcat.LevelInfo}, log
	s, err := newSimulation(sc)
	if err != nil {
		return nil, err
	}
	o := newOneHeight(s, log, r, seed%2 == 1)
	if r.IntN(2) == 0 {
		o.n.spec.WALSegmentBytes = 2 << 10
	}
	sources := seed%5 == 0
	if sources {
		s.probe.walReads = func(n *node) runner.WALReadSourceObserver {
			if n != o.n {
				return nil
			}
			return restoreSources{n.runID(), n.jw}
		}
	}
	for _, n := range s.nodes {
		if n != o.n || seed/2%4 == 2 {
			n.spec.Options.Improvements = n.spec.Options.Improvements.With(consensus.BindPriorHead)
		}
	}
	if err := s.run(context.Background()); err != nil {
		return o, err
	}
	res := s.result()
	if err := o.countRuns(); err != nil {
		return o, err
	}
	if err := o.checkRetries(res); err != nil {
		return o, err
	}
	if sources {
		if err := o.checkRestores(); err != nil {
			return o, err
		}
	}
	return o, o.replayJournal(res)
}
