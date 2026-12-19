package runner

import (
	"bytes"
	"encoding/hex"
	"slices"
	"strconv"
	"testing"

	"github.com/0xmhha/wbft/chain/validator"
	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/consensus"
	"github.com/0xmhha/wbft/crypto/bls"
	"github.com/0xmhha/wbft/crypto/ecdsa"
	"github.com/0xmhha/wbft/crypto/keccak"
	"github.com/0xmhha/wbft/observe/event"
	"github.com/0xmhha/wbft/observe/event/schema"
	"github.com/0xmhha/wbft/observe/journal"
	"github.com/0xmhha/wbft/p2p/transport"
	"github.com/0xmhha/wbft/types"
)

// The payloads of the conformance vectors encoding/signing_payload/prepare_key1
// and prepare_high_s, copied verbatim: the same PREPARE of vector key 1 at
// (2, 0), signed with a low S and carrying its high-S twin.
const (
	vectorPrepareLowS  = "f8caf8850280a06284d1a2d0a027e77a8249b3ab24207ef68a2f5b98236cc4b044b6aaf5a10a1eb860b9ed2c8ca8ef593fa5b1749082a5bc211460b913a9c5a3eec8770d5acff6bf6501dfa61735f6cdd045e5e75a9489801a0bca5554be5abae320e5d883dae61838ad5765c1427cb4a5672dabd5649969760505ff7aaee60aa2e2e5a623af1726a1b841210a2b4c90e9be64976a7b81aab05aad51146d6abc3bd0061f7a35af8290e6ae31038a77129d7441c68ade4ea87372a481e343a794b711f3cb8ff5b4d6b7bd5501"
	vectorPrepareHighS = "f8caf8850280a06284d1a2d0a027e77a8249b3ab24207ef68a2f5b98236cc4b044b6aaf5a10a1eb860b9ed2c8ca8ef593fa5b1749082a5bc211460b913a9c5a3eec8770d5acff6bf6501dfa61735f6cdd045e5e75a9489801a0bca5554be5abae320e5d883dae61838ad5765c1427cb4a5672dabd5649969760505ff7aaee60aa2e2e5a623af1726a1b841210a2b4c90e9be64976a7b81aab05aad51146d6abc3bd0061f7a35af8290e6aecefc7588ed628bbe397521b1578c8d5a38cb993f1a918e47f44268d7f97e83ec00"
)

func vectorPayload(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// vectorKeys are the keys 0..n-1 of the conformance vectors, so that the
// signer of the vector messages above is validator 1.
func vectorKeys(t testing.TB, n int) *keys {
	t.Helper()
	k := &keys{}
	var pubs [][]byte
	for i := range n {
		s := keccak.Sum256Bytes([]byte("wbft-spec-vector-key-" + strconv.Itoa(i)))
		e, err := ecdsa.PrivateKeyFromBytes(s)
		if err != nil {
			t.Fatal(err)
		}
		b, err := bls.DeriveSecretKey(s)
		if err != nil {
			t.Fatal(err)
		}
		k.ecdsa, k.bls, k.secret = append(k.ecdsa, e), append(k.bls, b), append(k.secret, s)
		k.addrs = append(k.addrs, ecdsa.Address(e))
		pubs = append(pubs, b.PublicKey().Bytes())
	}
	vs, err := validator.NewSet(k.addrs, pubs, types.ProposerPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	k.vs = vs
	return k
}

// lowSNode is validator 2 of the vector keys at view (2, 0), so that the
// vector PREPARE of validator 1 is in its receive window.
func lowSNode(t *testing.T, on bool) *tnode {
	t.Helper()
	k := vectorKeys(t, 4)
	if k.addrs[1] != types.Address(vectorSigner(t)) {
		t.Fatal("vector key 1 changed")
	}
	n := newTNode(t, k, 2)
	n.chain.head = block(t, 1, 0, k.addrs[3], types.Hash{}).Header
	n.chain.head.Time = uint64(n.clock.Now().Unix()) - 1
	if on {
		n.opts.Improvements = n.opts.Improvements.With(consensus.RequireLowSMessages)
	}
	return n
}

// vectorSigner is the signer of both vector PREPAREs
// (encoding/signing_payload/prepare_key1, expected.yaml).
func vectorSigner(t testing.TB) [20]byte {
	var a [20]byte
	copy(a[:], vectorPayload(t, "1111f6010b9b757b30e00a7d519cd98094b7a610"))
	return a
}

func checkResults(o []journal.InboxRec) []string {
	var out []string
	for _, r := range o {
		if r.Action == "check" {
			out = append(out, r.Result)
		}
	}
	return out
}

func prefilterReasons(n *tnode) []string {
	var out []string
	for _, r := range n.events.kinds(event.MsgOutcome) {
		if r.Fields["check"] == "prefilter" {
			out = append(out, r.Fields["reason"].(string))
		}
	}
	return out
}

// By default the high-S twin of a received PREPARE replaces the original in
// its receive slot. With require_low_s_messages the twin is ignored with the
// reason high_s and the original keeps its slot.
func TestRequireLowSMessagesInbox(t *testing.T) {
	low, high := vectorPayload(t, vectorPrepareLowS), vectorPayload(t, vectorPrepareHighS)
	for _, on := range []bool{false, true} {
		t.Run(strconv.FormatBool(on), func(t *testing.T) {
			n := lowSNode(t, on)
			o := &inboxObservations{}
			n.inboxSources = o
			n.boot()
			if v := n.r.Vars().View; v.Sequence.Cmp(types.HeightFromUint64(2)) != 0 || !v.Round.IsZero() {
				t.Fatal("node is not at (2, 0)", v)
			}
			for _, p := range [][]byte{low, high} {
				if !n.r.Receiver().Offer(transportInbound(n.k, 1, codec.CodePrepare, p, n.clock.now)) {
					t.Fatal("vector PREPARE refused")
				}
			}
			n.r.Pump()
			results, reasons := checkResults(o.observations), prefilterReasons(n)
			want, wantReasons := []string{"insert", "replace"}, []string{"overwritten"}
			if on {
				want, wantReasons = []string{"insert", "high_s"}, []string{"high_s"}
			}
			if !slices.Equal(results, want) || !slices.Equal(reasons, wantReasons) {
				t.Fatalf("checks %v, prefilter reasons %v", results, reasons)
			}
			// The outcome records match the event schema.
			check, err := schema.Load()
			if err != nil {
				t.Fatal(err)
			}
			var raw bytes.Buffer
			w := event.NewWriter(&raw, n.k.addrs[n.self], "low-s")
			for _, r := range n.events.kinds(event.MsgOutcome) {
				raw.Reset()
				if err := w.Write(r, event.Stamp{Wall: n.clock.Now()}); err != nil {
					t.Fatal(err)
				}
				if err := check.Validate(raw.Bytes()); err != nil {
					t.Fatal(err, raw.String())
				}
			}
		})
	}
}

// The next-height lane applies the same rule before the twin can take the
// slot of its signer, code and view.
func TestRequireLowSMessagesNextHeight(t *testing.T) {
	k := vectorKeys(t, 4)
	low, high := vectorPayload(t, vectorPrepareLowS), vectorPayload(t, vectorPrepareHighS)
	for _, c := range []struct {
		on      bool
		payload []byte
		kept    bool
	}{{false, high, true}, {true, high, false}, {true, low, true}} {
		limits := &NextHeightLimits{Entries: 4, Bytes: 1 << 20, PerPeer: 4, PerSource: 4}
		n := newNextHeightNode(t, k, k.vs, types.HeightFromUint64(1), limits, false)
		if c.on {
			n.close()
			n.opts.Improvements = n.opts.Improvements.With(consensus.RequireLowSMessages)
			n.boot()
		}
		if !n.r.Receiver().Offer(transport.Inbound{Code: uint64(codec.CodePrepare), Payload: c.payload, Peer: k.addrs[1]}) {
			t.Fatal("vector PREPARE refused by the next-height lane")
		}
		n.r.Pump()
		if e, _ := n.r.NextHeightUsage(); (e == 1) != c.kept {
			t.Fatalf("option %t, high S %t: %d entries", c.on, bytes.Equal(c.payload, high), e)
		}
	}
}

// The journal check recomputes the high_s result from the recorded options:
// the journal of a node with the option is consistent, and the same records
// with the option removed from the recorded options are not.
func TestRequireLowSMessagesJournalCheck(t *testing.T) {
	low, high := vectorPayload(t, vectorPrepareLowS), vectorPayload(t, vectorPrepareHighS)
	n := lowSNode(t, true)
	n.noJournal = true
	const run = "low-s"
	cfg := []byte(`{"anzeon":{"wbft":{"requestTimeoutSeconds":2,"blockPeriodSeconds":1,"epochLength":1099511627776,"proposerPolicy":0}}}`)
	w, err := journal.Open(journal.Options{FS: n.jfs, Dir: "/low-s", Synchronous: true}, journal.Identity{Run: run, Self: n.opts.Self, Mode: "diagnostic", Core: journal.CoreOptions{ChainConfig: cfg, TimerTrace: journal.TimerTraceVersion, Self: n.opts.Self, Improvements: uint64(n.opts.Improvements), BacklogLimit: uint64(n.opts.BacklogLimit)}})
	if err != nil {
		t.Fatal(err)
	}
	o := &receiveDispositionRecorder{writer: w}
	n.coreSteps, n.timerSources, n.appQueueSources, n.finalizeSources = o, o, o, o
	n.inboxSources, n.internalSources, n.selectionSources = o, o, o
	n.boot()
	stream := transport.NewWriteSession()
	stream.BindObservationRun(run)
	w.Put(journal.Record{Body: &journal.PeerRec{PeerIdx: 1, Addr: n.k.addrs[1], Event: "attached"}})
	w.Put(journal.Record{Body: &journal.SessionRec{Session: &journal.SessionRef{Run: stream.ObservationRun(), Ordinal: stream.ObservationID()}, Peer: n.k.addrs[1], Event: journal.SessionObserved, Active: true, Mono: n.clock.Mono(), WallNs: n.clock.Now().UnixNano()}})
	for i, p := range [][]byte{low, high} {
		in := transportInbound(n.k, 1, codec.CodePrepare, p, n.clock.now)
		in.Capture, in.Stream = uint64(i+1), stream
		in.Origin = transport.ReceiveOrigin{WriterRun: run, CaptureID: in.Capture}
		w.Put(journal.Record{Body: &journal.MsgRec{Dir: journal.In, PeerIdx: 1, Session: &journal.SessionRef{Run: stream.ObservationRun(), Ordinal: stream.ObservationID()}, Capture: in.Capture, Code: uint64(codec.CodePrepare), WireCode: uint64(codec.CodePrepare), Payload: bytes.Clone(p), Size: uint64(len(p)), Mono: n.clock.Mono(), WallNs: n.clock.Now().UnixNano(), DedupKey: codec.DedupKey(p), Engine: "running", Offer: "queued"}})
		if !n.r.Receiver().Offer(in) {
			t.Fatal("vector PREPARE refused")
		}
	}
	n.r.Pump()
	if err := n.r.Close(); err != nil {
		t.Fatal(err)
	}
	if err := n.log.Close(); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	records, err := journal.ReadAll(n.jfs, "/low-s")
	if err != nil {
		t.Fatal(err)
	}
	var observed []journal.InboxRec
	for _, r := range records {
		if s, ok := r.Body.(*journal.InboxRec); ok {
			observed = append(observed, *s)
		}
	}
	if results := checkResults(observed); !slices.Equal(results, []string{"insert", "high_s"}) {
		t.Fatal("recorded checks", results)
	}
	bounds := receiveDispositionBounds().Selections.Inbox
	check, err := journal.CheckInboxSources(records, bounds)
	if err != nil || check.Status != "consistent" || check.Checked != 2 {
		t.Fatal("journal of a node with the option", check, err)
	}
	// Offline copy: only the recorded option mask changes, never a frame.
	for _, r := range records {
		switch s := r.Body.(type) {
		case *journal.SegmentRec:
			s.Core.Improvements &^= uint64(consensus.ImprovementSet(0).With(consensus.RequireLowSMessages))
		case *journal.CoreStepRec:
			s.Improvements &^= uint64(consensus.ImprovementSet(0).With(consensus.RequireLowSMessages))
		}
	}
	check, err = journal.CheckInboxSources(records, bounds)
	if err == nil || check.Status != "inconsistent" || check.Reason != "slot_decision_changed" {
		t.Fatal("journal without the recorded option", check, err)
	}
}
