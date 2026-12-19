package runner

import (
	"bytes"
	"slices"
	"strconv"
	"testing"

	"github.com/0xmhha/wbft/chain/validator"
	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/consensus"
	"github.com/0xmhha/wbft/observe/event"
	"github.com/0xmhha/wbft/observe/event/schema"
	"github.com/0xmhha/wbft/observe/journal"
	"github.com/0xmhha/wbft/p2p/transport"
	"github.com/0xmhha/wbft/types"
)

// Signed ROUND-CHANGE payloads of the conformance vectors
// encoding/signing_payload, copied verbatim, all at (2, 1). The first two are
// by vector key 3 and re-encode to themselves. The third carries
// prepared = [0, 0x00..00]: its signature covers prepared = [], from which it
// recovers zeroDigestSigner (expected.yaml), and it re-encodes to other bytes.
const (
	// signing_payload/round_change_none
	vectorRCNone = "f84bf847c30201c0b841789095e9d1a82b67dccb9490c515938a6e26fa3af3ba7484f287604b7e32e5c931fea427d585be99670a799d12ae59c22b1eb5bb337ceef815aa3108912417dc00c0c0"
	// signing_payload/round_change_prepared
	vectorRCPrepared = "f903b2f869e50201e280a06284d1a2d0a027e77a8249b3ab24207ef68a2f5b98236cc4b044b6aaf5a10a1eb8414094f39e18c2fff173603020a6de686343129dd8495d7cf77af1cba9daf5630e62143376e9806798694f0e871b6e6fbeab54805a3c869f0b7351e79aa179c30400f90276f90271a01111111111111111111111111111111111111111111111111111111111111111a01dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d4934794376ab524a47492d1c8222c67c0cff8d5fec34112a02222222222222222222222222222222222222222222222222222222222222222a056e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421a056e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421b901000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001028406422c4080846553f102b874f872a00000000000000000000000000000000000000000000000000000000000000000b8416243139f0e6b881248e468a6566eb5ed9c278bb1b54d8bd46ebe50055bcb92a5435af24253453da96c927a47f9d23f4c19eb2f5b53ead248e93d0182be94c4480080c0c080c0c086191a20322000c0a000000000000000000000000000000000000000000000000000000000000000008800000000000000008612309ce54000c0c0f8ccf8caf8850280a06284d1a2d0a027e77a8249b3ab24207ef68a2f5b98236cc4b044b6aaf5a10a1eb860b9ed2c8ca8ef593fa5b1749082a5bc211460b913a9c5a3eec8770d5acff6bf6501dfa61735f6cdd045e5e75a9489801a0bca5554be5abae320e5d883dae61838ad5765c1427cb4a5672dabd5649969760505ff7aaee60aa2e2e5a623af1726a1b841210a2b4c90e9be64976a7b81aab05aad51146d6abc3bd0061f7a35af8290e6ae31038a77129d7441c68ade4ea87372a481e343a794b711f3cb8ff5b4d6b7bd5501"
	// signing_payload/round_change_prepared_zero_digest
	vectorRCZeroDigest = "f86df869e50201e280a00000000000000000000000000000000000000000000000000000000000000000b841270dd40fd79d0ea4af45b30924b6b978205168e4c08d80936c6ad557b9c372856a7725fb169cd68ae18eb68422fbd33229ada84e0c8e6e7ec74e1cfd1cbf0d1300c0c0"
)

// zeroDigestSigner is the signer recovered from vectorRCZeroDigest.
const zeroDigestSigner = "b03aa08809fa6bb62eb643e36d47d3cfb2755055"

// canonicalNode is validator 2 of the vector keys at view (2, 0) in a set
// that also holds zeroDigestSigner, so that all three vector ROUND-CHANGEs
// pass recovery and the round window.
func canonicalNode(t *testing.T, on bool) *tnode {
	t.Helper()
	k := vectorKeys(t, 4)
	var extra types.Address
	copy(extra[:], vectorPayload(t, zeroDigestSigner))
	pubs := [][]byte{}
	for _, b := range k.bls {
		pubs = append(pubs, b.PublicKey().Bytes())
	}
	vs, err := validator.NewSet(append(slices.Clone(k.addrs), extra), append(pubs, nil), types.ProposerPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	n := newTNode(t, k, 2)
	n.chain.vs = vs
	n.chain.head = block(t, 1, 0, k.addrs[3], types.Hash{}).Header
	n.chain.head.Time = uint64(n.clock.Now().Unix()) - 1
	if on {
		n.opts.Improvements = n.opts.Improvements.With(consensus.RequireCanonicalRoundChanges)
	}
	return n
}

func vectorRoundChanges(t testing.TB) [][]byte {
	return [][]byte{vectorPayload(t, vectorRCNone), vectorPayload(t, vectorRCPrepared), vectorPayload(t, vectorRCZeroDigest)}
}

// With require_canonical_round_changes a received ROUND-CHANGE whose
// re-encoding differs from its bytes is ignored with the reason noncanonical;
// canonical ones, with or without a prepared block, are checked as before.
func TestRequireCanonicalRoundChangesInbox(t *testing.T) {
	for _, on := range []bool{false, true} {
		t.Run(strconv.FormatBool(on), func(t *testing.T) {
			n := canonicalNode(t, on)
			o := &inboxObservations{}
			n.inboxSources = o
			n.boot()
			for _, p := range vectorRoundChanges(t) {
				if !n.r.Receiver().Offer(transportInbound(n.k, 1, codec.CodeRoundChange, p, n.clock.now)) {
					t.Fatal("vector ROUND-CHANGE refused")
				}
			}
			n.r.Pump()
			want, wantReasons := []string{"insert", "replace", "insert"}, []string{"overwritten"}
			if on {
				want, wantReasons = []string{"insert", "replace", "noncanonical"}, []string{"overwritten", "noncanonical"}
			}
			if results, reasons := checkResults(o.observations), prefilterReasons(n); !slices.Equal(results, want) || !slices.Equal(reasons, wantReasons) {
				t.Fatalf("checks %v, prefilter reasons %v", results, reasons)
			}
			check, err := schema.Load()
			if err != nil {
				t.Fatal(err)
			}
			var raw bytes.Buffer
			w := event.NewWriter(&raw, n.k.addrs[n.self], "canonical")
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

// The next-height lane decodes a ROUND-CHANGE only with the option and does
// not admit a non-canonical one.
func TestRequireCanonicalRoundChangesNextHeight(t *testing.T) {
	k := vectorKeys(t, 4)
	var extra types.Address
	copy(extra[:], vectorPayload(t, zeroDigestSigner))
	vs, err := validator.NewSet(append(slices.Clone(k.addrs), extra), make([][]byte, 5), types.ProposerPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	rcs := vectorRoundChanges(t)
	for _, c := range []struct {
		on      bool
		payload []byte
		kept    bool
	}{{false, rcs[2], true}, {true, rcs[2], false}, {true, rcs[0], true}, {true, rcs[1], true}} {
		limits := &NextHeightLimits{Entries: 4, Bytes: 1 << 20, PerPeer: 4, PerSource: 4}
		n := newNextHeightNode(t, k, vs, types.HeightFromUint64(1), limits, false)
		if c.on {
			n.close()
			n.opts.Improvements = n.opts.Improvements.With(consensus.RequireCanonicalRoundChanges)
			n.boot()
		}
		if !n.r.Receiver().Offer(transport.Inbound{Code: uint64(codec.CodeRoundChange), Payload: c.payload, Peer: k.addrs[1]}) {
			t.Fatal("vector ROUND-CHANGE refused by the next-height lane")
		}
		n.r.Pump()
		if e, _ := n.r.NextHeightUsage(); (e == 1) != c.kept {
			t.Fatalf("option %t: %d entries, want kept %t", c.on, e, c.kept)
		}
	}
}

// The journal check recomputes the noncanonical result from the recorded
// options.
func TestRequireCanonicalRoundChangesJournalCheck(t *testing.T) {
	n := canonicalNode(t, true)
	n.noJournal = true
	const run = "canonical"
	cfg := []byte(`{"anzeon":{"wbft":{"requestTimeoutSeconds":2,"blockPeriodSeconds":1,"epochLength":1099511627776,"proposerPolicy":0}}}`)
	w, err := journal.Open(journal.Options{FS: n.jfs, Dir: "/canonical", Synchronous: true}, journal.Identity{Run: run, Self: n.opts.Self, Mode: "diagnostic", Core: journal.CoreOptions{ChainConfig: cfg, TimerTrace: journal.TimerTraceVersion, Self: n.opts.Self, Improvements: uint64(n.opts.Improvements), BacklogLimit: uint64(n.opts.BacklogLimit)}})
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
	for i, p := range vectorRoundChanges(t) {
		in := transportInbound(n.k, 1, codec.CodeRoundChange, p, n.clock.now)
		in.Capture, in.Stream = uint64(i+1), stream
		in.Origin = transport.ReceiveOrigin{WriterRun: run, CaptureID: in.Capture}
		w.Put(journal.Record{Body: &journal.MsgRec{Dir: journal.In, PeerIdx: 1, Session: &journal.SessionRef{Run: stream.ObservationRun(), Ordinal: stream.ObservationID()}, Capture: in.Capture, Code: uint64(codec.CodeRoundChange), WireCode: uint64(codec.CodeRoundChange), Payload: bytes.Clone(p), Size: uint64(len(p)), Mono: n.clock.Mono(), WallNs: n.clock.Now().UnixNano(), DedupKey: codec.DedupKey(p), Engine: "running", Offer: "queued"}})
		if !n.r.Receiver().Offer(in) {
			t.Fatal("vector ROUND-CHANGE refused")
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
	records, err := journal.ReadAll(n.jfs, "/canonical")
	if err != nil {
		t.Fatal(err)
	}
	var observed []journal.InboxRec
	for _, r := range records {
		if s, ok := r.Body.(*journal.InboxRec); ok {
			observed = append(observed, *s)
		}
	}
	if results := checkResults(observed); !slices.Equal(results, []string{"insert", "replace", "noncanonical"}) {
		t.Fatal("recorded checks", results)
	}
	bounds := receiveDispositionBounds().Selections.Inbox
	check, err := journal.CheckInboxSources(records, bounds)
	if err != nil || check.Status != "consistent" || check.Checked != 3 {
		t.Fatal("journal of a node with the option", check, err)
	}
	// Offline copy: only the recorded option mask changes, never a frame.
	bit := uint64(consensus.ImprovementSet(0).With(consensus.RequireCanonicalRoundChanges))
	for _, r := range records {
		switch s := r.Body.(type) {
		case *journal.SegmentRec:
			s.Core.Improvements &^= bit
		case *journal.CoreStepRec:
			s.Improvements &^= bit
		}
	}
	check, err = journal.CheckInboxSources(records, bounds)
	if err == nil || check.Status != "inconsistent" || check.Reason != "slot_decision_changed" {
		t.Fatal("journal without the recorded option", check, err)
	}
}
