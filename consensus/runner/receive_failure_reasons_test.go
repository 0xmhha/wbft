package runner

import (
	"bytes"
	"math"
	"testing"

	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/observe/event"
	"github.com/0xmhha/wbft/observe/event/schema"
	"github.com/0xmhha/wbft/p2p/transport"
)

// Every prefilter reason that a hit of the receive-failure cache can write
// is in the MSG_OUTCOME reason enum of the event schema, and the outcome
// record of an actual membership hit validates. The failing input is an
// intact signature by a key outside the validator set.
func TestReceiveFailureHitReasonsInEventSchema(t *testing.T) {
	check, err := schema.Load()
	if err != nil {
		t.Fatal(err)
	}
	var raw bytes.Buffer
	validate := func(w *event.Writer, r event.Record, at event.Stamp) {
		t.Helper()
		raw.Reset()
		if err := w.Write(r, at); err != nil {
			t.Fatal(err)
		}
		if err := check.Validate(raw.Bytes()); err != nil {
			t.Error(err, raw.String())
		}
	}

	members, owned := newKeys(t, 4), newKeys(t, 5)
	w := event.NewWriter(&raw, members.addrs[0], "failure-reasons")
	var reasons []string
	for c := 0; c <= math.MaxUint8; c++ {
		if reason := cachedFailureReason(transport.ReceiveFailureClass(c)); reason != "" {
			reasons = append(reasons, reason)
		}
	}
	if len(reasons) != 2 {
		t.Fatalf("cached failure reasons %v", reasons)
	}
	for _, reason := range reasons {
		validate(w, event.Record{Kind: event.MsgOutcome, Fields: map[string]any{"code": uint64(codec.CodePrepare), "check": "prefilter",
			"outcome": event.Ignore, "row": nil, "reason": reason, "via": "direct", "peer": hexAddr(members.addrs[1]), "dedup_key": hexHash(codec.DedupKey([]byte{1}))}},
			event.Stamp{})
	}

	n := newTNode(t, members, 1)
	n.noJournal = true
	n.receiveCache = &transport.ReceiveLedgerOptions{Pending: 16, PerPeer: 4, KeyWithCode: true}
	n.receiveFailureCache = &transport.ReceiveFailureOptions{Entries: 2}
	hits := 0
	n.receiveFailureHit = func(uint64, transport.ReceiveFailureClass) { hits++ }
	n.boot()
	t.Cleanup(func() {
		if err := n.r.Close(); err != nil {
			t.Error(err)
		}
		if err := n.log.Close(); err != nil {
			t.Error(err)
		}
	})
	b := block(t, 10, 1, members.addrs[0], codec.BlockHash(n.chain.head))
	in := transportInbound(members, 0, codec.CodePrepare, owned.vote(t, 4, codec.CodePrepare, view(10, 0), b), n.clock.now)
	for range 2 {
		if !n.r.Receiver().Offer(in) || !n.r.inbox.checkOne(true) {
			t.Fatal("message was not checked")
		}
	}
	if got := prefilterReasons(n); hits != 1 || len(got) != 2 || got[0] != "membership" || got[1] != "cached_membership" {
		t.Fatalf("hits %d, prefilter reasons %v", hits, got)
	}
	for _, r := range n.events.kinds(event.MsgOutcome) {
		validate(w, r, event.Stamp{Wall: n.clock.Now()})
	}
}
