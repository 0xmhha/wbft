package runner

import (
	"context"
	"fmt"
	"testing"

	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/consensus"
	"github.com/0xmhha/wbft/observe/event"
	"github.com/0xmhha/wbft/p2p/transport"
)

// legacyOutcomes returns the outcomes recorded for dropped legacy frames.
func legacyOutcomes(n *tnode) []string {
	var out []string
	for _, e := range n.events.kinds(event.MsgOutcome) {
		if e.Fields["reason"] == transport.ReasonLegacyCode {
			out = append(out, fmt.Sprint(e.Fields["outcome"]))
		}
	}
	return out
}

// A legacy 0x11 frame carries a payload that is never decoded as a consensus
// message. Without drop_legacy_inbound its payload enters the duplicate cache
// and the same payload under its own code is then dropped as a duplicate.
// With it, the legacy frame is dropped before the cache and the message is
// processed.
func TestDropLegacyInboundPreventsDedupPoisoning(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		t.Run(fmt.Sprintf("enabled_%t", enabled), func(t *testing.T) {
			k := newKeys(t, 4)
			n := newTNode(t, k, 1)
			if enabled {
				n.opts.Improvements = n.opts.Improvements.With(consensus.DropLegacyInbound)
			}
			n.boot()
			t.Cleanup(func() { _ = n.r.Close() })
			a := block(t, 10, 1, k.addrs[0], codec.BlockHash(n.chain.head))
			pp := k.preprepare(t, 0, view(10, 0), a)
			if !n.r.Receiver().Offer(transportInbound(k, 0, codec.CodeIstanbul, pp, 0)) {
				t.Fatal("legacy frame refused by queue admission")
			}
			n.r.Pump()
			if got := n.r.d.Transport.Known(pp); got == enabled {
				t.Fatalf("legacy payload known %t with the option %t", got, enabled)
			}
			if got := legacyOutcomes(n); enabled && (len(got) != 1 || got[0] != string(event.DropSilent)) || !enabled && len(got) != 0 {
				t.Fatalf("legacy outcomes %v with the option %t", got, enabled)
			}
			n.deliver(0, codec.CodePreprepare, pp)
			if got := n.r.Vars().State; (got == consensus.Preprepared) != enabled {
				t.Fatalf("state %s after the real PRE-PREPARE with the option %t", got, enabled)
			}
		})
	}
}

// With drop_legacy_inbound a legacy frame that arrives while the engine is
// stopped is dropped without disconnecting its peer and without entering the
// receive queue.
func TestDropLegacyInboundWhileEngineStopped(t *testing.T) {
	k := newKeys(t, 4)
	n := newTNode(t, k, 1)
	n.opts.Improvements = n.opts.Improvements.With(consensus.DropLegacyInbound)
	n.boot()
	t.Cleanup(func() { _ = n.r.Close() })
	n.r.d.Synchronising = func() bool { return false }
	if err := n.r.Stop(); err != nil {
		t.Fatal(err)
	}
	payload := []byte{0xc0}
	if !n.r.Receiver().Offer(transportInbound(k, 0, codec.CodeIstanbul, payload, 0)) {
		t.Fatal("legacy frame refused")
	}
	if len(n.net.discon) != 0 {
		t.Fatal("legacy frame disconnected its peer", n.net.discon)
	}
	n.r.inbox.mu.Lock()
	queued := n.r.inbox.queuedLocked()
	n.r.inbox.mu.Unlock()
	if queued || n.r.d.Transport.Known(payload) {
		t.Fatal("legacy frame entered a queue or cache")
	}
	if got := legacyOutcomes(n); len(got) != 1 {
		t.Fatalf("legacy outcomes %v", got)
	}
	if err := n.r.Start(context.Background(), n.chain.head.Number.AddUint64(1)); err != nil {
		t.Fatal(err)
	}
}
