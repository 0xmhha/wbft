package runner

import (
	"encoding/hex"
	"testing"
	"time"

	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/consensus"
	"github.com/0xmhha/wbft/observe/event"
	"github.com/0xmhha/wbft/p2p/transport"
	"github.com/0xmhha/wbft/types"
)

// unrecoverableSignature is the 64-byte signature (V missing) of the
// conformance vector crypto/ecdsa_recover/len64: no address can be
// recovered from it.
const unrecoverableSignature = "20a777b74c9e9838257309f91fd348d53485fb0bedbdcabf4a41faeb17b8ce3565182fbdf4d2e6a7f69491e35053b331f003523e36f6acddf45b22bbedb3757c"

// unrecoverablePrepare is a PREPARE whose signature field holds
// unrecoverableSignature; tag makes its bytes distinct.
func unrecoverablePrepare(t *testing.T, tag int) []byte {
	t.Helper()
	sig, err := hex.DecodeString(unrecoverableSignature)
	if err != nil {
		t.Fatal(err)
	}
	m := &codec.Message{Code: codec.CodePrepare, View: view(10, 0), Digest: types.Hash{byte(tag), byte(tag >> 8), 1}, Signature: sig}
	b, err := codec.EncodeMessage(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func invalidSignerNode(t *testing.T, on bool) *tnode {
	t.Helper()
	k := newKeys(t, 5)
	n := newTNode(t, k, 1)
	n.chain.vs = newKeys(t, 4).vs // validator 4 is not in the set
	if on {
		n.opts.Improvements = n.opts.Improvements.With(consensus.DisconnectInvalidSigners)
	}
	n.boot()
	return n
}

func invalidSignatureDisconnects(n *tnode) (closes int, health int) {
	n.net.mu.Lock()
	closes = len(n.net.discon)
	n.net.mu.Unlock()
	for _, r := range n.events.kinds(event.Health) {
		if r.Fields["what"] == "peer_inbound_disconnect" && r.Fields["reason"] == "invalid_signatures" {
			health++
		}
	}
	return closes, health
}

// With disconnect_invalid_signers a peer that sends more than 32 frames
// whose signature cannot be recovered within 60 seconds is disconnected
// once; 32 frames, frames spread over more than the window, frames of a
// sender outside the validator set and a node without the option keep the
// peer.
func TestDisconnectInvalidSigners(t *testing.T) {
	n := invalidSignerNode(t, true)
	for i := range 33 {
		n.deliver(0, codec.CodePrepare, unrecoverablePrepare(t, i))
	}
	if c, h := invalidSignatureDisconnects(n); c != 1 || h != 1 || n.net.discon[0] != n.k.addrs[0] {
		t.Fatalf("33 frames: %d closes, %d records", c, h)
	}

	n = invalidSignerNode(t, true)
	for i := range 32 {
		n.deliver(0, codec.CodePrepare, unrecoverablePrepare(t, i))
	}
	n.advance(61 * time.Second)
	for i := range 32 {
		n.deliver(0, codec.CodePrepare, unrecoverablePrepare(t, 100+i))
	}
	a := block(t, 10, 1, n.k.addrs[0], codec.BlockHash(n.chain.head))
	outside := newKeys(t, 5)
	for i := range 40 {
		v := outside.vote(t, 4, codec.CodePrepare, view(10, uint64(i%3)), a)
		n.deliver(4, codec.CodePrepare, v)
	}
	if c, h := invalidSignatureDisconnects(n); c != 0 || h != 0 {
		t.Fatalf("frames within the limit or of a non-member: %d closes, %d records", c, h)
	}

	n = invalidSignerNode(t, false)
	for i := range 33 {
		n.deliver(0, codec.CodePrepare, unrecoverablePrepare(t, i))
	}
	if c, h := invalidSignatureDisconnects(n); c != 0 || h != 0 {
		t.Fatalf("without the option: %d closes, %d records", c, h)
	}
	if transport.CloseCause(transport.CloseInvalidSignatures) != transport.CloseInvalidSignatures {
		t.Fatal("invalid_signatures is not a close cause")
	}
}
