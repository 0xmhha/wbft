package transport

import (
	"github.com/0xmhha/wbft/observe/event"
	"github.com/0xmhha/wbft/types"
)

// FrameObserver receives the consensus frames an adapter carries and the
// lives of its peer streams, for the message journal (observe.md 3 and
// 11.3). The adapter calls it from its read and write loops; the calls must
// not block and must not keep payload beyond the call unless the adapter
// never reuses it.
type FrameObserver interface {
	// Received reports a consensus frame read from peer, with the length
	// of its payload on the wire, the payload (before the frame stage
	// unwraps it; nil when the adapter did not read it, for a frame over
	// the size limit) and what the adapter did with it: one of the Offer
	// values.
	Received(peer types.Address, code uint64, size int, payload []byte, offer string)
	// Wrote reports a consensus frame the adapter tried to write to peer:
	// WriteOK or WriteError.
	Wrote(peer types.Address, code uint64, payload []byte, write string)
	// Attached reports that the istanbul stream of peer was attached;
	// remote is the network address of the connection.
	Attached(peer types.Address, remote string)
	// Closed reports that the istanbul stream of peer was closed.
	Closed(peer types.Address, reason string)
}

// CloseObserver is implemented by a FrameObserver that records who closed
// a peer's stream and why (journal peer closed, R-01 conn closed.by and
// .cause). A transport that knows calls ClosedWith instead of Closed.
type CloseObserver interface {
	ClosedWith(peer types.Address, c Close)
}

// Close is how a peer's stream ended: who closed it (one of the ClosedBy
// values), and, when the node did, why (one of the Close causes); Reason is
// the transport's own text.
type Close struct {
	By, Cause, Reason string
}

// Who closed a peer's stream.
const (
	ClosedBySelf    = "self"    // the node
	ClosedByPeer    = "peer"    // the peer (end of stream)
	ClosedByUnknown = "unknown" // the transport cannot tell
)

// Why the node closed a peer's stream. Disconnect callers pass one of them
// as the reason.
const (
	CloseFrame         = "frame"          // the frame stage, for one frame (WBFT-NET-013, -021)
	CloseEngineStopped = "engine_stopped" // a consensus message while the engine was stopped (WBFT-NET-020, -027)
	CloseQueueOverflow = "queue_overflow" // the peer's receive queue overflowed
	CloseReplaced      = "replaced"       // a newer stream of the same peer
	CloseWriteError    = "write_error"
	CloseShutdown      = "shutdown"
	CloseOther         = "other"

	// CloseInvalidSignatures: the peer sent too many frames whose signature
	// cannot be recovered (the disconnect_invalid_signers option).
	CloseInvalidSignatures = "invalid_signatures"
)

// CloseCause returns the cause a Disconnect reason names: the reason when
// it is one of the Close causes, CloseOther otherwise.
func CloseCause(reason string) string {
	switch reason {
	case CloseFrame, CloseEngineStopped, CloseQueueOverflow, CloseReplaced, CloseWriteError, CloseShutdown, CloseInvalidSignatures:
		return reason
	}
	return CloseOther
}

// ReportClosed reports a stream's end to o: through ClosedWith when o
// records who closed it, else through Closed with the reason.
func ReportClosed(o FrameObserver, peer types.Address, c Close) {
	if co, ok := o.(CloseObserver); ok {
		co.ClosedWith(peer, c)
		return
	}
	o.Closed(peer, c.Reason)
}

// Observed is implemented by a transport that reports its frames. The node
// installs its observer before it connects the receiver.
type Observed interface {
	SetFrameObserver(o FrameObserver)
}

// What happened to a received frame (journal msg.offer).
const (
	OfferQueued          = "queued"           // offered to the receiver and queued
	OfferQueueFull       = "queue_full"       // the receiver's queue for the peer was full
	OfferFrameIgnore     = "frame_ignore"     // dropped by the frame stage
	OfferFrameDisconnect = "frame_disconnect" // the frame stage closed the connection
)

// Results of a frame write (journal msg.write).
const (
	WriteOK          = "ok"
	WriteError       = "error"
	WriteNotAttached = "not_attached" // the peer had no stream; nothing was written
)

// CauseSender is implemented by a transport that records why a message is
// sent (the journal's msg.cause, R-01 frame.cause) and to which peers it was
// not sent. Dedup uses it instead of Send when the transport has it.
type CauseSender interface {
	// SendCause is Send with the cause of the send.
	SendCause(peers []types.Address, code uint64, payload []byte, cause event.SendCause) []SendResult
	// Suppressed reports a send to peer that was left out because the
	// peer's recent cache holds the message (reason SuppressRecentCache).
	Suppressed(peer types.Address, code uint64, payload []byte, cause event.SendCause, reason string)
}

// SuppressRecentCache is the reason of a send left out because the peer's
// recent cache holds the message (R-01 send_suppressed.reason).
const SuppressRecentCache = "peer_recent_cache"

// CaptureObserver binds an inbound frame to the core input that Offer queues.
// Capture is called before Offer; ReceivedCapture follows it in the same read
// loop. Old observers continue to receive Received with no reference claim.
type CaptureObserver interface {
	Capture() uint64
	ReceivedCapture(peer types.Address, code uint64, size int, payload []byte, offer string, capture uint64)
}

func BeginCapture(o FrameObserver) uint64 {
	if c, ok := o.(CaptureObserver); ok {
		return c.Capture()
	}
	return 0
}
func ReportReceived(o FrameObserver, peer types.Address, code uint64, size int, payload []byte, offer string, capture uint64) {
	if o == nil {
		return
	}
	if c, ok := o.(CaptureObserver); ok && capture != 0 {
		c.ReceivedCapture(peer, code, size, payload, offer, capture)
		return
	}
	o.Received(peer, code, size, payload, offer)
}

// CaptureSourceObserver exposes the immutable writer run of its own capture
// numbers. A receiver must not ask a later/current recorder for this identity.
// The run is observation provenance only, never validator or cache authority.
type CaptureSourceObserver interface {
	CaptureObserver
	CaptureRun() string
}

// CapturedOrigin binds a number obtained from this original observer. Missing
// source capability remains unavailable and never falls back to another run.
func CapturedOrigin(o FrameObserver, capture uint64) ReceiveOrigin {
	source, ok := o.(CaptureSourceObserver)
	if !ok || capture == 0 {
		return ReceiveOrigin{}
	}
	run := source.CaptureRun()
	if run == "" {
		return ReceiveOrigin{}
	}
	return ReceiveOrigin{WriterRun: run, CaptureID: capture}
}
