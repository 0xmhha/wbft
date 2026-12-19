package consensus

import (
	"bytes"
	"errors"

	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/crypto/ecdsa"
)

// CheckInboundSignature applies the optional receive rules that need only the
// recovered outer signature sig of a received message. It returns the reason
// of the first rule that fails ("high_s" for require_low_s_messages) and
// false, or "" and true. A signature that recovery would refuse is not this
// function's concern and passes.
func CheckInboundSignature(set ImprovementSet, sig []byte) (string, bool) {
	if set.Has(RequireLowSMessages) && errors.Is(ecdsa.RequireLowS(sig), ecdsa.ErrHighS) {
		return "high_s", false
	}
	return "", true
}

// CheckInboundEncoding applies the optional receive rules on the outer form
// of a received message after its signatures were recovered: payload is the
// received encoding and m its decoded message. It returns the reason of the
// first rule that fails and false, or "" and true: the rules of
// CheckInboundSignature on the outer signature, then "noncanonical" for
// require_canonical_round_changes when m is a ROUND-CHANGE whose re-encoding
// differs from payload. Justification members are not checked: an honest
// proposer may carry them as it received them.
func CheckInboundEncoding(set ImprovementSet, payload []byte, m *codec.Message) (string, bool) {
	if reason, ok := CheckInboundSignature(set, m.Signature); !ok {
		return reason, false
	}
	if set.Has(RequireCanonicalRoundChanges) && m.Code == codec.CodeRoundChange {
		if enc, err := codec.EncodeMessage(m); err != nil || !bytes.Equal(enc, payload) {
			return "noncanonical", false
		}
	}
	return "", true
}
