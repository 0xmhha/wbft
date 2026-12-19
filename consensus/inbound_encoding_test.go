package consensus

import (
	"encoding/hex"
	"testing"

	"github.com/0xmhha/wbft/codec"
)

func TestRequireLowSMessagesRegistration(t *testing.T) {
	if RequireLowSMessages != PauseOnResync+1 || !KnownImprovements().Has(RequireLowSMessages) || RestartSafety.Has(RequireLowSMessages) || NodeDefaults.Has(RequireLowSMessages) {
		t.Fatal("selection changed existing defaults or bit order")
	}
	if k, ok := ParseImprovement("require_low_s_messages"); !ok || k != RequireLowSMessages {
		t.Fatal("require_low_s_messages is not named")
	}
}

// The payloads of the conformance vectors encoding/signing_payload/prepare_key1
// and prepare_high_s, copied verbatim: the same PREPARE of key 1 at (2, 0),
// signed with a low S and carrying its high-S twin.
const (
	vectorPrepareLowS  = "f8caf8850280a06284d1a2d0a027e77a8249b3ab24207ef68a2f5b98236cc4b044b6aaf5a10a1eb860b9ed2c8ca8ef593fa5b1749082a5bc211460b913a9c5a3eec8770d5acff6bf6501dfa61735f6cdd045e5e75a9489801a0bca5554be5abae320e5d883dae61838ad5765c1427cb4a5672dabd5649969760505ff7aaee60aa2e2e5a623af1726a1b841210a2b4c90e9be64976a7b81aab05aad51146d6abc3bd0061f7a35af8290e6ae31038a77129d7441c68ade4ea87372a481e343a794b711f3cb8ff5b4d6b7bd5501"
	vectorPrepareHighS = "f8caf8850280a06284d1a2d0a027e77a8249b3ab24207ef68a2f5b98236cc4b044b6aaf5a10a1eb860b9ed2c8ca8ef593fa5b1749082a5bc211460b913a9c5a3eec8770d5acff6bf6501dfa61735f6cdd045e5e75a9489801a0bca5554be5abae320e5d883dae61838ad5765c1427cb4a5672dabd5649969760505ff7aaee60aa2e2e5a623af1726a1b841210a2b4c90e9be64976a7b81aab05aad51146d6abc3bd0061f7a35af8290e6aecefc7588ed628bbe397521b1578c8d5a38cb993f1a918e47f44268d7f97e83ec00"
)

func decodeVectorMessage(t *testing.T, code codec.Code, payload string) ([]byte, *codec.Message) {
	t.Helper()
	b, err := hex.DecodeString(payload)
	if err != nil {
		t.Fatal(err)
	}
	m, err := codec.DecodeMessage(code, b)
	if err != nil {
		t.Fatal(err)
	}
	return b, m
}

// Without require_low_s_messages every received encoding passes; with it the
// high-S twin of the vector PREPARE fails with the reason "high_s" and the
// low-S original passes. Both recover the same signer.
func TestCheckInboundEncodingLowS(t *testing.T) {
	lowPayload, low := decodeVectorMessage(t, codec.CodePrepare, vectorPrepareLowS)
	highPayload, high := decodeVectorMessage(t, codec.CodePrepare, vectorPrepareHighS)
	lowV, err := Recover(codec.CodePrepare, lowPayload, nil)
	if err != nil {
		t.Fatal(err)
	}
	highV, err := Recover(codec.CodePrepare, highPayload, nil)
	if err != nil || highV.Source != lowV.Source {
		t.Fatal("vector twin does not recover the same signer", err)
	}
	for _, set := range []ImprovementSet{0, RestartSafety, KnownImprovements() &^ ImprovementSet(0).With(RequireLowSMessages)} {
		for _, c := range []struct {
			payload []byte
			m       *codec.Message
		}{{lowPayload, low}, {highPayload, high}} {
			if reason, ok := CheckInboundEncoding(set, c.payload, c.m); !ok || reason != "" {
				t.Fatalf("without the option %v: %q %t", set.Names(), reason, ok)
			}
		}
	}
	set := RestartSafety.With(RequireLowSMessages)
	if reason, ok := CheckInboundEncoding(set, lowPayload, low); !ok || reason != "" {
		t.Fatalf("low S with the option: %q %t", reason, ok)
	}
	if reason, ok := CheckInboundEncoding(set, highPayload, high); ok || reason != "high_s" {
		t.Fatalf("high S with the option: %q %t", reason, ok)
	}
	// Only a high S fails the rule; a signature that recovery refuses is
	// left to recovery. The signatures of the vectors
	// crypto/ecdsa_recover/len64 and v27, copied verbatim.
	for _, s := range []string{
		"20a777b74c9e9838257309f91fd348d53485fb0bedbdcabf4a41faeb17b8ce3565182fbdf4d2e6a7f69491e35053b331f003523e36f6acddf45b22bbedb3757c",
		"20a777b74c9e9838257309f91fd348d53485fb0bedbdcabf4a41faeb17b8ce3565182fbdf4d2e6a7f69491e35053b331f003523e36f6acddf45b22bbedb3757c1b",
	} {
		sig, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		if reason, ok := CheckInboundSignature(set, sig); !ok || reason != "" {
			t.Fatalf("signature %s with the option: %q %t", s, reason, ok)
		}
	}
}
