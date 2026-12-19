package consensus

import (
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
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

func TestRequireCanonicalRoundChangesRegistration(t *testing.T) {
	if RequireCanonicalRoundChanges != RequireLowSMessages+1 || !KnownImprovements().Has(RequireCanonicalRoundChanges) || RestartSafety.Has(RequireCanonicalRoundChanges) || NodeDefaults.Has(RequireCanonicalRoundChanges) {
		t.Fatal("selection changed existing defaults or bit order")
	}
	if k, ok := ParseImprovement("require_canonical_round_changes"); !ok || k != RequireCanonicalRoundChanges {
		t.Fatal("require_canonical_round_changes is not named")
	}
}

// ROUND-CHANGE payloads of the conformance vectors encoding/message_codec,
// copied verbatim. The first three re-encode to themselves; the others decode
// and re-encode to other bytes (expected.yaml "encoded").
const (
	// message_codec/round_change_none
	vectorRCNone = "f84bf847c30201c0b841789095e9d1a82b67dccb9490c515938a6e26fa3af3ba7484f287604b7e32e5c931fea427d585be99670a799d12ae59c22b1eb5bb337ceef815aa3108912417dc00c0c0"
	// message_codec/round_change_prepared
	vectorRCPrepared = "f903b2f869e50201e280a06284d1a2d0a027e77a8249b3ab24207ef68a2f5b98236cc4b044b6aaf5a10a1eb8414094f39e18c2fff173603020a6de686343129dd8495d7cf77af1cba9daf5630e62143376e9806798694f0e871b6e6fbeab54805a3c869f0b7351e79aa179c30400f90276f90271a01111111111111111111111111111111111111111111111111111111111111111a01dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d4934794376ab524a47492d1c8222c67c0cff8d5fec34112a02222222222222222222222222222222222222222222222222222222222222222a056e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421a056e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421b901000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001028406422c4080846553f102b874f872a00000000000000000000000000000000000000000000000000000000000000000b8416243139f0e6b881248e468a6566eb5ed9c278bb1b54d8bd46ebe50055bcb92a5435af24253453da96c927a47f9d23f4c19eb2f5b53ead248e93d0182be94c4480080c0c080c0c086191a20322000c0a000000000000000000000000000000000000000000000000000000000000000008800000000000000008612309ce54000c0c0f8ccf8caf8850280a06284d1a2d0a027e77a8249b3ab24207ef68a2f5b98236cc4b044b6aaf5a10a1eb860b9ed2c8ca8ef593fa5b1749082a5bc211460b913a9c5a3eec8770d5acff6bf6501dfa61735f6cdd045e5e75a9489801a0bca5554be5abae320e5d883dae61838ad5765c1427cb4a5672dabd5649969760505ff7aaee60aa2e2e5a623af1726a1b841210a2b4c90e9be64976a7b81aab05aad51146d6abc3bd0061f7a35af8290e6ae31038a77129d7441c68ade4ea87372a481e343a794b711f3cb8ff5b4d6b7bd5501"
	// message_codec/round_change_tail_c0_c0
	vectorRCTailC0C0 = "c9c6c30201c081aac0c0"
	// message_codec/round_change_tail_80_80
	vectorRCTail8080 = "c9c6c30201c081aa8080"
	// message_codec/round_change_tail_single_bytes
	vectorRCTailSingleBytes = "c9c6c30201c081aa0500"
	// message_codec/round_change_prepared_zero_digest
	vectorRCZeroDigest = "ebe8e50201e280a0000000000000000000000000000000000000000000000000000000000000000081aac0c0"
)

// Without require_canonical_round_changes every decoded ROUND-CHANGE passes;
// with it a ROUND-CHANGE whose re-encoding differs from the received bytes
// fails with the reason "noncanonical". Other codes are not checked.
func TestCheckInboundEncodingCanonicalRoundChange(t *testing.T) {
	canonical := []string{vectorRCNone, vectorRCPrepared, vectorRCTailC0C0}
	other := []string{vectorRCTail8080, vectorRCTailSingleBytes, vectorRCZeroDigest}
	type vector struct {
		payload []byte
		m       *codec.Message
	}
	decode := func(list []string) []vector {
		var out []vector
		for _, s := range list {
			p, m := decodeVectorMessage(t, codec.CodeRoundChange, s)
			out = append(out, vector{p, m})
		}
		return out
	}
	good, bad := decode(canonical), decode(other)
	for _, set := range []ImprovementSet{0, RestartSafety, KnownImprovements() &^ ImprovementSet(0).With(RequireCanonicalRoundChanges)} {
		for _, v := range append(append([]vector(nil), good...), bad...) {
			if reason, ok := CheckInboundEncoding(set, v.payload, v.m); !ok || reason != "" {
				t.Fatalf("without the option %v: %q %t", set.Names(), reason, ok)
			}
		}
	}
	// The vector signatures are one byte, so the low-S rule passes them and
	// the result is the same with both options.
	for _, set := range []ImprovementSet{RestartSafety.With(RequireCanonicalRoundChanges), KnownImprovements()} {
		for i, v := range good {
			if reason, ok := CheckInboundEncoding(set, v.payload, v.m); !ok || reason != "" {
				t.Fatalf("canonical vector %d: %q %t", i, reason, ok)
			}
		}
		for i, v := range bad {
			if reason, ok := CheckInboundEncoding(set, v.payload, v.m); ok || reason != "noncanonical" {
				t.Fatalf("non-canonical vector %d: %q %t", i, reason, ok)
			}
		}
		lowPayload, low := decodeVectorMessage(t, codec.CodePrepare, vectorPrepareLowS)
		if reason, ok := CheckInboundEncoding(set, lowPayload, low); !ok || reason != "" {
			t.Fatalf("PREPARE: %q %t", reason, ok)
		}
	}
}

// Every ROUND-CHANGE vector of encoding/message_codec that decodes passes the
// rule exactly when its expected re-encoding equals its input: an honest
// ROUND-CHANGE, which this node encodes as the reference does, passes.
func TestCanonicalRoundChangeVectorsRoundTrip(t *testing.T) {
	dir := os.Getenv("WBFT_SPEC_VECTORS")
	if dir == "" {
		t.Skip("WBFT_SPEC_VECTORS is not set")
	}
	field := func(file, name string) string {
		raw, err := os.ReadFile(file)
		if errors.Is(err, os.ErrNotExist) {
			return "" // a decoding failure has no expected.yaml
		}
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(raw), "\n") {
			if v, ok := strings.CutPrefix(line, name+": \""); ok {
				return strings.TrimPrefix(strings.TrimSuffix(v, "\""), "0x")
			}
		}
		return ""
	}
	cases, err := filepath.Glob(filepath.Join(dir, "encoding", "message_codec", "round_change_*"))
	if err != nil || len(cases) == 0 {
		t.Fatal("no ROUND-CHANGE vectors", err)
	}
	set := ImprovementSet(0).With(RequireCanonicalRoundChanges)
	checked := 0
	for _, c := range cases {
		encoded := field(filepath.Join(c, "expected.yaml"), "encoded")
		if encoded == "" {
			continue // a decoding failure
		}
		payload, m := decodeVectorMessage(t, codec.CodeRoundChange, field(filepath.Join(c, "input.yaml"), "payload"))
		_, ok := CheckInboundEncoding(set, payload, m)
		if want := encoded == hex.EncodeToString(payload); ok != want {
			t.Errorf("%s: passes %t, re-encodes to itself %t", filepath.Base(c), ok, want)
		}
		checked++
	}
	if checked < 6 {
		t.Fatal("too few decoded ROUND-CHANGE vectors", checked)
	}
}
