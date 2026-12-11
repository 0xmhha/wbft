package codec

import (
	"errors"
	"testing"

	"github.com/0xmhha/wbft/types"
)

// TestDecodeMessageErrorTypes checks that a decoding failure names the code
// that failed: PREPARE and COMMIT have their own errors, and the error of
// one code never matches another code's error.
func TestDecodeMessageErrorTypes(t *testing.T) {
	codeErr := map[Code]error{
		CodePreprepare:  ErrFailedDecodePreprepare,
		CodePrepare:     ErrFailedDecodePrepare,
		CodeCommit:      ErrFailedDecodeCommit,
		CodeRoundChange: ErrFailedDecodeRoundChange,
	}
	bad := unhex(t, "c0")
	for code, want := range codeErr {
		_, errMsg := DecodeMessage(code, bad)
		_, errEnv := DecodeSignedEnvelope(code, bad)
		for name, err := range map[string]error{"DecodeMessage": errMsg, "DecodeSignedEnvelope": errEnv} {
			if !errors.Is(err, want) {
				t.Errorf("%s code %#x: %v, want %v", name, code, err, want)
			}
			for other, otherErr := range codeErr {
				if other != code && errors.Is(err, otherErr) {
					t.Errorf("%s code %#x: %v also matches the error of code %#x", name, code, err, other)
				}
			}
		}
	}
}

// TestRoundChangePreparedDigestMismatchError checks that a round change whose
// prepared block does not hash to the prepared digest reports both the
// round-change decoding error and the digest mismatch.
func TestRoundChangePreparedDigestMismatchError(t *testing.T) {
	block := &types.Block{Header: headerH(t), Body: types.BodyRaw{{0xc0}, {0xc0}}}
	r := types.RoundFromUint64(1)
	m := &Message{
		Code:           CodeRoundChange,
		View:           types.View{Sequence: types.HeightFromUint64(2), Round: types.RoundFromUint64(2)},
		PreparedRound:  &r,
		PreparedDigest: types.Hash{1},
		PreparedBlock:  block,
		Signature:      []byte{0xaa},
	}
	wire, err := EncodeMessage(m)
	if err != nil {
		t.Fatal(err)
	}
	_, err = DecodeMessage(CodeRoundChange, wire)
	if !errors.Is(err, ErrFailedDecodeRoundChange) || !errors.Is(err, ErrPreparedBlockDigestMismatch) {
		t.Fatalf("mismatch decoded with %v", err)
	}
}
