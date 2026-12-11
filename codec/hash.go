package codec

import (
	"math/big"

	"github.com/0xmhha/wbft/codec/rlp"
	"github.com/0xmhha/wbft/crypto/keccak"
	"github.com/0xmhha/wbft/types"
)

// absentHeaderHash is keccak256(0xc0): the hash of the RLP of an absent
// header, which the reference returns as hash_with_round of a header whose
// extra does not decode.
var absentHeaderHash = keccak.Sum256(rlp.EmptyList)

// FilteredHeader returns a copy of h whose Extra is the re-encoding of its
// decoded WBFTExtra without PreparedSeal and CommittedSeal and with Round
// replaced by round. Every other field is kept. It fails when the extra does
// not decode or h is nil.
//
// Spec: WBFT-ENC-080, WBFT-ENC-090
func FilteredHeader(h *types.Header, round uint32) (*types.Header, error) {
	if h == nil {
		return nil, ErrInvalidExtraDataFormat
	}
	x, envelope, err := consensusParts(h.Extra)
	if err != nil {
		return nil, err
	}
	x.PreparedSeal = nil
	x.CommittedSeal = nil
	x.Round = round
	c := h.Copy()
	c.Extra, err = encodeConsensusExtra(x, envelope)
	if err != nil {
		return nil, err
	}
	return c, nil
}

// HashWithRound is keccak256(rlp(FilteredHeader(h, round))), or
// keccak256(0xc0) when the extra does not decode. It does not depend on
// Difficulty. The fallback value is never a seal target; signing and seal
// verification use HashWithRoundChecked or SealDataChecked.
//
// Spec: WBFT-ENC-081
func HashWithRound(h *types.Header, round uint32) types.Hash {
	hr, err := HashWithRoundChecked(h, round)
	if err != nil {
		return absentHeaderHash
	}
	return hr
}

// HashWithRoundChecked is HashWithRound without the fallback: it fails when
// h is nil, its extra does not decode, or the filtered header does not
// encode.
//
// Spec: WBFT-ENC-081
func HashWithRoundChecked(h *types.Header, round uint32) (types.Hash, error) {
	fh, err := FilteredHeader(h, round)
	if err != nil {
		return types.Hash{}, err
	}
	b, err := EncodeHeader(fh)
	if err != nil {
		return types.Hash{}, err
	}
	return keccak.Sum256(b), nil
}

// HeaderHash is keccak256(rlp(h)), the Ethereum header hash.
func HeaderHash(h *types.Header) types.Hash {
	b, err := EncodeHeader(h)
	if err != nil {
		// Only a negative Difficulty or BaseFee cannot be encoded, and a
		// decoded header never has one; such a header hashes to zero.
		return types.Hash{}
	}
	return keccak.Sum256(b)
}

var bigOne = big.NewInt(types.WBFTDifficulty)

// BlockHash is block_hash(h): keccak256(rlp(FilteredHeader(h, 0))) when
// Difficulty is 1 and the extra decodes, and keccak256(rlp(h)) otherwise. It
// does not depend on PreparedSeal, CommittedSeal or Round.
//
// Spec: WBFT-ENC-082, WBFT-ENC-084
func BlockHash(h *types.Header) types.Hash {
	if h.Difficulty != nil && h.Difficulty.Cmp(bigOne) == 0 {
		if fh, err := FilteredHeader(h, 0); err == nil {
			return HeaderHash(fh)
		}
	}
	return HeaderHash(h)
}

// SealData is seal_data(h, round, t) = keccak256(hash_with_round(h, round) ||
// t), the 32-byte message a validator signs with its BLS key.
//
// A seal is the BLS signature of the sealer over this value.
//
// Spec: WBFT-CRYPTO-040, WBFT-CRYPTO-041, WBFT-CRYPTO-042, WBFT-CRYPTO-044
func SealData(h *types.Header, round uint32, t types.SealType) []byte {
	hr := HashWithRound(h, round)
	return keccak.Sum256Bytes(hr[:], []byte{byte(t)})
}

// SealDataChecked is SealData for signing and seal verification: it fails
// where HashWithRoundChecked fails instead of returning the constant seal
// data of an undecodable extra.
//
// Spec: WBFT-CRYPTO-044
func SealDataChecked(h *types.Header, round uint32, t types.SealType) ([]byte, error) {
	hr, err := HashWithRoundChecked(h, round)
	if err != nil {
		return nil, err
	}
	return keccak.Sum256Bytes(hr[:], []byte{byte(t)}), nil
}

// RandaoData is randao_data(chainID, number) = keccak256(be_min(chainID) ||
// 0x01 || be_min(number)) over the full number.
//
// Spec: WBFT-CRYPTO-050
func RandaoData(chainID *big.Int, number types.Height) []byte {
	var cid []byte
	if chainID != nil {
		cid = chainID.Bytes()
	}
	return keccak.Sum256Bytes(cid, []byte{0x01}, number.Bytes())
}

// BLSRandaoData is keccak256(RLP(["WBFT_RANDAO_BLS_V1", be_min(chainID),
// be_min(number)])). The RLP tuple separates the full chain ID and height;
// its versioned message domain is independent of vote and seal data.
func BLSRandaoData(chainID *big.Int, number types.Height) []byte {
	var cid []byte
	if chainID != nil {
		cid = chainID.Bytes()
	}
	return keccak.Sum256Bytes(rlp.EncodeList(
		rlp.EncodeString([]byte("WBFT_RANDAO_BLS_V1")),
		rlp.EncodeString(cid), rlp.EncodeString(number.Bytes()),
	))
}

// DedupKey is keccak256(rlp_string(payload)): the key under which a node
// records a consensus message payload as seen.
//
// Spec: WBFT-MSG-060
func DedupKey(payload []byte) types.Hash {
	return keccak.Sum256(rlp.EncodeString(payload))
}
