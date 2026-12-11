package rpc

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/0xmhha/wbft/types"
)

// Errors of the block references of the wbft chain queries.
var (
	errPendingUnsupported = errors.New("rpc: no pending block")
	errUnknownBlockRef    = errors.New("rpc: block not found")
)

// BlockRef names a block for the wbft chain queries (wbft_commitSigners,
// wbft_validators, wbft_isValidator, wbft_extraInfo). It reads:
//
//   - the tags "latest", "finalized" and "safe", which all name the head: a
//     WBFT block is final once it is in the chain, since its committed seal
//     is in its header; "earliest", block 0; "pending" is refused;
//   - a block number as a 0x-prefixed QUANTITY or a decimal, of any size;
//   - a block hash as a 0x-prefixed string of 64 hex digits;
//   - an object {"blockNumber": number} or {"blockHash": hash}.
//
// Unlike the istanbul namespace, every tag names a block and a number is
// never truncated.
type BlockRef struct {
	tag    string
	number *big.Int
	hash   *types.Hash
}

// UnmarshalJSON implements json.Unmarshaler.
func (r *BlockRef) UnmarshalJSON(data []byte) error {
	s := strings.TrimSpace(string(data))
	if strings.HasPrefix(s, "{") {
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(data, &obj); err != nil {
			return err
		}
		number, hasNumber := obj["blockNumber"]
		hash, hasHash := obj["blockHash"]
		if len(obj) != 1 || hasNumber == hasHash {
			return errors.New("rpc: a block reference object has exactly one of blockNumber and blockHash")
		}
		var ref BlockRef
		if hasNumber {
			if err := ref.setNumber(number); err != nil {
				return err
			}
		} else {
			var h types.Hash
			if err := json.Unmarshal(hash, &h); err != nil {
				return fmt.Errorf("rpc: bad block hash %s", hash)
			}
			ref.hash = &h
		}
		*r = ref
		return nil
	}
	text := s
	if strings.HasPrefix(s, `"`) {
		if err := json.Unmarshal(data, &text); err != nil {
			return err
		}
	}
	var ref BlockRef
	switch text {
	case "latest", "finalized", "safe", "earliest":
		ref.tag = text
	case "pending":
		return errPendingUnsupported
	default:
		if len(text) == 66 && strings.HasPrefix(text, "0x") {
			var h types.Hash
			if err := json.Unmarshal([]byte(`"`+text+`"`), &h); err != nil {
				return fmt.Errorf("rpc: bad block hash %s", data)
			}
			ref.hash = &h
		} else if err := ref.setNumber(data); err != nil {
			return err
		}
	}
	*r = ref
	return nil
}

// setNumber reads a block number as HeightArg does.
func (r *BlockRef) setNumber(data []byte) error {
	var h HeightArg
	if err := json.Unmarshal(data, &h); err != nil {
		return err
	}
	r.number = h.v
	return nil
}

// resolveBlockRef returns the header that ref names, or errUnknownBlockRef.
func resolveBlockRef(chain types.ChainReader, ref BlockRef) (*types.Header, error) {
	var h *types.Header
	switch {
	case ref.hash != nil:
		h = chain.HeaderByHash(*ref.hash)
	case ref.number != nil:
		if ref.number.IsUint64() {
			h = chain.HeaderByNumber(ref.number.Uint64())
		}
	case ref.tag == "earliest":
		h = chain.HeaderByNumber(0)
	default: // latest, finalized, safe and the zero BlockRef
		h = chain.Head()
	}
	if h == nil {
		return nil, errUnknownBlockRef
	}
	return h, nil
}
