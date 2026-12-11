package types

import (
	"fmt"
	"math/big"
	"strings"
)

// Checkpoint is a block an operator trusts: its number and hash. A block
// hash covers the header without its seals, the epoch information
// included, so the pair also fixes the validator set that the block
// announces.
type Checkpoint struct {
	Number Height
	Hash   Hash
}

// ParseCheckpoint reads a checkpoint as "<number>=<hash>": a decimal block
// number of any size and a 0x-prefixed hash of 64 hex digits, the form of
// a required block entry of the execution layer. Spaces around either part
// are ignored.
func ParseCheckpoint(s string) (Checkpoint, error) {
	num, hash, ok := strings.Cut(s, "=")
	num, hash = strings.TrimSpace(num), strings.TrimSpace(hash)
	if !ok || num == "" || strings.Contains(hash, "=") {
		return Checkpoint{}, fmt.Errorf("checkpoint %q: want <number>=<hash>", s)
	}
	n, ok := new(big.Int).SetString(num, 10)
	if !ok || n.Sign() < 0 || strings.HasPrefix(num, "+") {
		return Checkpoint{}, fmt.Errorf("checkpoint %q: the number is not a non-negative decimal", s)
	}
	if len(hash) != 66 || !strings.HasPrefix(hash, "0x") {
		return Checkpoint{}, fmt.Errorf("checkpoint %q: the hash is not 0x and 64 hex digits", s)
	}
	b, err := decodeHex0x(hash)
	if err != nil {
		return Checkpoint{}, fmt.Errorf("checkpoint %q: %w", s, err)
	}
	cp := Checkpoint{Number: MustHeightFromBig(n)}
	copy(cp.Hash[:], b)
	return cp, nil
}
