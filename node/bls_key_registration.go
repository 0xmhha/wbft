// SPDX-FileCopyrightText: 2026 The wbft authors
// SPDX-License-Identifier: LGPL-3.0-or-later

package node

import (
	"bytes"
	"encoding/hex"

	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/consensus/privval"
	"github.com/0xmhha/wbft/types"
)

// warnBLSKeyRegistration logs a head whose epoch information gives this
// validator a BLS public key other than its own, so that its seals will not
// verify, or gives this node's BLS key to another validator. Validator
// registration does not prove that the registered address belongs to the
// key holder, so this is how an operator learns of either case. Each case is
// logged at most once per head; validity and validator sets are unchanged.
// Indexes outside the candidates and validators without a key are left to
// warnIrregularEpochInfo.
func (n *Node) warnBLSKeyRegistration(h *types.Header, signer *privval.FileSigner) {
	if signer == nil {
		return
	}
	x, err := codec.DecodeConsensusExtra(h)
	if err != nil || x.EpochInfo == nil {
		return
	}
	ei := x.EpochInfo
	self, own := signer.Address(), signer.BLSPublicKey()
	var otherKey, otherValidator bool
	for i, idx := range ei.Validators {
		// BLSPublicKeys[i] belongs to Validators[i], not to candidate idx.
		if uint64(idx) >= uint64(len(ei.Candidates)) || i >= len(ei.BLSPublicKeys) {
			continue
		}
		addr, key := ei.Candidates[idx].Addr, ei.BLSPublicKeys[i]
		switch {
		case addr == self && !bytes.Equal(key, own) && !otherKey:
			otherKey = true
			n.log.Warn("epoch information names another BLS public key for this validator; its seals will not verify",
				"number", h.Number.String(), "hash", "0x"+hex.EncodeToString(codec.BlockHash(h).Bytes()), "index", i,
				"registered_bls_key", "0x"+hex.EncodeToString(key), "own_bls_key", "0x"+hex.EncodeToString(own))
		case addr != self && bytes.Equal(key, own) && !otherValidator:
			otherValidator = true
			n.log.Warn("epoch information names this node's BLS public key for another validator",
				"number", h.Number.String(), "hash", "0x"+hex.EncodeToString(codec.BlockHash(h).Bytes()), "index", i,
				"validator", "0x"+hex.EncodeToString(addr.Bytes()))
		}
	}
}
