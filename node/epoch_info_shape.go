// SPDX-FileCopyrightText: 2026 The wbft authors
// SPDX-License-Identifier: LGPL-3.0-or-later

package node

import (
	"encoding/hex"

	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/types"
)

// warnIrregularEpochInfo logs a head whose EpochInfo lists validator indexes
// outside its candidates or more BLS public keys than validators. The header
// rules accept both, as the reference does: such an index gives the zero
// address and the surplus keys are ignored. This only reports the shape; it
// changes no validity and no validator set.
func (n *Node) warnIrregularEpochInfo(h *types.Header) {
	x, err := codec.DecodeConsensusExtra(h)
	if err != nil || x.EpochInfo == nil {
		return
	}
	ei := x.EpochInfo
	outside := 0
	for _, v := range ei.Validators {
		if uint64(v) >= uint64(len(ei.Candidates)) {
			outside++
		}
	}
	surplus := 0
	if len(ei.BLSPublicKeys) > len(ei.Validators) {
		surplus = len(ei.BLSPublicKeys) - len(ei.Validators)
	}
	if outside == 0 && surplus == 0 {
		return
	}
	n.log.Warn("epoch info lists validators outside its candidates or surplus BLS keys",
		"number", h.Number.String(), "hash", "0x"+hex.EncodeToString(codec.BlockHash(h).Bytes()),
		"outside_candidates", outside, "surplus_bls_keys", surplus)
}
