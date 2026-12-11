// SPDX-FileCopyrightText: 2026 The wbft authors
// SPDX-License-Identifier: LGPL-3.0-or-later

package node

import (
	"encoding/hex"

	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/observe/event"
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

// excludedCandidates returns the addresses of the candidates of ei that are
// not validators, in candidate order. Validator indexes outside the
// candidates are ignored; warnIrregularEpochInfo reports them.
func excludedCandidates(ei *types.EpochInfo) []types.Address {
	chosen := make([]bool, len(ei.Candidates))
	for _, v := range ei.Validators {
		if uint64(v) < uint64(len(ei.Candidates)) {
			chosen[v] = true
		}
	}
	var out []types.Address
	for i, c := range ei.Candidates {
		if !chosen[i] {
			out = append(out, c.Addr)
		}
	}
	return out
}

// reportExcludedCandidates reports the candidates of a new epoch head that
// are not validators: a warning, a HEALTH record epoch_candidates_excluded
// and the gauge wbft_epoch_excluded_candidates, which an epoch head whose
// candidates are all validators resets to zero. Under the current epoch
// rules a candidate is left out of the validators only when it has no BLS
// public key, hence the reason no_bls_key; a rule that limits the number of
// validators would need its own reason. Validity is unchanged.
func (n *Node) reportExcludedCandidates(h *types.Header) {
	x, err := codec.DecodeConsensusExtra(h)
	if err != nil || x.EpochInfo == nil {
		return
	}
	excluded := excludedCandidates(x.EpochInfo)
	if n.excluded != nil {
		n.excluded.Set(float64(len(excluded)))
	}
	if len(excluded) == 0 {
		return
	}
	hash := "0x" + hex.EncodeToString(codec.BlockHash(h).Bytes())
	addrs := make([]string, len(excluded))
	for i, a := range excluded {
		addrs[i] = "0x" + hex.EncodeToString(a.Bytes())
	}
	n.log.Warn("epoch candidates left out of the validator set", "number", h.Number.String(), "hash", hash,
		"count", len(excluded), "addresses", addrs)
	n.emit(event.Record{Kind: event.Health, Fields: map[string]any{"what": "epoch_candidates_excluded",
		"h": h.Number.String(), "hash": hash, "addresses": addrs, "reason": "no_bls_key"}})
}
