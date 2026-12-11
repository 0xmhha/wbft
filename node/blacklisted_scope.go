// SPDX-FileCopyrightText: 2026 The wbft authors
// SPDX-License-Identifier: LGPL-3.0-or-later

package node

import (
	"encoding/hex"
	"slices"

	"github.com/0xmhha/wbft/types"
)

// warnBlacklistedScope logs the validators that are blacklisted in the state
// of a new head. They stay in the scope (the validators that may propose the
// head's child) and keep sealing, but their proposals are refused, so each
// of their proposer turns ends with a round timeout until validator
// governance removes them. The node logs when the blacklisted set changes,
// not on every head, and once when none remains. A head without a snapshot
// is skipped; snapshot_missing_at_head reports it. Validity is unchanged.
func (n *Node) warnBlacklistedScope(h *types.Header, hash types.Hash) {
	s, ok := n.snaps.Get(hash)
	if !ok {
		return
	}
	var black []types.Address
	for _, a := range s.Scope() {
		if s.Eligibility(a) == types.Ineligible {
			black = append(black, a)
		}
	}
	n.blackMu.Lock()
	defer n.blackMu.Unlock()
	if slices.Equal(black, n.lastBlack) {
		return
	}
	before := n.lastBlack
	n.lastBlack = black
	number, hx := h.Number.String(), "0x"+hex.EncodeToString(hash.Bytes())
	if len(black) == 0 {
		if len(before) > 0 {
			n.log.Info("no blacklisted validator remains in the validator set", "number", number, "hash", hx)
		}
		return
	}
	addrs := make([]string, len(black))
	for i, a := range black {
		addrs[i] = "0x" + hex.EncodeToString(a.Bytes())
	}
	n.log.Warn("validators blacklisted in the head state stay in the validator set and cannot propose; remove them through validator governance",
		"number", number, "hash", hx, "blacklisted", addrs)
}
