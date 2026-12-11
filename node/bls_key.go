// SPDX-FileCopyrightText: 2026 The wbft authors
// SPDX-License-Identifier: LGPL-3.0-or-later

package node

import (
	"bytes"
	"encoding/hex"
	"fmt"

	"github.com/0xmhha/wbft/chain/validator"
	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/consensus/privval"
	"github.com/0xmhha/wbft/types"
)

// loadBLSKey reads the BLS key file; nil without one, which derives the BLS
// key from the node key.
func (n *Node) loadBLSKey() ([]byte, error) {
	if n.cfg.BLSKeyFile == "" {
		return nil, nil
	}
	raw, err := n.fs.ReadFile(n.cfg.BLSKeyFile)
	if err != nil {
		return nil, fmt.Errorf("node: BLS key file: %w", err)
	}
	key, err := privval.ParseBLSKeyFile(raw)
	if err != nil {
		return nil, fmt.Errorf("node: BLS key file: %w", err)
	}
	return key, nil
}

// warnBLSKeyMismatch logs when the validator set after head names this
// validator with a BLS key other than the signer's: its seals will not
// verify. It does not refuse the start, so that a key can be replaced around
// the epoch that registers the new one.
func (n *Node) warnBLSKeyMismatch(cfg *types.Config, head *types.Header) {
	if n.signer == nil || head == nil {
		return
	}
	vs, err := validator.ValidatorsAt(n.d.App, cfg, head.Number.AddUint64(1), codec.BlockHash(head), nil)
	if err != nil {
		return
	}
	i, ok := vs.IndexOf(n.signer.Address())
	if !ok {
		return
	}
	if registered := vs.At(i).BLSPublicKey; !bytes.Equal(registered, n.signer.BLSPublicKey()) {
		n.log.Warn("the BLS key differs from the key registered for this validator; its seals will not verify",
			"registered_bls_key", "0x"+hex.EncodeToString(registered), "own_bls_key", "0x"+hex.EncodeToString(n.signer.BLSPublicKey()))
	}
}
