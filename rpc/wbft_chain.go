package rpc

import (
	"encoding/hex"
	"fmt"
	"math/big"

	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/types"
)

// The wbft chain queries answer what the istanbul namespace answers, in the
// form of the wbft namespace: blocks named by BlockRef, numbers as
// QUANTITY, addresses in lowercase, and an error wherever a result cannot
// be derived. The istanbul namespace keeps the reference's forms
// (SNET-RPC-041), so these are separate methods.

// CommitSignersResult is wbft_commitSigners.
type CommitSignersResult struct {
	Number     string          `json:"number"` // QUANTITY
	Hash       types.Hash      `json:"hash"`
	Author     types.Address   `json:"author"`
	Committers []types.Address `json:"committers"`
}

// SealResult is a seal of wbft_extraInfo: the validators that sealed, the
// sealer indexes that name no validator (QUANTITY) and the signature.
type SealResult struct {
	Sealers        []types.Address `json:"sealers"`
	InvalidSealers []string        `json:"invalidSealers"`
	Signature      string          `json:"signature"`
}

// EpochCandidateResult is a candidate of wbft_extraInfo's epoch information.
type EpochCandidateResult struct {
	Address   types.Address `json:"address"`
	Diligence string        `json:"diligence"` // QUANTITY
}

// EpochValidatorResult is a validator of wbft_extraInfo's epoch
// information: its candidate index, its address (the zero address for an
// index outside the candidates) and its BLS public key, null when the
// epoch information lists fewer keys than validators.
type EpochValidatorResult struct {
	Index        string        `json:"index"` // QUANTITY
	Address      types.Address `json:"address"`
	BLSPublicKey *string       `json:"blsPublicKey"`
}

// EpochInfoResult is the epoch information of wbft_extraInfo;
// BLSKeysMissing counts the validators without a BLS key.
type EpochInfoResult struct {
	Candidates     []EpochCandidateResult `json:"candidates"`
	Validators     []EpochValidatorResult `json:"validators"`
	BLSKeysMissing string                 `json:"blsKeysMissing"` // QUANTITY
}

// ExtraInfoResult is wbft_extraInfo: the consensus fields of a header's
// extra, with the block's number and hash.
type ExtraInfoResult struct {
	Number            string           `json:"number"` // QUANTITY
	Hash              types.Hash       `json:"hash"`
	VanityData        string           `json:"vanityData"`
	RandaoReveal      string           `json:"randaoReveal"`
	PrevRound         string           `json:"prevRound"` // QUANTITY
	PrevPreparedSeal  *SealResult      `json:"prevPreparedSeal"`
	PrevCommittedSeal *SealResult      `json:"prevCommittedSeal"`
	Round             string           `json:"round"` // QUANTITY
	PreparedSeal      *SealResult      `json:"preparedSeal"`
	CommittedSeal     *SealResult      `json:"committedSeal"`
	GasTip            *string          `json:"gasTip"` // QUANTITY; null without one
	EpochInfo         *EpochInfoResult `json:"epochInfo"`
}

// quantity is n as a 0x-prefixed hexadecimal QUANTITY.
func quantity(n *big.Int) string { return fmt.Sprintf("0x%x", n) }

// CommitSigners is wbft_commitSigners: the author (the coinbase) and the
// committed sealers of the block.
func (s *Service) CommitSigners(ref BlockRef) (*CommitSignersResult, error) {
	h, err := resolveBlockRef(s.b.Chain(), ref)
	if err != nil {
		return nil, err
	}
	signers, err := committedSigners(s.b, h)
	if err != nil {
		return nil, err
	}
	return &CommitSignersResult{Number: quantity(h.Number.Big()), Hash: codec.BlockHash(h), Author: h.Coinbase, Committers: signers}, nil
}

// Validators is wbft_validators: validators_at of the block.
func (s *Service) Validators(ref BlockRef) ([]types.Address, error) {
	h, err := resolveBlockRef(s.b.Chain(), ref)
	if err != nil {
		return nil, err
	}
	return validatorsOf(s.b, h)
}

// IsValidator is wbft_isValidator: whether addr, by default the node's
// address, is in validators_at of the block. Unlike istanbul_isValidator,
// a set that cannot be derived is an error, not false.
func (s *Service) IsValidator(ref BlockRef, addr *types.Address) (bool, error) {
	vals, err := s.Validators(ref)
	if err != nil {
		return false, err
	}
	who := s.b.NodeInfo().Address
	if addr != nil {
		who = *addr
	}
	for _, v := range vals {
		if v == who {
			return true, nil
		}
	}
	return false, nil
}

// ExtraInfo is wbft_extraInfo: the consensus fields of the block's extra.
func (s *Service) ExtraInfo(ref BlockRef) (*ExtraInfoResult, error) {
	h, err := resolveBlockRef(s.b.Chain(), ref)
	if err != nil {
		return nil, err
	}
	x, err := codec.DecodeConsensusExtra(h)
	if err != nil {
		return nil, err
	}
	cur, prev, err := verifyingSets(s.b, h)
	if err != nil {
		return nil, err
	}
	r := &ExtraInfoResult{
		Number:            quantity(h.Number.Big()),
		Hash:              codec.BlockHash(h),
		VanityData:        "0x" + hex.EncodeToString(x.VanityData),
		RandaoReveal:      "0x" + hex.EncodeToString(x.RandaoReveal),
		PrevRound:         quantity(new(big.Int).SetUint64(uint64(x.PrevRound))),
		PrevPreparedSeal:  sealResult(x.PrevPreparedSeal, prev),
		PrevCommittedSeal: sealResult(x.PrevCommittedSeal, prev),
		Round:             quantity(new(big.Int).SetUint64(uint64(x.Round))),
		PreparedSeal:      sealResult(x.PreparedSeal, cur),
		CommittedSeal:     sealResult(x.CommittedSeal, cur),
		EpochInfo:         epochInfoResult(x.EpochInfo),
	}
	if x.GasTip != nil {
		tip := quantity(x.GasTip)
		r.GasTip = &tip
	}
	return r, nil
}

// sealResult is a seal with its sealers in vals; nil for no seal.
func sealResult(seal *types.AggregatedSeal, vals []types.Address) *SealResult {
	if seal == nil {
		return nil
	}
	r := &SealResult{Sealers: []types.Address{}, InvalidSealers: []string{}, Signature: "0x" + hex.EncodeToString(seal.Signature)}
	for _, i := range seal.Sealers.Sealers() {
		if int(i) < len(vals) {
			r.Sealers = append(r.Sealers, vals[i])
		} else {
			r.InvalidSealers = append(r.InvalidSealers, quantity(new(big.Int).SetUint64(uint64(i))))
		}
	}
	return r
}

// epochInfoResult is the epoch information of wbft_extraInfo; nil for none.
func epochInfoResult(ei *types.EpochInfo) *EpochInfoResult {
	if ei == nil {
		return nil
	}
	r := &EpochInfoResult{Candidates: []EpochCandidateResult{}, Validators: []EpochValidatorResult{}}
	for _, c := range ei.Candidates {
		r.Candidates = append(r.Candidates, EpochCandidateResult{Address: c.Addr, Diligence: quantity(new(big.Int).SetUint64(c.Diligence))})
	}
	missing := uint64(0)
	for i, k := range ei.Validators {
		v := EpochValidatorResult{Index: quantity(new(big.Int).SetUint64(uint64(k))), Address: ei.Candidate(k)}
		if i < len(ei.BLSPublicKeys) {
			key := "0x" + hex.EncodeToString(ei.BLSPublicKeys[i])
			v.BLSPublicKey = &key
		} else {
			missing++
		}
		r.Validators = append(r.Validators, v)
	}
	r.BLSKeysMissing = quantity(new(big.Int).SetUint64(missing))
	return r
}
