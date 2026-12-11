package header

import (
	"errors"
	"testing"

	"github.com/0xmhha/wbft/chain/validator"
	"github.com/0xmhha/wbft/types"
)

// v0a checks that err is the V0a failure: class ErrUnknownAncestor,
// errors.Is ErrUnknownAncestor, and errors.Is cause.
func v0a(t *testing.T, what string, err, cause error) {
	t.Helper()
	var se *StepError
	if !errors.As(err, &se) || se.Step != "V0a" || se.Class != "ErrUnknownAncestor" {
		t.Fatalf("%s: %v is not the V0a failure", what, err)
	}
	if !errors.Is(err, ErrUnknownAncestor) || !errors.Is(err, cause) {
		t.Fatalf("%s: %v does not keep both ErrUnknownAncestor and the cause %v", what, err, cause)
	}
}

// A failure to determine the validator set of a header's own height is still
// reported as ErrUnknownAncestor, and the underlying lookup error is kept.
func TestValidatorsForVerifyingKeepsLookupCause(t *testing.T) {
	b := newBuilder(t)
	b.build(3)
	// Block 4 is an epoch block stored without EpochInfo, so the set of
	// block 5 cannot be determined.
	b.store(b.seal(b.propose(3, nil, nil), 0, []int{0, 1, 2}))
	h := b.propose(1, nil, nil)
	env := b.env(h.Time)

	_, _, err := ValidatorsForVerifying(env, h, nil)
	v0a(t, "lookup", err, validator.ErrEpochInfoNil)
	v0a(t, "header", VerifyHeader(env, h, nil, headerOnly), validator.ErrEpochInfoNil)
	_, err = VerifyProposal(env, &types.Block{Header: h})
	v0a(t, "proposal", err, validator.ErrEpochInfoNil)

	// Header batches are unchanged: the first failure keeps its cause and
	// every later header is plain ErrUnknownAncestor without a step.
	next := h.Copy()
	next.Number = h.Number.AddUint64(1)
	errs := VerifyHeaderBatch(env, []*types.Header{h, next}, headerOnly)
	v0a(t, "batch", errs[0], validator.ErrEpochInfoNil)
	if errs[1] != ErrUnknownAncestor {
		t.Fatalf("header after the first failure: %v", errs[1])
	}

	// Other causes of a supplied lookup are kept the same way.
	for _, cause := range []error{validator.ErrNoProposerPolicy, validator.ErrKeysShort, ErrInvalidExtraDataFormat} {
		env.ValidatorLookup = func(types.Height, types.Hash, []*types.Header) (*validator.Set, error) { return nil, cause }
		_, _, err := ValidatorsForVerifying(env, h, nil)
		v0a(t, cause.Error(), err, cause)
	}

	// A missing ancestor is reported as ErrUnknownAncestor itself.
	env.ValidatorLookup = func(types.Height, types.Hash, []*types.Header) (*validator.Set, error) {
		return nil, validator.ErrUnknownAncestor
	}
	_, _, err = ValidatorsForVerifying(env, h, nil)
	var se *StepError
	if !errors.As(err, &se) || se.Step != "V0a" || se.Err != ErrUnknownAncestor {
		t.Fatalf("missing ancestor: %v", err)
	}
}
