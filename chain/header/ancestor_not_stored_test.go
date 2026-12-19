package header

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"

	"github.com/0xmhha/wbft/chain/validator"
	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/types"
)

// withRules returns b's configuration with the given consensus chain rules.
func withRules(t *testing.T, b *builder, rules map[string]any) *types.Config {
	t.Helper()
	pubs := []string{}
	for _, p := range b.cfg.Init.BLSPublicKeys {
		pubs = append(pubs, "0x"+hex.EncodeToString(p))
	}
	if _, ok := rules["epochInfoInProposal"]; ok {
		rules["committedEpochDiligence"] = 0 // required by the epoch rule
	}
	raw, err := json.Marshal(map[string]any{
		"chainId": 8282,
		"anzeon": map[string]any{
			"wbft": map[string]any{"requestTimeoutSeconds": 2, "blockPeriodSeconds": 1, "epochLength": 4, "proposerPolicy": 0},
			"init": map[string]any{"validators": b.cfg.Init.Validators, "blsPublicKeys": pubs},
		},
		"wbftRules": map[string]any{"consensusRules": rules},
	})
	if err != nil {
		t.Fatal(err)
	}
	c, err := types.ParseChainConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// without returns a chain that stores the headers of b except those of the
// given numbers.
func without(b *builder, numbers ...uint64) *memChain {
	c := newMemChain()
	for _, h := range b.hs {
		skip := false
		for _, n := range numbers {
			skip = skip || h.Number.CmpUint64(n) == 0
		}
		if !skip {
			c.add(h)
		}
	}
	return c
}

// notStored checks that err is the failure of step with class
// ErrUnknownAncestor and the cause ErrAncestorNotStored, and that its text
// is the text the step had before the cause was added.
func notStored(t *testing.T, what string, err error, step string) {
	t.Helper()
	var se *StepError
	if !errors.As(err, &se) || se.Step != step || se.Class != "ErrUnknownAncestor" {
		t.Fatalf("%s: %v is not the %s failure", what, err, step)
	}
	if !errors.Is(err, ErrUnknownAncestor) || !errors.Is(err, ErrAncestorNotStored) {
		t.Fatalf("%s: %v does not keep both ErrUnknownAncestor and ErrAncestorNotStored", what, err)
	}
	if want := step + ": unknown ancestor"; err.Error() != want {
		t.Fatalf("%s: text %q, want %q", what, err.Error(), want)
	}
}

// stored checks that err is ErrUnknownAncestor without the cause
// ErrAncestorNotStored.
func stored(t *testing.T, what string, err error) {
	t.Helper()
	if !errors.Is(err, ErrUnknownAncestor) || errors.Is(err, ErrAncestorNotStored) {
		t.Fatalf("%s: %v", what, err)
	}
}

// A header whose parent, or an ancestor up to the governing epoch block, is
// not stored fails with the cause ErrAncestorNotStored at whichever step
// looks the parent up first. The class and the text stay those of
// ErrUnknownAncestor.
func TestMissingAncestorIsNotStored(t *testing.T) {
	b := newBuilder(t)
	b.build(6)
	h := b.propose(0, nil, nil) // block 7, governed by epoch block 4

	// The parent (block 6) is not stored: V0a fails at its first lookup.
	env := b.env(h.Time)
	env.Chain = without(b, 6)
	_, _, err := ValidatorsForVerifying(env, h, nil)
	notStored(t, "V0a parent", err, "V0a")
	notStored(t, "V0a parent, header", VerifyHeader(env, h, nil, headerOnly), "V0a")
	_, err = VerifyProposal(env, &types.Block{Header: h})
	notStored(t, "V0a parent, proposal", err, "V0a")

	// An ancestor between the parent and the epoch block (block 5) is not
	// stored: V0a fails in the middle of its walk.
	env.Chain = without(b, 5)
	_, _, err = ValidatorsForVerifying(env, h, nil)
	notStored(t, "V0a ancestor", err, "V0a")

	// A supplied lookup finds the set of block 7 without the parent: V0b
	// fails.
	env.Chain = without(b, 6)
	env.ValidatorLookup = func(n types.Height, parent types.Hash, parents []*types.Header) (*validator.Set, error) {
		return validator.ValidatorsAt(b.chain, b.cfg, n, parent, parents)
	}
	_, _, err = ValidatorsForVerifying(env, h, nil)
	notStored(t, "V0b", err, "V0b")
	env.ValidatorLookup = nil

	// With the number rule or the epoch rule the parent is looked up
	// before V0a.
	for _, rule := range []string{"rejectNumberJump", "epochInfoInProposal"} {
		env := b.env(h.Time)
		env.Config = withRules(t, b, map[string]any{rule: 0})
		env.Chain = without(b, 6)
		_, _, err := ValidatorsForVerifying(env, h, nil)
		notStored(t, rule, err, map[string]string{"rejectNumberJump": "number", "epochInfoInProposal": "epoch_info"}[rule])
	}
}

// A failure that does not come from a missing header keeps
// ErrUnknownAncestor without the cause ErrAncestorNotStored: a stored epoch
// block without EpochInfo, the other causes of a supplied lookup, a header
// whose number does not follow its stored parent, and the headers after the
// first failure of a batch.
func TestStoredAncestorFailureIsNotNotStored(t *testing.T) {
	b := newBuilder(t)
	b.build(3)
	// Block 4 is an epoch block stored without EpochInfo, so the set of
	// block 5 cannot be determined.
	b.store(b.seal(b.propose(3, nil, nil), 0, []int{0, 1, 2}))
	h := b.propose(1, nil, nil)
	env := b.env(h.Time)
	_, _, err := ValidatorsForVerifying(env, h, nil)
	stored(t, "epoch block without EpochInfo", err)
	if !errors.Is(err, validator.ErrEpochInfoNil) {
		t.Fatalf("cause lost: %v", err)
	}
	next := h.Copy()
	next.Number = h.Number.AddUint64(1)
	errs := VerifyHeaderBatch(env, []*types.Header{h, next}, headerOnly)
	stored(t, "batch", errs[0])
	if errs[1] != ErrUnknownAncestor {
		t.Fatalf("header after the first failure: %v", errs[1])
	}
	for _, cause := range []error{validator.ErrNoProposerPolicy, validator.ErrKeysShort, ErrInvalidExtraDataFormat, validator.ErrUnknownAncestor} {
		env.ValidatorLookup = func(types.Height, types.Hash, []*types.Header) (*validator.Set, error) { return nil, cause }
		_, _, err := ValidatorsForVerifying(env, h, nil)
		stored(t, cause.Error(), err)
	}

	// The parent of a header with a wrong number is stored, at another
	// number.
	b = newBuilder(t)
	b.build(3)
	h = b.propose(0, nil, nil)
	h.Number = h.Number.AddUint64(1)
	env = b.env(h.Time)
	_, _, err = ValidatorsForVerifying(env, h, nil)
	stored(t, "wrong number", err)
	var se *StepError
	if !errors.As(err, &se) || se.Step != "V0a" {
		t.Fatalf("wrong number: %v", err)
	}
	// With the number rule the parent is found by hash and the number is
	// checked.
	env.Config = withRules(t, b, map[string]any{"rejectNumberJump": 0})
	if _, _, err := ValidatorsForVerifying(env, h, nil); !errors.Is(err, ErrInvalidNumber) {
		t.Fatalf("wrong number with the number rule: %v", err)
	}
	// A parent supplied in a batch that is not the header's parent.
	other := h.Copy()
	other.Number = types.HeightFromUint64(3)
	other.Root = types.Hash{1}
	if codec.BlockHash(other) == h.ParentHash {
		t.Fatal("fixture")
	}
	h.Number = types.HeightFromUint64(4)
	for _, rule := range []string{"rejectNumberJump", "epochInfoInProposal"} {
		env := b.env(h.Time)
		env.Config = withRules(t, b, map[string]any{rule: 0})
		_, _, err := ValidatorsForVerifying(env, h, []*types.Header{other})
		stored(t, rule+" disconnected parent", err)
	}
}

// NotStored keeps the class and the text of the error it marks.
func TestNotStoredKeepsError(t *testing.T) {
	other := errors.New("other")
	err := validator.NotStored(other)
	if !errors.Is(err, other) || !errors.Is(err, ErrAncestorNotStored) || errors.Is(err, ErrUnknownAncestor) || err.Error() != "other" {
		t.Fatalf("%v", err)
	}
	if errors.Is(ErrUnknownAncestor, ErrAncestorNotStored) || errors.Is(ErrAncestorNotStored, ErrUnknownAncestor) {
		t.Fatal("the sentinels match each other")
	}
}
