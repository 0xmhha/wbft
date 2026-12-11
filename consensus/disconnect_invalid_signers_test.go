package consensus

import "testing"

func TestDisconnectInvalidSignersRegistration(t *testing.T) {
	if DisconnectInvalidSigners != AdvanceOnCommitHeaderFailure+1 || !KnownImprovements().Has(DisconnectInvalidSigners) ||
		RestartSafety.Has(DisconnectInvalidSigners) {
		t.Fatal("selection changed existing defaults or bit order")
	}
	if k, ok := ParseImprovement("disconnect_invalid_signers"); !ok || k != DisconnectInvalidSigners {
		t.Fatal("disconnect_invalid_signers is not named")
	}
}
