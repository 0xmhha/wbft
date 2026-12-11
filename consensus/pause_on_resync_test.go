package consensus

import "testing"

func TestPauseOnResyncRegistration(t *testing.T) {
	if PauseOnResync != DisconnectInvalidSigners+1 || !KnownImprovements().Has(PauseOnResync) || RestartSafety.Has(PauseOnResync) {
		t.Fatal("selection changed existing defaults or bit order")
	}
	if k, ok := ParseImprovement("pause_on_resync"); !ok || k != PauseOnResync {
		t.Fatal("pause_on_resync is not named")
	}
}
