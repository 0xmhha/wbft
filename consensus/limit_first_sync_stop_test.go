package consensus

import "testing"

func TestLimitFirstSyncStopRegistration(t *testing.T) {
	if LimitFirstSyncStop != IgnoreLocalBadBlocks+1 || !KnownImprovements().Has(LimitFirstSyncStop) || RestartSafety.Has(LimitFirstSyncStop) || NodeDefaults.Has(LimitFirstSyncStop) {
		t.Fatal("selection changed existing defaults or bit order")
	}
	if k, ok := ParseImprovement("limit_first_sync_stop"); !ok || k != LimitFirstSyncStop {
		t.Fatal("limit_first_sync_stop is not named")
	}
}
