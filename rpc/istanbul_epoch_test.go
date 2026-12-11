package rpc

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/0xmhha/wbft/types"
)

// TestEpochJSONWithFewerBLSKeys checks the epoch information of
// istanbul_getWbftExtraInfo when it lists fewer BLS keys than validators,
// which the header rules accept: the validators without a key get a null
// key instead of failing the request, and complete epoch information is
// written as before.
func TestEpochJSONWithFewerBLSKeys(t *testing.T) {
	a := types.Address{0x0a}
	b := types.Address{0x0b}
	key := make([]byte, 48)
	key[0] = 0x01
	full := &types.EpochInfo{
		Candidates:    []types.Candidate{{Addr: a, Diligence: 1}, {Addr: b, Diligence: 2}},
		Validators:    []uint32{0, 1},
		BLSPublicKeys: [][]byte{key, key},
	}
	short := &types.EpochInfo{Candidates: full.Candidates, Validators: full.Validators, BLSPublicKeys: full.BLSPublicKeys[:1]}

	keyHex := "0x01" + strings.Repeat("00", 47)
	want := `{"candidates":[{"addr":"` + a.Hex() + `","diligence":"0x1"},{"addr":"` + b.Hex() + `","diligence":"0x2"}],` +
		`"validators":[{"addr":"` + a.Hex() + `","bls":"` + keyHex + `","index":"0x0"},{"addr":"` + b.Hex() + `","bls":"` + keyHex + `","index":"0x1"}]}`
	if got, err := json.Marshal(epochJSON(full)); err != nil || string(got) != want {
		t.Fatalf("complete epoch information:\n got %s %v\nwant %s", got, err, want)
	}

	want = `{"candidates":[{"addr":"` + a.Hex() + `","diligence":"0x1"},{"addr":"` + b.Hex() + `","diligence":"0x2"}],` +
		`"validators":[{"addr":"` + a.Hex() + `","bls":"` + keyHex + `","index":"0x0"},{"addr":"` + b.Hex() + `","bls":null,"index":"0x1"}]}`
	if got, err := json.Marshal(epochJSON(short)); err != nil || string(got) != want {
		t.Fatalf("fewer keys than validators:\n got %s %v\nwant %s", got, err, want)
	}
}
