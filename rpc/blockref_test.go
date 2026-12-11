package rpc

import (
	"encoding/json"
	"math/big"
	"strings"
	"testing"

	"github.com/0xmhha/wbft/types"
)

// TestBlockRef reads every accepted form of a block reference and refuses
// the others.
func TestBlockRef(t *testing.T) {
	hash := "0x" + strings.Repeat("ab", 32)
	h := types.Hash{}
	if err := json.Unmarshal([]byte(`"`+hash+`"`), &h); err != nil {
		t.Fatal(err)
	}
	big64 := new(big.Int).Lsh(big.NewInt(1), 64)
	for _, c := range []struct {
		in     string
		tag    string
		number *big.Int
		hash   *types.Hash
	}{
		{in: `"latest"`, tag: "latest"},
		{in: `"finalized"`, tag: "finalized"},
		{in: `"safe"`, tag: "safe"},
		{in: `"earliest"`, tag: "earliest"},
		{in: `"0x1f"`, number: big.NewInt(31)},
		{in: `"31"`, number: big.NewInt(31)},
		{in: `31`, number: big.NewInt(31)},
		{in: `"0x10000000000000000"`, number: big64},
		{in: `"` + hash + `"`, hash: &h},
		{in: `{"blockNumber":"0x2"}`, number: big.NewInt(2)},
		{in: `{"blockHash":"` + hash + `"}`, hash: &h},
	} {
		var r BlockRef
		if err := json.Unmarshal([]byte(c.in), &r); err != nil {
			t.Errorf("%s: %v", c.in, err)
			continue
		}
		if r.tag != c.tag || (r.number == nil) != (c.number == nil) || r.number != nil && r.number.Cmp(c.number) != 0 ||
			(r.hash == nil) != (c.hash == nil) || r.hash != nil && *r.hash != *c.hash {
			t.Errorf("%s: read as %+v", c.in, r)
		}
	}
	for _, in := range []string{`"pending"`, `"-1"`, `"0xzz"`, `"head"`, `{}`, `{"blockNumber":"0x1","blockHash":"` + hash + `"}`,
		`{"blockHash":"0x12"}`, `{"number":"0x1"}`, `null`, `true`} {
		var r BlockRef
		if err := json.Unmarshal([]byte(in), &r); err == nil {
			t.Errorf("%s accepted as %+v", in, r)
		}
	}
}
