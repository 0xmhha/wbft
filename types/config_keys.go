package types

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// wbftKeys are the keys of anzeon.wbft and of a transition that a node reads
// (WBFTParams), compared as encoding/json compares them: without case.
var wbftKeys = []string{"requestTimeoutSeconds", "blockPeriodSeconds", "epochLength", "allowedFutureBlockTime", "proposerPolicy", "maxRequestTimeoutSeconds"}

// UnusedChainConfigKeys lists the keys of a chain configuration that look
// like consensus settings but that no node reads, so that they have no
// effect: a top-level qbft, istanbul or ibft2 section, keys of anzeon other
// than wbft, init and systemContracts, keys of anzeon.wbft and of a
// transition other than the WBFT parameters (and a transition's block).
// Keys are compared without case, as encoding/json reads them. The paths
// are grouped in that order, sorted within each object; transitions keep
// their position in the configuration. The other keys belong to the
// execution layer and are not reported.
func UnusedChainConfigKeys(raw []byte) ([]string, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return nil, err
	}
	var out []string
	for _, k := range sortedKeys(top) {
		if foldIn(k, "qbft", "istanbul", "ibft2") {
			out = append(out, k)
		}
	}
	if anzeon, ok := object(top, "anzeon"); ok {
		for _, k := range sortedKeys(anzeon) {
			if !foldIn(k, "wbft", "init", "systemContracts") {
				out = append(out, "anzeon."+k)
			}
		}
		if wbft, ok := object(anzeon, "wbft"); ok {
			for _, k := range sortedKeys(wbft) {
				if !foldIn(k, wbftKeys...) {
					out = append(out, "anzeon.wbft."+k)
				}
			}
		}
	}
	if v, ok := field(top, "transitions"); ok {
		var list []json.RawMessage
		if json.Unmarshal(v, &list) == nil {
			for i, e := range list {
				var tr map[string]json.RawMessage
				if json.Unmarshal(e, &tr) != nil {
					continue
				}
				for _, k := range sortedKeys(tr) {
					if !foldIn(k, "block") && !foldIn(k, wbftKeys...) {
						out = append(out, fmt.Sprintf("transitions[%d].%s", i, k))
					}
				}
			}
		}
	}
	return out, nil
}

func sortedKeys(m map[string]json.RawMessage) []string {
	keys := make([]string, 0, len(m))
	for k := range m { //wbft:unordered sorted below
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func foldIn(k string, names ...string) bool {
	return slices.ContainsFunc(names, func(n string) bool { return strings.EqualFold(k, n) })
}

// field finds name in m as encoding/json does: the exact key, else the
// first key equal without case.
func field(m map[string]json.RawMessage, name string) (json.RawMessage, bool) {
	if v, ok := m[name]; ok {
		return v, true
	}
	for _, k := range sortedKeys(m) {
		if strings.EqualFold(k, name) {
			return m[k], true
		}
	}
	return nil, false
}

// object is field decoded as a JSON object; not ok for another value.
func object(m map[string]json.RawMessage, name string) (map[string]json.RawMessage, bool) {
	v, ok := field(m, name)
	if !ok {
		return nil, false
	}
	var o map[string]json.RawMessage
	if json.Unmarshal(v, &o) != nil || o == nil {
		return nil, false
	}
	return o, true
}
