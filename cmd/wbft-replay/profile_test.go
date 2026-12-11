package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"testing"

	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/codec/rlp"
	"github.com/0xmhha/wbft/conformance/stepdriver"
	"github.com/0xmhha/wbft/consensus/privval"
	"github.com/0xmhha/wbft/consensus/wal"
	"github.com/0xmhha/wbft/internal/fsys"
	"github.com/0xmhha/wbft/observe/journal"
	"github.com/0xmhha/wbft/types"
)

// futureProfileJournal writes a fresh unsigned metadata model of a journal
// from a newer writer: either its segment declares a round-change domain
// description version after the one this core reads, or it carries a signer
// source of a later profile version. No runtime journal, signer state or
// signed payload is involved.
func futureProfileJournal(t *testing.T, profile string) string {
	t.Helper()
	genesis := types.Hash{1}
	id := journal.Identity{Run: "future-profile", ChainID: big.NewInt(7), GenesisHash: genesis}
	id.Core.ChainConfig = []byte(`{"chainId":7,"anzeon":{"wbft":{"requestTimeoutSeconds":1,"proposerPolicy":0}},"wbftRules":{"consensusRules":{"roundChangeDomain":10}}}`)
	config, err := types.ParseChainConfig(id.Core.ChainConfig)
	if err != nil {
		t.Fatal(err)
	}
	domain, err := types.DomainForConfig(config, genesis)
	if err != nil {
		t.Fatal(err)
	}
	if id.Core.DomainBytes, err = codec.EncodeRoundChangeDomain(domain); err != nil {
		t.Fatal(err)
	}
	mem := fsys.NewMem()
	w, err := journal.Open(journal.Options{FS: mem, Dir: "/header", Synchronous: true}, id)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	reader, err := wal.OpenReader(mem, "/header", wal.Position{})
	if err != nil {
		t.Fatal(err)
	}
	header, _, err := reader.Next()
	if err != nil || header.Kind != uint8(journal.KindSegment) {
		t.Fatal("missing segment header", err)
	}
	records := []wal.Record{header}
	switch profile {
	case "domain":
		// The declaration is the last field of the segment body.
		fields, err := rlp.ListItems(header.Body)
		if err != nil {
			t.Fatal(err)
		}
		last := len(fields) - 1
		if encoded, err := rlp.Encode(id.Core.DomainBytes); err != nil || !bytes.Equal(fields[last], encoded) {
			t.Fatal("segment layout changed", err)
		}
		future, err := rlp.Encode([]any{types.RoundChangeDomainVersion + 1, big.NewInt(7), genesis, big.NewInt(10)})
		if err != nil {
			t.Fatal(err)
		}
		if fields[last], err = rlp.Encode(future); err != nil {
			t.Fatal(err)
		}
		body, err := rlp.Encode(fields)
		if err != nil {
			t.Fatal(err)
		}
		records[0] = wal.Record{Format: header.Format, Kind: header.Kind, Body: body}
	case "signer":
		body, err := rlp.Encode(struct {
			Format, JSeq uint64
			Source       journal.SignerRec
		}{journal.Format, 2, journal.SignerRec{Source: privval.Source{Version: privval.DomainSourceVersion + 1}}})
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, wal.Record{Format: journal.Format, Kind: uint8(journal.KindSigner), Body: body})
	default:
		t.Fatal("unknown profile", profile)
	}
	dir := t.TempDir()
	out, _, err := wal.Open(fsys.OS{}, dir, wal.Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, record := range records {
		if _, err := out.Append(record); err != nil {
			t.Fatal(err)
		}
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
	return dir
}

// A journal that declares a source profile this core does not read is
// reported as unsupported_profile by both the closed and the timed replay,
// not as a generic replay_error.
func TestUnsupportedSourceProfileIsReportedAsUnsupported(t *testing.T) {
	_, chain := export(t)
	seconds := uint64(1)
	policy := &stepdriver.TimerPolicy{RequestTimeoutSeconds: &seconds}
	for _, profile := range []string{"domain", "signer"} {
		dir := futureProfileJournal(t, profile)
		var input bytes.Buffer
		enc := json.NewEncoder(&input)
		for _, req := range []map[string]any{
			{"type": "hello", "protocol": Protocol},
			{"type": "replay", "id": 1, "journal": dir, "chain": chain},
			{"type": "timed_replay", "id": 2, "journal": dir, "chain": chain, "answer_scope": "context", "timer_policy": policy},
			{"type": "bye"},
		} {
			if err := enc.Encode(req); err != nil {
				t.Fatal(err)
			}
		}
		var output bytes.Buffer
		if err := serve(&input, &output); err != nil {
			t.Fatal(err)
		}
		codes, texts := map[float64]any{}, map[float64]any{}
		dec := json.NewDecoder(&output)
		for dec.More() {
			var reply map[string]any
			if err := dec.Decode(&reply); err != nil {
				t.Fatal(err)
			}
			switch reply["type"] {
			case "hello":
			case "error":
				codes[reply["id"].(float64)], texts[reply["id"].(float64)] = reply["code"], reply["error"]
			default:
				t.Fatal(profile, "unexpected reply", reply)
			}
		}
		if codes[1] != "unsupported_profile" || codes[2] != "unsupported_profile" {
			t.Errorf("%s profile: replay code %v (%v), timed replay code %v (%v)", profile, codes[1], texts[1], codes[2], texts[2])
		}
	}
}

// The unsupported class follows the sentinels of the readers; a malformed
// declaration of a supported version or any other failure is not included.
func TestUnsupportedProfileSentinels(t *testing.T) {
	for _, err := range []error{
		fmt.Errorf("%w: validator key presence witness missing", stepdriver.ErrUnsupported),
		fmt.Errorf("%w: %w", stepdriver.ErrUnsupported, journal.ErrDomainSourceUnsupported),
		&stepdriver.TraceError{WriterRun: "w", Err: stepdriver.ErrUnsupported},
		journal.ErrDomainSourceUnsupported,
		journal.ErrSignerSourceUnsupported,
		fmt.Errorf("%w: %w", journal.ErrSignerSourceUnsupported, types.ErrRoundChangeDomainVersion),
		types.ErrRoundChangeDomainVersion,
	} {
		if !unsupportedProfile(err) {
			t.Error("unsupported profile not classified:", err)
		}
	}
	for _, err := range []error{nil, errors.New("read failed"), types.ErrRoundChangeDomain, stepdriver.ErrTraceConfiguration, stepdriver.ErrTraceGap, journal.ErrRecord, journal.ErrUnsupported} {
		if unsupportedProfile(err) {
			t.Error("other failure classified as unsupported profile:", err)
		}
	}
}
