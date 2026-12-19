package schema

import (
	"bytes"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/0xmhha/wbft/observe/event"
	"github.com/0xmhha/wbft/types"
)

// declaredRules returns the values of the RuleName constants that the
// non-test files of the types package declare.
func declaredRules(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob("../../../types/*.go")
	if err != nil {
		t.Fatal(err)
	}
	var declared []string
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			g, ok := d.(*ast.GenDecl)
			if !ok || g.Tok != token.CONST {
				continue
			}
			for _, sp := range g.Specs {
				v := sp.(*ast.ValueSpec)
				if id, ok := v.Type.(*ast.Ident); !ok || id.Name != "RuleName" {
					continue
				}
				for _, x := range v.Values {
					lit, ok := x.(*ast.BasicLit)
					if !ok {
						t.Fatalf("%s: RuleName constant is not a string literal", path)
					}
					name, err := strconv.Unquote(lit.Value)
					if err != nil {
						t.Fatal(err)
					}
					declared = append(declared, name)
				}
			}
		}
	}
	slices.Sort(declared)
	return declared
}

// TestRuleActivationsCoverTypesRules: NODE_START.rule_activations lists
// exactly the rules that types declares, and a chain that configures every
// one of them writes a start event the schema accepts. A rule added to
// types without a schema entry fails here instead of making event readers
// reject the start event of a node that configures it.
func TestRuleActivationsCoverTypesRules(t *testing.T) {
	declared := declaredRules(t)
	if len(declared) == 0 {
		t.Fatal("no RuleName constants found in types")
	}

	// Every declared rule is one the chain configuration accepts. Activation
	// 1 for all of them satisfies the order checks between rules.
	entries := make([]string, len(declared))
	for i, name := range declared {
		entries[i] = strconv.Quote(name) + ":1"
	}
	c, err := types.ParseChainConfig([]byte(`{"anzeon":{"wbft":{"epochLength":100}},"wbftRules":{"consensusRules":{` + strings.Join(entries, ",") + `}}}`))
	if err != nil {
		t.Fatal(err)
	}
	activations := c.RuleActivations()
	var configured []string
	for name := range activations { //wbft:unordered sorted below
		configured = append(configured, string(name))
	}
	slices.Sort(configured)
	if !slices.Equal(configured, declared) {
		t.Fatalf("configured rules %v\ntypes rules %v", configured, declared)
	}

	// The schema lists exactly the declared rules.
	var doc struct {
		Defs map[string]struct {
			Properties map[string]struct {
				Properties map[string]json.RawMessage `json:"properties"`
			} `json:"properties"`
		} `json:"$defs"`
	}
	if err := json.Unmarshal(File(), &doc); err != nil {
		t.Fatal(err)
	}
	var listed []string
	for name := range doc.Defs["NODE_START"].Properties["rule_activations"].Properties { //wbft:unordered sorted below
		listed = append(listed, name)
	}
	slices.Sort(listed)
	if !slices.Equal(listed, declared) {
		t.Errorf("schema NODE_START.rule_activations %v\ntypes rules %v", listed, declared)
	}

	// The start event of that chain validates.
	s, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	w := event.NewWriter(&buf, types.Address{0x37}, "run-1")
	fields := map[string]any{"impl": "wbft", "mode": "embedded", "sign_floor": nil,
		"rules_digest": c.RulesDigest(), "rule_activations": activations,
		"wal_recovery": map[string]any{"records": 0, "torn_bytes": 0, "corrupted": 0}}
	if err := w.Write(event.Record{Kind: event.NodeStart, Fields: fields}, event.Stamp{Wall: time.Unix(1_700_000_000, 0)}); err != nil {
		t.Fatal(err)
	}
	if err := s.Validate(buf.Bytes()); err != nil {
		t.Errorf("start event with every rule: %v\n%s", err, buf.Bytes())
	}
}

// TestReadmeChainRuleKeysCoverTypesRules: the "Chain rules" section of the
// README names exactly the rules that types declares as the supported keys.
// A rule added to types without a README entry fails here.
func TestReadmeChainRuleKeysCoverTypesRules(t *testing.T) {
	declared := declaredRules(t)
	readme, err := os.ReadFile("../../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	// The key list runs from "The supported keys are" to the first period
	// that ends the sentence; every key in it is a backquoted name.
	text := string(readme)
	start := strings.Index(text, "The supported keys are ")
	if start < 0 {
		t.Fatal(`README: "The supported keys are" not found`)
	}
	end := strings.Index(text[start:], ". ")
	if end < 0 {
		t.Fatal("README: end of the supported keys sentence not found")
	}
	var listed []string
	for _, m := range regexp.MustCompile("`([A-Za-z]+)`").FindAllStringSubmatch(text[start:start+end], -1) {
		listed = append(listed, m[1])
	}
	slices.Sort(listed)
	if !slices.Equal(listed, declared) {
		t.Errorf("README supported keys %v\ntypes rules %v", listed, declared)
	}
}
