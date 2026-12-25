package schema

import (
	"encoding/json"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"maps"
	"slices"
	"strings"
	"testing"
)

// place is a field of a record: the definitions of the kinds that the record
// can have and the names on the way to it, "[]" for the items of an array.
type place struct {
	kinds map[string]*node
	path  []string
}

func (at place) in(name string) place {
	return place{at.kinds, append(slices.Clip(at.path), name)}
}

func (at place) String() string {
	return strings.Join(slices.Sorted(maps.Keys(at.kinds)), "|") + "." + strings.Join(at.path, ".")
}

// facets returns the schemas that apply to a value of n, n included.
func facets(n *node) []*node {
	out := []*node{n}
	if n.target != nil {
		out = append(out, facets(n.target)...)
	}
	for _, s := range slices.Concat(n.allOf, n.oneOf) {
		out = append(out, facets(s)...)
	}
	return out
}

// child returns the schema of a field, or of the items of an array, in n
// itself.
func child(n *node, name string) *node {
	if name == "[]" {
		return n.items
	}
	return n.props[name]
}

// schemas returns the schemas of the field in the definition of one kind.
func schemas(def *node, path []string) []*node {
	out := facets(def)
	for _, name := range path {
		var next []*node
		for _, n := range out {
			if c := child(n, name); c != nil {
				next = append(next, facets(c)...)
			}
		}
		out = next
	}
	return out
}

func lists(n *node) bool { return n.enum != nil || n.hasConst }

// contains reports whether a field below one of the schemas lists values.
func contains(ns []*node) bool {
	return slices.ContainsFunc(ns, func(n *node) bool {
		for _, c := range n.props { //wbft:unordered any
			if f := facets(c); slices.ContainsFunc(f, lists) || contains(f) {
				return true
			}
		}
		return n.items != nil && (slices.ContainsFunc(facets(n.items), lists) || contains(facets(n.items)))
	})
}

// accepts reports whether def allows the value v in the field at path.
func accepts(def *node, path []string, v any) bool {
	if len(path) == 0 {
		_, err := validate(def, v, "")
		return err == nil
	}
	if c := child(def, path[0]); c != nil && !accepts(c, path[1:], v) {
		return false
	}
	if def.target != nil && !accepts(def.target, path, v) {
		return false
	}
	for _, s := range def.allOf {
		if !accepts(s, path, v) {
			return false
		}
	}
	return def.oneOf == nil || slices.ContainsFunc(def.oneOf, func(s *node) bool { return accepts(s, path, v) })
}

// reader compares the records of a program with the schema.
type reader struct {
	*program
	written map[string]token.Position // each value of a field that lists values, as "KIND.field value"
	refused map[string]bool           // those that the schema does not accept
}

// read visits the value o of the field at.
func (r *reader) read(o operand, at place, seen map[types.Object]bool) {
	r.t.Helper()
	x := ast.Unparen(o.x)
	pos := r.fset.Position(x.Pos())
	var here []*node
	listed := false
	for kind, def := range at.kinds { //wbft:unordered each kind has its own entry
		ns := schemas(def, at.path)
		here = append(here, ns...)
		if len(at.path) == 0 || !slices.ContainsFunc(ns, lists) {
			continue
		}
		listed = true
		vs, ok := r.values(o, nil)
		if !ok {
			r.t.Fatalf("%s: this test cannot tell the values of %s; extend it", pos, at)
		}
		for text := range vs { //wbft:unordered a set
			var v any
			if err := decode([]byte(text), &v); err != nil {
				r.t.Fatal(err)
			}
			name := kind + "." + strings.Join(at.path, ".") + " " + text
			r.written[name] = pos
			if !accepts(def, at.path, v) {
				r.refused[name] = true
			}
		}
	}
	if listed {
		return
	}
	enter := func(name string, x ast.Expr) {
		in := at.in(name)
		known := false
		for _, def := range at.kinds { //wbft:unordered any
			known = known || len(schemas(def, in.path)) > 0
		}
		if known {
			r.read(operand{x: x}, in, seen)
		} else if slices.ContainsFunc(here, func(n *node) bool { return n.props != nil }) {
			r.t.Errorf("%s: the schema has no field %s", r.fset.Position(x.Pos()), in)
		}
	}
	switch x := x.(type) {
	case *ast.CompositeLit:
		for i, e := range x.Elts {
			kv, keyed := e.(*ast.KeyValueExpr)
			if f, tag := field(r.info.TypeOf(x), i, e); f != nil {
				if keyed {
					e = kv.Value
				}
				enter(tag, e)
				continue
			}
			if !keyed {
				r.read(operand{x: e}, at.in("[]"), seen)
				continue
			}
			names, ok := r.values(operand{x: kv.Key}, nil)
			if !ok && len(at.path) == 0 {
				r.t.Fatalf("%s: this test cannot tell the name of the field; extend it", r.fset.Position(kv.Pos()))
			}
			for _, name := range names { //wbft:unordered a set
				if name.Kind() == constant.String {
					enter(constant.StringVal(name), kv.Value)
				}
			}
		}
		return
	case *ast.UnaryExpr:
		if x.Op == token.AND {
			r.read(operand{x: x.X}, at, seen)
			return
		}
	case *ast.CallExpr:
		if b, ok := r.object(x.Fun).(*types.Builtin); ok {
			if b.Name() == "append" {
				r.read(operand{x: x.Args[0]}, at, seen)
				for _, a := range x.Args[1:] {
					r.read(operand{x: a}, at.in("[]"), seen)
				}
			}
			return
		}
		if results := r.results(x, o.i, nil); results != nil {
			for _, o := range results {
				r.read(o, at, seen)
			}
			return
		}
	case *ast.Ident, *ast.SelectorExpr:
		v, ok := r.object(x).(*types.Var)
		if !ok && r.info.Types[x].IsNil() || seen[v] {
			return
		}
		if len(r.writes[v]) == 0 {
			break
		}
		inner := maps.Clone(seen)
		inner[v] = true
		for _, w := range r.writes[v] {
			if w.keys == nil {
				r.read(w.operand, at, inner)
				continue
			}
			r.read(operand{x: w.literal()}, at, inner)
		}
		return
	}
	if len(at.path) == 0 || contains(here) {
		r.t.Fatalf("%s: this test cannot tell the fields of %s; extend it", pos, at)
	}
}

// notWritten are values that the reader finds, because it does not look at
// conditions, but that no record has.
var notWritten = map[string]string{
	`BACKLOG.reason ""`:           "pushed and replayed messages have no reason",
	`BACKLOG.reason "EXTRA_SEAL"`: "such a message is replayed",
	`BACKLOG.reason "FUTURE"`:     "such a message stays queued",
	`BACKLOG.reason "PROCESS"`:    "such a message is replayed",
	`BUILD_FINISHED.status ""`:    "the simulator's BUILD_STARTED has no status",
	`LOG_CONFIG.source "default"`: "a start applies the configured levels before the first record",
	`MSG_OUTCOME.check ""`:        "a message without a class has check null",
	`MSG_OUTCOME.reason ""`:       "a failure class without a reason is not recorded",
	`NODE_STOP.reason ""`:         "a failed start writes no stop",
}

// notUsed are values that the schema lists and no code of the module
// writes. They stay, so that no valid record becomes invalid.
var notUsed = map[string]string{
	`NODE_START.profile "improved"`: "the user of the simulator sets it",
	`SEND.cause "direct"`:           "reserved",
	`SEND.cause "gossip"`:           "declared, but nothing is recorded as sent for it",
	`SEND.cause "reconnect"`:        "declared, but nothing is recorded as sent for it",
}

// listed returns the values that the schema lists for the fields of ns, a
// field with the given name, and of the fields below it.
func listed(name string, ns []*node) []string {
	var out []string
	for _, n := range ns {
		values := n.enum
		if n.hasConst {
			values = append(slices.Clip(values), n.constant)
		}
		for _, v := range values {
			text, _ := json.Marshal(v)
			out = append(out, name+" "+string(text))
		}
		for _, k := range n.order {
			out = append(out, listed(name+"."+k, facets(n.props[k]))...)
		}
		if n.items != nil {
			out = append(out, listed(name+".[]", facets(n.items))...)
		}
	}
	return out
}

// TestSchemaCoversWrittenRecords compares the schema with the records that
// the code of the module builds: the names of the fields, and the values of
// each field for which the schema lists them. Both come from the code, so
// that a new timer, reason or condition without a schema entry fails here
// instead of making event readers reject the record.
func TestSchemaCoversWrittenRecords(t *testing.T) {
	s, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	defs, found := map[string]*node{}, map[string]bool{}
	for _, b := range s.root.oneOf {
		if k := deref(b).props["kind"]; k != nil {
			defs[k.constant.(string)] = deref(b)
		}
	}
	r := &reader{program: loadProgram(t), written: map[string]token.Position{}, refused: map[string]bool{}}
	for _, l := range r.records {
		pos := r.fset.Position(l.Pos())
		if entry(l, "Src") != nil {
			continue // the application owns the kind and the fields
		}
		kinds, ok := r.values(operand{x: entry(l, "Kind")}, nil)
		if !ok || entry(l, "Fields") == nil {
			t.Fatalf("%s: this test cannot tell the kind and the fields of the record; extend it", pos)
		}
		at := place{kinds: map[string]*node{}}
		for _, k := range kinds { //wbft:unordered a set
			kind := constant.StringVal(k)
			if defs[kind] == nil {
				t.Fatalf("%s: the schema has no kind %s", pos, kind)
			}
			at.kinds[kind], found[kind] = defs[kind], true
		}
		r.read(operand{x: entry(l, "Fields")}, at, map[types.Object]bool{})
	}
	for f := range r.packages[modulePath+"/observe/event"].Scope().Lookup("Record").Type().Underlying().(*types.Struct).Fields() {
		if n := len(r.writes[f]); f.Name() == "Kind" && n != len(r.records) {
			t.Fatalf("%d record literals, but the kind is set at %d places; extend this test", len(r.records), n)
		}
		for _, w := range r.writes[f] {
			for kind, def := range defs { //wbft:unordered each kind on its own
				if f.Name() == "Fields" && w.keys != nil { // added to a record of any kind
					r.read(operand{x: w.literal()}, place{kinds: map[string]*node{kind: def}}, map[types.Object]bool{})
				}
			}
		}
	}
	for _, v := range slices.Sorted(maps.Keys(r.refused)) {
		if notWritten[v] == "" {
			t.Errorf("%s: the code writes %s, which the schema does not accept", r.written[v], v)
		}
	}
	for v := range notWritten { //wbft:unordered each entry on its own
		if !r.refused[v] {
			t.Errorf("notWritten has %s, which the code does not have or the schema accepts", v)
		}
	}
	unused := map[string]bool{}
	for kind, def := range defs { //wbft:unordered each kind on its own
		if !found[kind] {
			t.Errorf("no record of the kind %s found in the code; extend this test", kind)
		}
		for _, n := range append(slices.Clone(def.oneOf), &node{props: def.props, order: def.order}) {
			for _, v := range listed(kind, facets(n)) {
				if _, ok := r.written[v]; !ok && !strings.HasPrefix(v, kind+".kind ") {
					unused[v] = true
				}
			}
		}
	}
	if want := slices.Sorted(maps.Keys(notUsed)); !slices.Equal(slices.Sorted(maps.Keys(unused)), want) {
		t.Errorf("listed in the schema and not written by the code: %v\nnotUsed: %v", slices.Sorted(maps.Keys(unused)), want)
	}
}

// entry returns the value of a field of a struct literal, or nil.
func entry(l *ast.CompositeLit, name string) ast.Expr {
	for _, e := range l.Elts {
		if kv, ok := e.(*ast.KeyValueExpr); ok && kv.Key.(*ast.Ident).Name == name {
			return kv.Value
		}
	}
	return nil
}
