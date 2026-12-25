package schema

import (
	"encoding/json"
	"errors"
	"go/ast"
	"go/constant"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

const modulePath = "github.com/0xmhha/wbft"

// program is the type-checked non-test code of the module. Packages outside
// the module are not loaded: an expression that needs them has no type.
type program struct {
	t        *testing.T
	fset     *token.FileSet
	files    map[string][]*ast.File
	packages map[string]*types.Package
	info     *types.Info
	funcs    map[types.Object]*ast.FuncDecl
	methods  map[string][]types.Object
	writes   map[types.Object][]write // to a variable, parameter or struct field
	compared map[types.Object]values  // the constants the code compares it with
	records  []*ast.CompositeLit
}

// operand is result i of the call x, or the single value of x.
type operand struct {
	x ast.Expr
	i int
}

// write is an assignment to a variable or, with keys, to an entry of the
// map it holds.
type write struct {
	operand
	keys []ast.Expr
}

// literal returns the entry that w writes as a map literal.
func (w write) literal() ast.Expr {
	x := w.x
	for _, k := range slices.Backward(w.keys) {
		x = &ast.CompositeLit{Type: k, Elts: []ast.Expr{&ast.KeyValueExpr{Key: k, Value: x}}}
	}
	return x
}

// values is a set of constants by their JSON text; null has no constant.
type values map[string]constant.Value

func (v values) add(c constant.Value) {
	var text []byte
	switch {
	case c == nil:
		text = []byte("null")
	case c.Kind() == constant.String:
		text, _ = json.Marshal(constant.StringVal(c))
	default:
		text = []byte(c.ExactString())
	}
	v[string(text)] = c
}

func loadProgram(t *testing.T) *program {
	t.Helper()
	p := &program{t: t, fset: token.NewFileSet(), files: map[string][]*ast.File{}, packages: map[string]*types.Package{},
		info:  &types.Info{Types: map[ast.Expr]types.TypeAndValue{}, Defs: map[*ast.Ident]types.Object{}, Uses: map[*ast.Ident]types.Object{}},
		funcs: map[types.Object]*ast.FuncDecl{}, methods: map[string][]types.Object{},
		writes: map[types.Object][]write{}, compared: map[types.Object]values{}}
	root := filepath.Join("..", "..", "..")
	err := filepath.WalkDir(root, func(file string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if file == root {
				return nil
			}
			// Another module, test data or a hidden directory.
			if _, err := os.Stat(filepath.Join(file, "go.mod")); err == nil || d.Name() == "testdata" || strings.HasPrefix(d.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(file, ".go") || strings.HasSuffix(file, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(p.fset, file, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		dir, err := filepath.Rel(root, filepath.Dir(file))
		if err != nil {
			return err
		}
		pkg := path.Join(modulePath, filepath.ToSlash(dir))
		p.files[pkg] = append(p.files[pkg], f)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	order := slices.Sorted(maps.Keys(p.files))
	for _, pkg := range order {
		if _, err := p.Import(pkg); err != nil {
			t.Fatal(err)
		}
		for _, f := range p.files[pkg] {
			for _, d := range f.Decls {
				if fn, ok := d.(*ast.FuncDecl); ok {
					o := p.info.Defs[fn.Name]
					p.funcs[o] = fn
					if fn.Recv != nil {
						p.methods[fn.Name.Name] = append(p.methods[fn.Name.Name], o)
					}
				}
			}
		}
	}
	for _, pkg := range order {
		for _, f := range p.files[pkg] {
			ast.Inspect(f, func(n ast.Node) bool { p.index(n); return true })
		}
	}
	return p
}

// Import implements types.Importer for the packages of the module.
func (p *program) Import(pkg string) (*types.Package, error) {
	if p.packages[pkg] == nil {
		if p.files[pkg] == nil {
			return nil, errors.New("outside the module")
		}
		conf := types.Config{Importer: p, Error: func(error) {}}
		p.packages[pkg], _ = conf.Check(pkg, p.fset, p.files[pkg], p.info)
	}
	return p.packages[pkg], nil
}

// index records what the statement or expression n writes, and to what.
func (p *program) index(n ast.Node) {
	assign := func(left []ast.Expr, right []ast.Expr) {
		for i, l := range left {
			if len(left) == len(right) {
				p.write(l, operand{x: right[i]})
			} else if len(right) == 1 {
				p.write(l, operand{right[0], i})
			}
		}
	}
	switch n := n.(type) {
	case *ast.AssignStmt:
		assign(n.Lhs, n.Rhs)
	case *ast.ValueSpec:
		names := make([]ast.Expr, len(n.Names))
		for i, id := range n.Names {
			names[i] = id
		}
		assign(names, n.Values)
	case *ast.RangeStmt:
		if l, ok := ast.Unparen(n.X).(*ast.CompositeLit); ok {
			for _, e := range l.Elts {
				if kv, ok := e.(*ast.KeyValueExpr); ok {
					p.write(n.Key, operand{x: kv.Key})
					e = kv.Value
				}
				p.write(n.Value, operand{x: e})
			}
		}
	case *ast.CompositeLit:
		typ := p.info.TypeOf(n)
		if is(typ, "observe/event", "Record") && len(n.Elts) > 0 {
			p.records = append(p.records, n)
		}
		for i, e := range n.Elts {
			if f, _ := field(typ, i, e); f != nil {
				if kv, ok := e.(*ast.KeyValueExpr); ok {
					e = kv.Value
				}
				p.writes[f] = append(p.writes[f], write{operand: operand{x: e}})
			}
		}
	case *ast.CallExpr:
		callee, ok := p.object(n.Fun).(*types.Func)
		if !ok {
			return
		}
		targets := []types.Object{callee}
		if r := callee.Signature().Recv(); r != nil && types.IsInterface(r.Type()) {
			targets = p.methods[callee.Name()]
		}
		for _, target := range targets {
			params := target.(*types.Func).Signature().Params()
			for i, a := range n.Args {
				if i < params.Len() && params.Len() == callee.Signature().Params().Len() && (!callee.Signature().Variadic() || i < params.Len()-1) {
					p.writes[params.At(i)] = append(p.writes[params.At(i)], write{operand: operand{x: a}})
				}
			}
		}
	case *ast.BinaryExpr:
		if n.Op == token.EQL || n.Op == token.NEQ {
			p.compare(n.X, n.Y)
			p.compare(n.Y, n.X)
		}
	case *ast.SwitchStmt:
		for _, c := range n.Body.List {
			for _, x := range c.(*ast.CaseClause).List {
				p.compare(n.Tag, x)
			}
		}
	}
}

func (p *program) write(to ast.Expr, o operand) {
	var keys []ast.Expr
	for {
		switch x := to.(type) {
		case *ast.ParenExpr:
			to = x.X
		case *ast.StarExpr:
			to = x.X
		case *ast.TypeAssertExpr:
			to = x.X
		case *ast.IndexExpr:
			keys = append([]ast.Expr{x.Index}, keys...)
			to = x.X
		default:
			if v, ok := p.object(to).(*types.Var); ok {
				p.writes[v] = append(p.writes[v], write{o, keys})
			}
			return
		}
	}
}

func (p *program) compare(x, with ast.Expr) {
	c := p.info.Types[with].Value
	if v, ok := p.object(x).(*types.Var); ok && c != nil {
		if p.compared[v] == nil {
			p.compared[v] = values{}
		}
		if c.ExactString() != `""` { // a setting that is not set
			p.compared[v].add(c)
		}
	}
}

// object returns what the identifier or selector x names, or nil.
func (p *program) object(x ast.Expr) types.Object {
	switch x := x.(type) {
	case *ast.ParenExpr:
		return p.object(x.X)
	case *ast.SelectorExpr:
		return p.info.Uses[x.Sel]
	case *ast.Ident:
		return p.info.ObjectOf(x)
	}
	return nil
}

// is reports whether t is the type name of a package of the module.
func is(t types.Type, pkg, name string) bool {
	n, ok := t.(*types.Named)
	return ok && n.Obj().Name() == name && n.Obj().Pkg() != nil && n.Obj().Pkg().Path() == path.Join(modulePath, pkg)
}

// field returns the field that element i of a struct literal of type t sets
// and its name in JSON, or nil when t is not a struct.
func field(t types.Type, i int, e ast.Expr) (*types.Var, string) {
	if t == nil {
		return nil, ""
	}
	s, ok := t.Underlying().(*types.Struct)
	if !ok {
		return nil, ""
	}
	if kv, ok := e.(*ast.KeyValueExpr); ok {
		for i = 0; s.Field(i).Name() != kv.Key.(*ast.Ident).Name; i++ {
		}
	}
	tag, _, _ := strings.Cut(reflect.StructTag(s.Tag(i)).Get("json"), ",")
	return s.Field(i), tag
}

// values returns the constants that o can be and whether it could follow
// every one of them: through variables, parameters, fields, functions and
// concatenations, whatever the conditions on the way. What it cannot follow,
// and an exported field, which another module can set, can be every constant
// of its type or, for a setting without a type of its own, every constant
// the code compares it with.
func (p *program) values(o operand, seen map[types.Object]bool) (values, bool) {
	out := values{}
	x := ast.Unparen(o.x)
	tv := p.info.Types[x]
	if tv.Value != nil || tv.IsNil() {
		out.add(tv.Value)
		return out, true
	}
	follow := func(ops []operand) bool {
		for _, o := range ops {
			v, ok := p.values(o, seen)
			if !ok {
				return false
			}
			maps.Copy(out, v)
		}
		return len(ops) > 0
	}
	var origin types.Object
	switch x := x.(type) {
	case *ast.CallExpr:
		if p.info.Types[x.Fun].IsType() {
			if follow([]operand{{x: x.Args[0]}}) {
				return out, true
			}
		} else if ops := p.results(x, o.i, seen); follow(ops) {
			return out, true
		}
	case *ast.BinaryExpr:
		a, okA := p.values(operand{x: x.X}, seen)
		b, okB := p.values(operand{x: x.Y}, seen)
		if x.Op == token.ADD && okA && okB {
			for _, a := range a { //wbft:unordered a set
				for _, b := range b { //wbft:unordered a set
					out.add(constant.BinaryOp(a, token.ADD, b))
				}
			}
			return out, true
		}
	case *ast.Ident, *ast.SelectorExpr:
		v, ok := p.object(x).(*types.Var)
		if !ok {
			break
		}
		if origin = v; v.IsField() && v.Exported() && len(constants(tv.Type)) > 0 {
			break
		}
		if seen[v] {
			return out, true
		}
		inner := maps.Clone(seen)
		if inner == nil {
			inner = map[types.Object]bool{}
		}
		inner[v] = true
		seen = inner
		var ops []operand
		for _, w := range p.writes[v] {
			if w.keys == nil {
				ops = append(ops, w.operand)
			}
		}
		if follow(ops) {
			return out, true
		}
	}
	if out = constants(tv.Type); len(out) == 0 {
		out = p.compared[origin]
	}
	return out, len(out) > 0
}

// constants returns the declared constants of the named type t.
func constants(t types.Type) values {
	out := values{}
	if n, ok := t.(*types.Named); ok && n.Obj().Pkg() != nil {
		scope := n.Obj().Pkg().Scope()
		for _, name := range scope.Names() {
			if c, ok := scope.Lookup(name).(*types.Const); ok && types.Identical(c.Type(), n) {
				out.add(c.Val())
			}
		}
	}
	return out
}

// results returns what a function of the module returns as result i. Of a
// switch over the receiver or a parameter whose cases only return, such as
// that of a String method, it takes the cases of the values that the call
// passes.
func (p *program) results(c *ast.CallExpr, i int, seen map[types.Object]bool) []operand {
	fn := p.funcs[p.object(c.Fun)]
	if fn == nil || fn.Body == nil {
		return nil
	}
	var returns []*ast.ReturnStmt
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if r, ok := n.(*ast.ReturnStmt); ok {
			returns = append(returns, r)
		}
		_, nested := n.(*ast.FuncLit)
		return !nested
	})
	for _, s := range fn.Body.List {
		s, ok := s.(*ast.SwitchStmt)
		if !ok || s.Tag == nil {
			continue
		}
		var arg ast.Expr
		tag := p.object(s.Tag)
		if fn.Recv != nil && len(fn.Recv.List[0].Names) > 0 && tag == p.info.Defs[fn.Recv.List[0].Names[0]] {
			arg = ast.Unparen(c.Fun).(*ast.SelectorExpr).X
		}
		params := p.info.Defs[fn.Name].(*types.Func).Signature().Params()
		for i := range params.Len() {
			if params.At(i) == tag {
				arg = c.Args[i]
			}
		}
		if arg == nil {
			continue
		}
		if passed, ok := p.values(operand{x: arg}, seen); ok {
			returns = p.taken(s, passed, returns)
		}
	}
	out := make([]operand, 0, len(returns))
	for _, r := range returns {
		switch {
		case len(r.Results) == 0:
			var names []*ast.Ident
			for _, f := range fn.Type.Results.List {
				names = append(names, f.Names...)
			}
			out = append(out, operand{x: names[i]})
		case len(r.Results) == 1:
			out = append(out, operand{r.Results[0], i})
		default:
			out = append(out, operand{x: r.Results[i]})
		}
	}
	return out
}

// taken returns the returns that remain when the switch s sees only the
// values passed. It drops none when a case does more than return.
func (p *program) taken(s *ast.SwitchStmt, passed values, returns []*ast.ReturnStmt) []*ast.ReturnStmt {
	chosen := map[ast.Node]bool{}
	for _, v := range passed { //wbft:unordered a set
		var to ast.Node = s // the code after the switch
		for _, c := range s.Body.List {
			c := c.(*ast.CaseClause)
			if len(c.Body) != 1 {
				return returns
			}
			if _, ok := c.Body[0].(*ast.ReturnStmt); !ok {
				return returns
			}
			match := c.List == nil && to == s
			for _, x := range c.List {
				k := p.info.Types[x].Value
				match = match || k != nil && v != nil && constant.Compare(k, token.EQL, v)
			}
			if match {
				to = c
			}
		}
		chosen[to] = true
	}
	return slices.DeleteFunc(returns, func(r *ast.ReturnStmt) bool {
		for _, c := range s.Body.List {
			if c.Pos() <= r.Pos() && r.End() <= c.End() {
				return !chosen[c]
			}
		}
		return r.Pos() > s.End() && !chosen[s]
	})
}
