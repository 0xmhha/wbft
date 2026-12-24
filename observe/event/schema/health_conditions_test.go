package schema

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// source is the parsed non-test code of the module, by package directory.
type source struct {
	t     *testing.T
	fset  *token.FileSet
	files map[string][]*ast.File
}

func moduleSource(t *testing.T) *source {
	t.Helper()
	s := &source{t: t, fset: token.NewFileSet(), files: map[string][]*ast.File{}}
	root := filepath.Join("..", "..", "..")
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path == root {
				return nil
			}
			// Another module, test data or a hidden directory.
			if _, err := os.Stat(filepath.Join(path, "go.mod")); err == nil || d.Name() == "testdata" || strings.HasPrefix(d.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(s.fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		s.files[filepath.Dir(path)] = append(s.files[filepath.Dir(path)], f)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// values returns the strings that x, an expression of function fn in package
// dir, can have. It follows what the writers of HEALTH records use: literals,
// their concatenation, local variables, parameters and struct fields.
func (s *source) values(dir string, fn *ast.FuncDecl, x ast.Expr) []string {
	s.t.Helper()
	var out []string
	add := func(fn *ast.FuncDecl, x ast.Expr) { out = append(out, s.values(dir, fn, x)...) }
	switch x := x.(type) {
	case *ast.BasicLit:
		if v, err := strconv.Unquote(x.Value); err == nil && x.Kind == token.STRING {
			return []string{v}
		}
	case *ast.BinaryExpr:
		if x.Op == token.ADD {
			for _, a := range s.values(dir, fn, x.X) {
				for _, b := range s.values(dir, fn, x.Y) {
					out = append(out, a+b)
				}
			}
		}
	case *ast.Ident:
		if i := parameter(fn, x.Name); i >= 0 {
			s.inspect(dir, func(caller *ast.FuncDecl, n ast.Node) {
				if c, ok := n.(*ast.CallExpr); ok && name(c.Fun) == fn.Name.Name && i < len(c.Args) {
					add(caller, c.Args[i])
				}
			})
			break
		}
		ast.Inspect(fn, func(n ast.Node) bool {
			if a, ok := n.(*ast.AssignStmt); ok && len(a.Lhs) == len(a.Rhs) {
				for i, l := range a.Lhs {
					if id, ok := l.(*ast.Ident); ok && id.Name == x.Name {
						add(fn, a.Rhs[i])
					}
				}
			}
			return true
		})
	case *ast.SelectorExpr:
		s.inspect(dir, func(fn *ast.FuncDecl, n ast.Node) {
			switch n := n.(type) {
			case *ast.KeyValueExpr:
				if id, ok := n.Key.(*ast.Ident); ok && id.Name == x.Sel.Name {
					add(fn, n.Value)
				}
			case *ast.AssignStmt:
				for i, l := range n.Lhs {
					if f, ok := l.(*ast.SelectorExpr); ok && f.Sel.Name == x.Sel.Name && len(n.Lhs) == len(n.Rhs) {
						add(fn, n.Rhs[i])
					}
				}
			}
		})
	}
	if len(out) == 0 {
		s.t.Fatalf("%s: this test cannot tell the values of the expression; extend it", s.fset.Position(x.Pos()))
	}
	return out
}

// inspect calls visit for every node of every function of package dir.
func (s *source) inspect(dir string, visit func(*ast.FuncDecl, ast.Node)) {
	for _, f := range s.files[dir] {
		for _, d := range f.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok {
				ast.Inspect(fn, func(n ast.Node) bool { visit(fn, n); return true })
			}
		}
	}
}

// name returns the last name of a function, method or type expression.
func name(x ast.Expr) string {
	switch x := x.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		return x.Sel.Name
	}
	return ""
}

// parameter returns the index of the parameter of fn with this name, or -1.
func parameter(fn *ast.FuncDecl, name string) int {
	i := 0
	for _, f := range fn.Type.Params.List {
		for _, id := range f.Names {
			if id.Name == name {
				return i
			}
			i++
		}
	}
	return -1
}

// entry returns the value of a key of a composite literal, or nil.
func entry(l *ast.CompositeLit, key string) ast.Expr {
	for _, e := range l.Elts {
		kv, ok := e.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		if lit, ok := kv.Key.(*ast.BasicLit); ok && lit.Value == strconv.Quote(key) || name(kv.Key) == key {
			return kv.Value
		}
	}
	return nil
}

// TestHealthConditionsCoverWriters: HEALTH.what lists exactly the conditions
// that the code writes, and the schema has every field of these records. A
// condition or a field added to the code without a schema entry fails here
// instead of making event readers reject the record.
func TestHealthConditionsCoverWriters(t *testing.T) {
	var doc struct {
		Defs map[string]struct {
			Properties map[string]struct {
				Enum []string `json:"enum"`
			} `json:"properties"`
		} `json:"$defs"`
	}
	if err := json.Unmarshal(File(), &doc); err != nil {
		t.Fatal(err)
	}
	health := doc.Defs["HEALTH"].Properties

	s := moduleSource(t)
	var written []string
	records, uses := 0, 0
	for dir := range s.files { //wbft:unordered written is sorted below
		s.inspect(dir, func(fn *ast.FuncDecl, n ast.Node) {
			if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == "Health" && name(sel.X) == "event" {
				uses++
			}
			// A reader of the kind, not a writer.
			if c, ok := n.(*ast.CaseClause); ok {
				for _, x := range c.List {
					if name(x) == "Health" {
						uses--
					}
				}
			}
			l, ok := n.(*ast.CompositeLit)
			if !ok || name(entry(l, "Kind")) != "Health" {
				return
			}
			records++
			fields, ok := entry(l, "Fields").(*ast.CompositeLit)
			if !ok || entry(fields, "what") == nil {
				t.Fatalf("%s: HEALTH record without the literal field what; extend this test", s.fset.Position(l.Pos()))
			}
			written = append(written, s.values(dir, fn, entry(fields, "what"))...)
			for _, e := range fields.Elts {
				key := s.values(dir, fn, e.(*ast.KeyValueExpr).Key)
				if _, ok := health[key[0]]; !ok {
					t.Errorf("%s: the schema has no field %q in HEALTH", s.fset.Position(e.Pos()), key[0])
				}
			}
		})
	}
	if records == 0 || records != uses {
		t.Fatalf("%d uses of event.Health in the code, %d of them read as records; extend this test", uses, records)
	}
	slices.Sort(written)
	written = slices.Compact(written)
	listed := slices.Sorted(slices.Values(health["what"].Enum))
	if !slices.Equal(listed, written) {
		t.Errorf("schema HEALTH.what %v\nwritten by the code %v", listed, written)
	}
}
