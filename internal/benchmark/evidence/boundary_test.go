package evidence

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var forbiddenBenchmarkImports = map[string]bool{
	"clivpn/internal/remediate": true,
	"clivpn/internal/mcp":       true,
	"clivpn/internal/xui":       true,
	"clivpn/internal/subproxy":  true,
	"clivpn/internal/tuner":     true,
}

// TestArchitecturalIsolationFromMutationPackages enforces that Milestone 2
// benchmark and experiment packages can never import remediation/mutation APIs.
func TestArchitecturalIsolationFromMutationPackages(t *testing.T) {
	// Resolve repository root relative to internal/benchmark/evidence.
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	dirs := []string{
		filepath.Join(root, "internal", "benchmark"),
		filepath.Join(root, "internal", "experiment"),
		filepath.Join(root, "cmd", "clivpn-bench-agent"),
	}
	for _, d := range dirs {
		if _, err := os.Stat(d); err != nil {
			t.Fatalf("required isolated package directory missing %s: %v", d, err)
		}
	}

	fset := token.NewFileSet()
	for _, base := range dirs {
		err := filepath.WalkDir(base, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") {
				return nil
			}
			f, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
			if err != nil {
				return err
			}
			for _, imp := range f.Imports {
				unquoted := strings.Trim(imp.Path.Value, `"`)
				if forbiddenBenchmarkImports[unquoted] {
					t.Errorf("%s imports forbidden mutation/production package %q", path, unquoted)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("WalkDir %s: %v", base, err)
		}
	}
}
