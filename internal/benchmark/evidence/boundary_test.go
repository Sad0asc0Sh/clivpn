package evidence

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

var forbiddenMutationPackages = map[string]bool{
	"clivpn/internal/remediate":     true,
	"clivpn/internal/mcp":           true,
	"clivpn/internal/xui":           true,
	"clivpn/internal/subproxy":      true,
	"clivpn/internal/tuner":         true,
	"clivpn/internal/dnsmanager":    true,
	"clivpn/internal/orchestration": true,
	"clivpn/internal/automation":    true,
}

// TestArchitecturalIsolationFromMutationPackages enforces that Milestone 2 and
// Milestone 3 isolated packages can NEVER directly or transitively import
// remediation, MCP, 3x-ui mutation, subproxy, or host-tuning packages.
func TestArchitecturalIsolationFromMutationPackages(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	const modulePrefix = "clivpn/"

	runtimeImports := map[string]map[string]bool{}
	testImports := map[string]map[string]bool{}
	fset := token.NewFileSet()

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			base := d.Name()
			if base == ".git" || base == "vendor" || base == ".testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		relDir, err := filepath.Rel(root, filepath.Dir(path))
		if err != nil {
			return err
		}
		relSlash := filepath.ToSlash(relDir)
		if relSlash == "." {
			return nil
		}
		pkgPath := modulePrefix + relSlash

		f, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		target := runtimeImports
		if strings.HasSuffix(path, "_test.go") {
			target = testImports
		}
		if target[pkgPath] == nil {
			target[pkgPath] = map[string]bool{}
		}
		for _, imp := range f.Imports {
			unquoted := strings.Trim(imp.Path.Value, `"`)
			target[pkgPath][unquoted] = true
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WalkDir %s: %v", root, err)
	}

	isolatedPrefixes := []string{
		"clivpn/internal/optimizer",
		"clivpn/internal/benchmark",
		"clivpn/internal/experiment",
		"clivpn/internal/capability",
		"clivpn/internal/profile",
		"clivpn/internal/lab",
		"clivpn/cmd/clivpn-bench-agent",
	}

	var isolatedPkgs []string
	seenIso := map[string]bool{}
	for _, m := range []map[string]map[string]bool{runtimeImports, testImports} {
		for pkg := range m {
			for _, pfx := range isolatedPrefixes {
				if pkg == pfx || strings.HasPrefix(pkg, pfx+"/") {
					if !seenIso[pkg] {
						seenIso[pkg] = true
						isolatedPkgs = append(isolatedPkgs, pkg)
					}
				}
			}
		}
	}
	if len(isolatedPkgs) < 6 {
		t.Fatalf("expected isolated Milestone 2/3 packages discovered, got %v", isolatedPkgs)
	}

	// Verify both runtime transitive closures AND test transitive closures.
	walkForbidden := func(start string, seeds map[string]bool) {
		visited := map[string]bool{start: true}
		var queue []string
		for imp := range seeds {
			if forbiddenMutationPackages[imp] {
				t.Errorf("direct forbidden import: %s imports %q", start, imp)
			}
			if strings.HasPrefix(imp, modulePrefix) && !visited[imp] {
				visited[imp] = true
				queue = append(queue, imp)
			}
		}
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			for imp := range runtimeImports[cur] {
				if forbiddenMutationPackages[imp] {
					t.Errorf("transitive architectural breach: %s -> ... -> %s imports %q", start, cur, imp)
				}
				if strings.HasPrefix(imp, modulePrefix) && !visited[imp] {
					visited[imp] = true
					queue = append(queue, imp)
				}
			}
		}
	}

	for _, start := range isolatedPkgs {
		walkForbidden(start+" (runtime)", runtimeImports[start])
		walkForbidden(start+" (tests)", testImports[start])
	}
}
