package storage

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestDatabaseFileIsRestrictedToServiceAccount(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not model POSIX file modes")
	}
	path := filepath.Join(t.TempDir(), "secure.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Fatalf("database mode = %o, want 600", mode)
	}
}
