package atomicfile

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var errBoom = errors.New("boom")

type failFile struct {
	file
	failAt string
}

func (f failFile) Write(b []byte) (int, error) {
	if f.failAt == "write" {
		return 0, errBoom
	}
	return f.file.Write(b)
}
func (f failFile) Chmod(m os.FileMode) error {
	if f.failAt == "chmod" {
		return errBoom
	}
	return f.file.Chmod(m)
}
func (f failFile) Sync() error {
	if f.failAt == "fsync" {
		return errBoom
	}
	return f.file.Sync()
}
func (f failFile) Close() error {
	err := f.file.Close()
	if f.failAt == "close" {
		return errBoom
	}
	return err
}

func setup(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "store")
	if err := os.WriteFile(p, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestFailuresLeaveOldFileAndNoTemp(t *testing.T) {
	for _, step := range []string{"write", "chmod", "fsync", "close"} {
		t.Run(step, func(t *testing.T) {
			p := setup(t)
			old := createTemp
			defer func() { createTemp = old }()
			createTemp = func(dir, pat string) (file, error) {
				f, err := os.CreateTemp(dir, pat)
				return failFile{f, step}, err
			}
			err := Write(p, []byte("new"))
			if !errors.Is(err, errBoom) || !strings.Contains(err.Error(), step) {
				t.Fatalf("err = %v, want %s failure wrapping errBoom", err, step)
			}
			b, _ := os.ReadFile(p)
			if string(b) != "old" {
				t.Fatalf("store = %q, want old", b)
			}
			if ents, _ := os.ReadDir(filepath.Dir(p)); len(ents) != 1 {
				t.Fatalf("temp file left behind: %v", ents)
			}
		})
	}
}

func TestRenameFailure(t *testing.T) {
	p := setup(t)
	old := rename
	defer func() { rename = old }()
	rename = func(a, b string) error { return errBoom }
	err := Write(p, []byte("new"))
	if !errors.Is(err, errBoom) || !strings.Contains(err.Error(), "rename") {
		t.Fatalf("err = %v", err)
	}
	if b, _ := os.ReadFile(p); string(b) != "old" {
		t.Fatalf("store = %q", b)
	}
	if ents, _ := os.ReadDir(filepath.Dir(p)); len(ents) != 1 {
		t.Fatalf("temp file left behind: %v", ents)
	}
}

func TestResolveAndCreateFailure(t *testing.T) {
	p := setup(t)
	oldE, oldC := evalSymlinks, createTemp
	defer func() { evalSymlinks, createTemp = oldE, oldC }()
	evalSymlinks = func(string) (string, error) { return "", errBoom }
	if err := Write(p, nil); !errors.Is(err, errBoom) || !strings.Contains(err.Error(), "resolve") {
		t.Fatalf("err = %v", err)
	}
	evalSymlinks = oldE
	createTemp = func(string, string) (file, error) { return nil, errBoom }
	if err := Write(p, nil); !errors.Is(err, errBoom) || !strings.Contains(err.Error(), "create temp") {
		t.Fatalf("err = %v", err)
	}
}

func TestSuccessKeepsMode(t *testing.T) {
	p := setup(t)
	if err := Write(p, []byte("new")); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(p)
	b, _ := os.ReadFile(p)
	if string(b) != "new" || st.Mode().Perm() != 0o600 {
		t.Fatalf("content %q mode %v", b, st.Mode().Perm())
	}
}
