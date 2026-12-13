package filesystem_uefi_test

// Entry names returned by ListDir (audit 2026-12-11 L8, issue #35).

import (
	"errors"
	"io/fs"
	"strings"
	"testing"

	fsuefi "github.com/go-filesystems/uefi"
)

func namesStore(t *testing.T, names ...string) fsuefi.Store {
	t.Helper()
	s, err := fsuefi.Open(auditStoreFile(t, fsuefi.EFIVariableGUID, nil))
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range names {
		err := s.Set(fsuefi.Variable{
			Name: n, GUID: fsuefi.DefaultNamespaceGUID,
			Attributes: fsuefi.AttrNonVolatile | fsuefi.AttrBootServiceAccess | fsuefi.AttrRuntimeAccess,
			Data:       []byte(n),
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func TestListDirEscapesUnsafeNames(t *testing.T) {
	cases := map[string]string{
		"../etc/passwd": "..%2Fetc%2Fpasswd",
		"a\\b":          "a%5Cb",
		"nul\x00x":      "nul%00x",
		"tab\tx":        "tab%09x",
		"del\x7fx":      "del%7Fx",
		".":             "%2E",
		"..":            "%2E%2E",
		"50%/x":         "50%25%2Fx",
	}
	for raw, want := range cases {
		s := namesStore(t, raw)
		ents, err := s.ListDir("/")
		if err != nil || len(ents) != 1 {
			t.Fatalf("%q: ents=%v err=%v", raw, ents, err)
		}
		got := ents[0].Name()
		if got != want {
			t.Fatalf("%q listed as %q, want %q", raw, got, want)
		}
		if strings.ContainsAny(got, "/\\\x00") || got == "." || got == ".." {
			t.Fatalf("%q listed as %q, not a single safe component", raw, got)
		}
		// The listed name reads back the same variable.
		data, err := s.ReadFile(got)
		if err != nil || string(data) != raw {
			t.Fatalf("ReadFile(%q) = %q, %v", got, data, err)
		}
		if st, err := s.Stat(got); err != nil || st.Size() != uint64(len(raw)) {
			t.Fatalf("Stat(%q) = %v, %v", got, st, err)
		}
		if err := s.DeleteFile(got); err != nil {
			t.Fatalf("DeleteFile(%q): %v", got, err)
		}
		if ents, _ := s.ListDir("/"); len(ents) != 0 {
			t.Fatalf("variable survived DeleteFile(%q): %v", got, ents)
		}
	}
}

func TestListDirKeepsOrdinaryNames(t *testing.T) {
	s := namesStore(t, "BootOrder", "Boot0001", "Name with space", "Ünï", "100%")
	ents, err := s.ListDir("/")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, e := range ents {
		got[e.Name()] = true
	}
	for _, n := range []string{"BootOrder", "Boot0001", "Name with space", "Ünï", "100%"} {
		if !got[n] {
			t.Fatalf("%q missing from %v", n, got)
		}
	}
}

func TestRenameResolvesEscapedName(t *testing.T) {
	s := namesStore(t, "a/b")
	if err := s.Rename("a%2Fb", "c"); err != nil {
		t.Fatal(err)
	}
	if d, err := s.ReadFile("c"); err != nil || string(d) != "a/b" {
		t.Fatalf("ReadFile(c) = %q, %v", d, err)
	}
	if _, err := s.Get("a/b", fsuefi.DefaultNamespaceGUID); err == nil {
		t.Fatal("old variable still present")
	}
	// Onto itself, by either spelling, keeps the variable.
	s = namesStore(t, "x/y")
	if err := s.Rename("x%2Fy", "x%2Fy"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get("x/y", fsuefi.DefaultNamespaceGUID); err != nil {
		t.Fatalf("variable lost: %v", err)
	}
}

// The escaping is injective: "a/b" and a variable literally named "a%2Fb" list
// under different names, and each can be read, renamed and deleted.
func TestEscapingNeverLosesAVariable(t *testing.T) {
	s := namesStore(t, "a/b", "a%2Fb", "100%", "5%zz")
	ents, err := s.ListDir("/")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, e := range ents {
		if seen[e.Name()] {
			t.Fatalf("two variables listed as %q", e.Name())
		}
		seen[e.Name()] = true
	}
	for listed, want := range map[string]string{"a%2Fb": "a/b", "a%252Fb": "a%2Fb", "100%": "100%", "5%zz": "5%zz"} {
		d, err := s.ReadFile(listed)
		if err != nil || string(d) != want {
			t.Fatalf("ReadFile(%q) = %q, %v; want %q", listed, d, err, want)
		}
	}
	if err := s.Rename("a%252Fb", "c"); err != nil {
		t.Fatal(err)
	}
	if d, err := s.ReadFile("a%2Fb"); err != nil || string(d) != "a/b" {
		t.Fatalf("renaming the literal variable disturbed a/b: %q, %v", d, err)
	}
	if err := s.DeleteFile("a%2Fb"); err != nil {
		t.Fatal(err)
	}
	if d, err := s.ReadFile("c"); err != nil || string(d) != "a%2Fb" {
		t.Fatalf("deleting a/b disturbed the renamed variable: %q, %v", d, err)
	}
	// A name ListDir would not hand back as itself cannot be written.
	if err := s.WriteFile("x%2Fy", []byte{1}, 0o600); !errors.Is(err, fs.ErrInvalid) {
		t.Fatalf("WriteFile(x%%2Fy) err = %v, want ErrInvalid", err)
	}
}

func TestRenameOfMissingVariableIsNotExistAndCreatesNothing(t *testing.T) {
	s := namesStore(t, "ok")
	err := s.Rename("nope", "x")
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("Rename(nope, x) err = %v, want ErrNotExist", err)
	}
	if _, err := s.Get("x", fsuefi.DefaultNamespaceGUID); err == nil {
		t.Fatal("Rename of a missing variable created the destination")
	}
	if len(s.List()) != 1 {
		t.Fatalf("store changed: %d variables", len(s.List()))
	}
}

func TestWriteAndRenameRefuseUnsafeNames(t *testing.T) {
	s := namesStore(t, "ok")
	for _, n := range []string{"../x", "a/b", "a\\b", "n\x00", "..", "."} {
		if err := s.WriteFile(n, []byte{1}, 0o600); !errors.Is(err, fs.ErrInvalid) {
			t.Fatalf("WriteFile(%q) err = %v, want ErrInvalid", n, err)
		}
		if err := s.Rename("ok", n); !errors.Is(err, fs.ErrInvalid) {
			t.Fatalf("Rename(ok, %q) err = %v, want ErrInvalid", n, err)
		}
	}
	if _, err := s.Get("ok", fsuefi.DefaultNamespaceGUID); err != nil {
		t.Fatalf("refused rename lost the variable: %v", err)
	}
}
