package filesystem_uefi_test

// Regression tests for the 2026-12-11 audit findings (rewrite integrity).

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	fsuefi "github.com/go-filesystems/uefi"
)

func auditRecord(state byte, name []byte, data []byte, stamp byte, auth bool) []byte {
	hsz := 32
	if auth {
		hsz = 60
	}
	h := make([]byte, hsz)
	binary.LittleEndian.PutUint16(h[0:], 0x55AA)
	h[2] = state
	binary.LittleEndian.PutUint32(h[4:], 0x27)
	if auth {
		for i := 8; i < 36; i++ {
			h[i] = stamp
		}
		binary.LittleEndian.PutUint32(h[36:], uint32(len(name)))
		binary.LittleEndian.PutUint32(h[40:], uint32(len(data)))
		copy(h[44:], fsuefi.EFIImageSecurityDatabaseGUID[:])
	} else {
		binary.LittleEndian.PutUint32(h[8:], uint32(len(name)))
		binary.LittleEndian.PutUint32(h[12:], uint32(len(data)))
		copy(h[16:], fsuefi.EFIImageSecurityDatabaseGUID[:])
	}
	r := append(append(h, name...), data...)
	for len(r)%4 != 0 {
		r = append(r, 0)
	}
	return r
}

func auditStoreFile(t *testing.T, sig fsuefi.GUID, tail []byte, records ...[]byte) string {
	t.Helper()
	const size = 4096
	b := bytes.Repeat([]byte{0xFF}, size)
	copy(b[0:16], sig[:])
	binary.LittleEndian.PutUint32(b[16:], size)
	b[20], b[21] = 0x5A, 0xFE
	off := 28
	for _, r := range records {
		off += copy(b[off:], r)
	}
	copy(b[off:], tail)
	p := filepath.Join(t.TempDir(), "vars.fd")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestAuditAuthMetadataSurvivesRewrite(t *testing.T) {
	rec := auditRecord(0x3F, fsuefi.EncodeUTF16LE("dbx"), []byte{1, 2, 3, 4}, 0x11, true)
	p := auditStoreFile(t, fsuefi.EFIAuthenticatedVariableGUID, nil, rec)
	before, _ := os.ReadFile(p)
	s, err := fsuefi.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.WriteFile("Unrelated", []byte{9}, 0); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(p)
	if !bytes.Equal(before[28:28+36], after[28:28+36]) {
		t.Fatalf("auth header changed: % x -> % x", before[28:28+36], after[28:28+36])
	}
	// Replacing the same variable with a header-less Variable keeps the stamp.
	v, err := s.Get("dbx", fsuefi.EFIImageSecurityDatabaseGUID)
	if err != nil {
		t.Fatal(err)
	}
	v.MonotonicCount, v.TimeStamp, v.PubKeyIndex = 0, [16]byte{}, 0
	v.Data = []byte{5}
	if err := s.Set(v); err != nil {
		t.Fatal(err)
	}
	got, _ := s.Get("dbx", fsuefi.EFIImageSecurityDatabaseGUID)
	if got.TimeStamp[0] != 0x11 || got.MonotonicCount == 0 {
		t.Fatalf("timestamp not kept on replacement: %+v", got)
	}
	// Round trip through a fresh Open.
	s2, err := fsuefi.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	got2, _ := s2.Get("dbx", fsuefi.EFIImageSecurityDatabaseGUID)
	if got2.TimeStamp != got.TimeStamp || got2.PubKeyIndex != got.PubKeyIndex {
		t.Fatalf("round trip lost header: %+v vs %+v", got2, got)
	}
}

func TestAuditRenameSameNameKeepsVariable(t *testing.T) {
	p := auditStoreFile(t, fsuefi.EFIAuthenticatedVariableGUID, nil)
	s, _ := fsuefi.Open(p)
	if err := s.WriteFile("Keep", []byte{7}, 0); err != nil {
		t.Fatal(err)
	}
	if err := s.Rename("Keep", "Keep"); err != nil {
		t.Fatal(err)
	}
	if b, err := s.ReadFile("Keep"); err != nil || !bytes.Equal(b, []byte{7}) {
		t.Fatalf("ReadFile = %v, %v", b, err)
	}
}

func TestAuditUnparsedRecordsPreserved(t *testing.T) {
	// Odd NameSize: the name does not decode as UTF-16.
	odd := auditRecord(0x3F, []byte{'a', 0, 'b'}, []byte{1, 2, 3}, 0, false)
	p := auditStoreFile(t, fsuefi.EFIVariableGUID, nil, odd)
	s, err := fsuefi.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.WriteFile("New", []byte{1}, 0); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(p)
	if !bytes.Contains(after, odd) {
		t.Fatal("unparsed record was dropped on rewrite")
	}
	s2, err := fsuefi.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := s2.ReadFile("New"); err != nil || !bytes.Equal(b, []byte{1}) {
		t.Fatalf("New = %v, %v", b, err)
	}
}

func TestAuditInDeleteTransitionHonoured(t *testing.T) {
	only := auditRecord(0x3E, fsuefi.EncodeUTF16LE("Only"), []byte{1}, 0, false)
	dupOld := auditRecord(0x3E, fsuefi.EncodeUTF16LE("Dup"), []byte{1}, 0, false)
	dupNew := auditRecord(0x3F, fsuefi.EncodeUTF16LE("Dup"), []byte{2}, 0, false)
	p := auditStoreFile(t, fsuefi.EFIVariableGUID, nil, only, dupOld, dupNew)
	s, err := fsuefi.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get("Only", fsuefi.EFIImageSecurityDatabaseGUID); err != nil {
		t.Fatalf("transition-state variable with no newer copy lost: %v", err)
	}
	d, err := s.Get("Dup", fsuefi.EFIImageSecurityDatabaseGUID)
	if err != nil || !bytes.Equal(d.Data, []byte{2}) {
		t.Fatalf("Dup = %+v, %v (want the VarAdded copy)", d, err)
	}
	if err := s.WriteFile("X", []byte{1}, 0); err != nil {
		t.Fatal(err)
	}
	s2, _ := fsuefi.Open(p)
	if _, err := s2.Get("Only", fsuefi.EFIImageSecurityDatabaseGUID); err != nil {
		t.Fatalf("Only lost after rewrite: %v", err)
	}
}

func TestAuditRewriteRefusedOverUnerasedTail(t *testing.T) {
	// Bytes that are neither a record nor erased flash after the last record.
	p := auditStoreFile(t, fsuefi.EFIVariableGUID, []byte{0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04})
	before, _ := os.ReadFile(p)
	s, err := fsuefi.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.WriteFile("X", []byte{1}, 0); err == nil {
		t.Fatal("rewrite over unparsed bytes was allowed")
	}
	after, _ := os.ReadFile(p)
	if !bytes.Equal(before, after) {
		t.Fatal("refused rewrite still modified the file")
	}
}

func TestAuditRewriteIsAtomic(t *testing.T) {
	rec := auditRecord(0x3F, fsuefi.EncodeUTF16LE("A"), []byte{1}, 0, false)
	p := auditStoreFile(t, fsuefi.EFIVariableGUID, nil, rec)
	s, err := fsuefi.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.WriteFile("B", []byte{2}, 0); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(p)
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v, want 0600 preserved", st.Mode().Perm())
	}
	ents, _ := os.ReadDir(filepath.Dir(p))
	if len(ents) != 1 {
		t.Fatalf("temp file left behind: %v", ents)
	}
	// A symlinked store stays a symlink.
	link := filepath.Join(t.TempDir(), "link.fd")
	if err := os.Symlink(p, link); err == nil {
		sl, err := fsuefi.Open(link)
		if err != nil {
			t.Fatal(err)
		}
		if err := sl.WriteFile("C", []byte{3}, 0); err != nil {
			t.Fatal(err)
		}
		if fi, _ := os.Lstat(link); fi.Mode()&os.ModeSymlink == 0 {
			t.Fatal("symlink replaced by a regular file")
		}
		if b, err := mustOpen(t, p).ReadFile("C"); err != nil || len(b) != 1 {
			t.Fatalf("write through symlink: %v %v", b, err)
		}
	}
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		return
	}
	// Failure to write leaves the old file intact and the in-memory view
	// unchanged.
	before, _ := os.ReadFile(p)
	dir := filepath.Dir(p)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700)
	if err := s.WriteFile("D", []byte{4}, 0); err == nil {
		t.Fatal("write into a read-only directory succeeded")
	}
	if after, _ := os.ReadFile(p); !bytes.Equal(before, after) {
		t.Fatal("failed write modified the store")
	}
	if _, err := s.ReadFile("D"); err == nil {
		t.Fatal("in-memory view updated although the write failed")
	}
}

func mustOpen(t *testing.T, p string) fsuefi.Store {
	t.Helper()
	s, err := fsuefi.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestAuditRawRecordCeiling(t *testing.T) {
	odd := auditRecord(0x3F, []byte{'a', 0, 'b'}, []byte{1}, 0, false)
	p := auditStoreFile(t, fsuefi.EFIVariableGUID, nil, odd, odd, odd, odd)
	if _, err := fsuefi.OpenLimits(p, fsuefi.Limits{MaxVariables: 2}); err == nil {
		t.Fatal("4 unparsed records accepted with MaxVariables 2")
	}
	if _, err := fsuefi.OpenLimits(p, fsuefi.Limits{MaxVariables: 4}); err != nil {
		t.Fatalf("4 unparsed records refused with MaxVariables 4: %v", err)
	}
}

func TestAuditRewriteFailureModes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("directory replacement semantics differ")
	}
	// Store file removed after Open: the path no longer resolves.
	p := auditStoreFile(t, fsuefi.EFIVariableGUID, nil)
	s := mustOpen(t, p)
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	err := s.WriteFile("X", []byte{1}, 0)
	if err == nil {
		t.Fatal("write to a removed store succeeded")
	}
	if _, err := s.ReadFile("X"); err == nil {
		t.Fatal("in-memory view updated although the write failed")
	}
	// Unwritable directory: the temp file cannot be created.
	if os.Geteuid() == 0 {
		return
	}
	p2 := auditStoreFile(t, fsuefi.EFIVariableGUID, nil)
	s2 := mustOpen(t, p2)
	dir := filepath.Dir(p2)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700)
	err = s2.WriteFile("X", []byte{1}, 0)
	if err == nil || !strings.Contains(err.Error(), "create temp") {
		t.Fatalf("read-only dir: err = %v, want a create-temp error", err)
	}
}
