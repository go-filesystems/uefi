package filesystem_uefi_test

import (
	"bytes"
	"crypto/rsa"
	"encoding/binary"
	"errors"
	"io/fs"
	"math/big"
	"testing"
	"time"

	fsuefi "github.com/go-filesystems/uefi"
)

var testAttrs = fsuefi.AttrNonVolatile | fsuefi.AttrBootServiceAccess | fsuefi.AttrRuntimeAccess

// sigList builds one EFI_SIGNATURE_LIST of the X.509 type holding the given
// signatures, each already a whole EFI_SIGNATURE_DATA (owner GUID + data).
func sigList(sigs ...[]byte) []byte {
	size := len(sigs[0])
	b := make([]byte, 28)
	copy(b, fsuefi.EFICertX509GUID[:])
	binary.LittleEndian.PutUint32(b[16:], uint32(28+size*len(sigs)))
	binary.LittleEndian.PutUint32(b[24:], uint32(size))
	for _, s := range sigs {
		b = append(b, s...)
	}
	return b
}

func sigOf(fill byte, n int) []byte {
	b := bytes.Repeat([]byte{fill}, n)
	return b
}

// A key that cannot sign is an error, not a descriptor (survivor of #38,
// BuildAuthentication2's cms.Sign error return).
func TestBuildAuthentication2RefusesAKeyThatCannotSign(t *testing.T) {
	signer := makeTestSigner(t)
	signer.Key = &rsa.PrivateKey{PublicKey: rsa.PublicKey{N: big.NewInt(15), E: 3}, D: big.NewInt(3)}
	ts := fsuefi.EFITimeFromGoTime(time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC))
	b, err := fsuefi.BuildAuthentication2("v", fsuefi.EFIVariableGUID, testAttrs|fsuefi.AttrTimeBasedAuthenticatedWriteAccess, []byte("x"), ts, signer)
	if err == nil || b != nil {
		t.Fatalf("BuildAuthentication2 with an unusable key = %d bytes, %v", len(b), err)
	}
	s, _ := openStoreWith(t, 64*1024)
	if err := fsuefi.WriteAuthenticatedVariable(s, "v", fsuefi.EFIVariableGUID, testAttrs, []byte("x"), ts, signer); err == nil {
		t.Fatal("WriteAuthenticatedVariable stored a value signed with an unusable key")
	}
	if _, err := s.Get("v", fsuefi.EFIVariableGUID); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("variable exists after a refused write: %v", err)
	}
}

// failingDelete is a store whose Delete fails with an error that is not "not found".
type failingDelete struct{ fsuefi.VariableStore }

func (failingDelete) Delete(string, fsuefi.GUID) error { return errors.New("disk on fire") }

// Only "not found" means the variable is already gone; any other Delete error
// must reach the caller.
func TestEmptyAuthenticatedWritePropagatesDeleteError(t *testing.T) {
	signer := makeTestSigner(t)
	s, _ := openStoreWith(t, 64*1024)
	ts := fsuefi.EFITimeFromGoTime(time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC))
	if err := fsuefi.WriteAuthenticatedVariable(failingDelete{s}, "v", fsuefi.EFIVariableGUID, testAttrs, nil, ts, signer); err == nil {
		t.Fatal("a failing Delete was swallowed")
	}
}

func TestEmptyAuthenticatedWriteDeletes(t *testing.T) {
	signer := makeTestSigner(t)
	s, _ := openStoreWith(t, 64*1024)
	guid := fsuefi.EFIVariableGUID
	ts := fsuefi.EFITimeFromGoTime(time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC))
	if err := fsuefi.WriteAuthenticatedVariable(s, "v", guid, testAttrs, []byte("x"), ts, signer); err != nil {
		t.Fatal(err)
	}
	if err := fsuefi.WriteAuthenticatedVariable(s, "v", guid, testAttrs, nil, ts, signer); err != nil {
		t.Fatalf("empty write: %v", err)
	}
	if _, err := s.Get("v", guid); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("Get after an empty write = %v, want ErrNotExist", err)
	}
	// Deleting an absent variable is not an error here (Variable.c:2008-2010
	// reports not-found; the writer treats it as already deleted).
	if err := fsuefi.WriteAuthenticatedVariable(s, "v", guid, testAttrs, []byte{}, ts, signer); err != nil {
		t.Fatalf("empty write of an absent variable: %v", err)
	}
	// An empty APPEND_WRITE is a no-op and keeps the value (Variable.c:1999-2002).
	if err := fsuefi.WriteAuthenticatedVariable(s, "v", guid, testAttrs, []byte("x"), ts, signer); err != nil {
		t.Fatal(err)
	}
	if err := fsuefi.WriteAuthenticatedVariable(s, "v", guid, testAttrs|fsuefi.AttrAppendWrite, nil, ts, signer); err != nil {
		t.Fatal(err)
	}
	if v, err := s.Get("v", guid); err != nil || string(v.Data) != "x" {
		t.Fatalf("empty append changed the value: %q, %v", v.Data, err)
	}
}

func TestAppendDedupsSignatureLists(t *testing.T) {
	signer := makeTestSigner(t)
	a, b, c := sigOf('a', 20), sigOf('b', 20), sigOf('c', 20)
	ts := fsuefi.EFITimeFromGoTime(time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC))
	for _, tc := range []struct {
		name string
		guid fsuefi.GUID
	}{
		{"db", fsuefi.EFIImageSecurityDatabaseGUID},
		{"dbx", fsuefi.EFIImageSecurityDatabaseGUID},
		{"dbt", fsuefi.EFIImageSecurityDatabaseGUID},
		{"KEK", fsuefi.EFIGlobalVariableGUID},
	} {
		s, _ := openStoreWith(t, 64*1024)
		if err := fsuefi.WriteAuthenticatedVariable(s, tc.name, tc.guid, testAttrs, sigList(a, b), ts, signer); err != nil {
			t.Fatal(err)
		}
		app := testAttrs | fsuefi.AttrAppendWrite
		// Fully duplicated: nothing is appended.
		if err := fsuefi.WriteAuthenticatedVariable(s, tc.name, tc.guid, app, sigList(b), ts, signer); err != nil {
			t.Fatal(err)
		}
		if v, _ := s.Get(tc.name, tc.guid); !bytes.Equal(v.Data, sigList(a, b)) {
			t.Fatalf("%s: duplicate was appended: %x", tc.name, v.Data)
		}
		// Partly new: only c is kept, in a list whose size is rewritten.
		if err := fsuefi.WriteAuthenticatedVariable(s, tc.name, tc.guid, app, sigList(a, c), ts, signer); err != nil {
			t.Fatal(err)
		}
		want := append(sigList(a, b), sigList(c)...)
		if v, _ := s.Get(tc.name, tc.guid); !bytes.Equal(v.Data, want) {
			t.Fatalf("%s: got %x, want %x", tc.name, v.Data, want)
		}
	}
}

func TestAppendDedupLeavesOtherVariablesAndRefusesMalformed(t *testing.T) {
	signer := makeTestSigner(t)
	ts := fsuefi.EFITimeFromGoTime(time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC))
	app := testAttrs | fsuefi.AttrAppendWrite
	a := sigList(sigOf('a', 20))

	// Another name under db's GUID, and db's name under another GUID: raw append.
	s, _ := openStoreWith(t, 64*1024)
	for _, tc := range []struct {
		name string
		guid fsuefi.GUID
	}{
		{"other", fsuefi.EFIImageSecurityDatabaseGUID},
		{"db", fsuefi.EFIVariableGUID},
	} {
		if err := fsuefi.WriteAuthenticatedVariable(s, tc.name, tc.guid, testAttrs, a, ts, signer); err != nil {
			t.Fatal(err)
		}
		if err := fsuefi.WriteAuthenticatedVariable(s, tc.name, tc.guid, app, a, ts, signer); err != nil {
			t.Fatal(err)
		}
		if v, _ := s.Get(tc.name, tc.guid); !bytes.Equal(v.Data, append(append([]byte(nil), a...), a...)) {
			t.Fatalf("%s/%x was filtered", tc.name, tc.guid)
		}
	}

	// Malformed new data is refused and leaves the value alone.
	trunc := a[:len(a)-1]
	zeroSig := append([]byte(nil), a...)
	binary.LittleEndian.PutUint32(zeroSig[24:], 0)
	bigList := append([]byte(nil), a...)
	binary.LittleEndian.PutUint32(bigList[16:], uint32(len(a)+1))
	hdrTooBig := append([]byte(nil), a...)
	binary.LittleEndian.PutUint32(hdrTooBig[20:], 1000)
	// header 16 bytes past the list: the unsigned payload length wraps to a
	// multiple of SignatureSize, so only the header check refuses it.
	hdrWraps := append([]byte(nil), a...)
	binary.LittleEndian.PutUint32(hdrWraps[20:], 36)
	ragged := append([]byte(nil), a...)
	binary.LittleEndian.PutUint32(ragged[24:], 7)
	for name, bad := range map[string][]byte{
		"truncated": trunc, "zero SignatureSize": zeroSig, "list larger than data": bigList,
		"header larger than list": hdrTooBig, "header wraps": hdrWraps, "ragged payload": ragged, "short": []byte("abc"),
		"list size under header": func() []byte {
			x := append([]byte(nil), a...)
			binary.LittleEndian.PutUint32(x[16:], 10)
			return x
		}(),
	} {
		s, _ := openStoreWith(t, 64*1024)
		g := fsuefi.EFIImageSecurityDatabaseGUID
		if err := fsuefi.WriteAuthenticatedVariable(s, "db", g, testAttrs, a, ts, signer); err != nil {
			t.Fatal(err)
		}
		err := fsuefi.WriteAuthenticatedVariable(s, "db", g, app, bad, ts, signer)
		if !errors.Is(err, fs.ErrInvalid) {
			t.Fatalf("%s: err = %v, want ErrInvalid", name, err)
		}
		if v, _ := s.Get("db", g); !bytes.Equal(v.Data, a) {
			t.Fatalf("%s: refused append changed the value", name)
		}
	}

	// A different SignatureType or SignatureSize is never a duplicate.
	s2, _ := openStoreWith(t, 64*1024)
	g := fsuefi.EFIImageSecurityDatabaseGUID
	if err := fsuefi.WriteAuthenticatedVariable(s2, "dbx", g, testAttrs, a, ts, signer); err != nil {
		t.Fatal(err)
	}
	otherType := append([]byte(nil), a...)
	otherType[0] ^= 0xff
	wide := sigList(sigOf('a', 21))
	for _, add := range [][]byte{otherType, wide} {
		if err := fsuefi.WriteAuthenticatedVariable(s2, "dbx", g, app, add, ts, signer); err != nil {
			t.Fatal(err)
		}
	}
	want := append(append(append([]byte(nil), a...), otherType...), wide...)
	if v, _ := s2.Get("dbx", g); !bytes.Equal(v.Data, want) {
		t.Fatalf("got %x, want %x", v.Data, want)
	}

	// A malformed ORIGINAL value is refused too (GetSignatureListEntryCount).
	s3, _ := openStoreWith(t, 64*1024)
	if err := s3.Set(fsuefi.Variable{Name: "db", GUID: g, Attributes: testAttrs | fsuefi.AttrTimeBasedAuthenticatedWriteAccess, Data: []byte("junk")}); err != nil {
		t.Fatal(err)
	}
	if err := fsuefi.WriteAuthenticatedVariable(s3, "db", g, app, a, ts, signer); !errors.Is(err, fs.ErrInvalid) {
		t.Fatalf("malformed original: err = %v, want ErrInvalid", err)
	}
	// Empty new data on append is a no-op, not a parse error.
	if err := fsuefi.WriteAuthenticatedVariable(s3, "db", g, app, nil, ts, signer); err != nil {
		t.Fatalf("empty append: %v", err)
	}
}

// Every name ListDir emits can be fed back to WriteFile and overwrites the
// variable it stands for, and nothing else.
func TestWriteFileRoundTripsListedNames(t *testing.T) {
	names := []string{"../etc/passwd", "a\\b", "nul\x00x", "tab\tx", "del\x7fx", ".", "..", "50%/x", "a/b", "a%2Fb", "plain", "100%"}
	s := namesStore(t, names...)
	ents, err := s.ListDir("/")
	if err != nil || len(ents) != len(names) {
		t.Fatalf("ListDir: %d entries, %v", len(ents), err)
	}
	for _, e := range ents {
		listed := e.Name()
		if err := s.WriteFile(listed, []byte("new:"+listed), 0o644); err != nil {
			t.Fatalf("WriteFile(%q): %v", listed, err)
		}
		got, err := s.ReadFile(listed)
		if err != nil || string(got) != "new:"+listed {
			t.Fatalf("ReadFile(%q) = %q, %v", listed, got, err)
		}
		after, _ := s.ListDir("/")
		if len(after) != len(names) {
			t.Fatalf("WriteFile(%q) changed the variable count to %d", listed, len(after))
		}
	}
	// Each variable was rewritten exactly once and none was written twice.
	for _, n := range names {
		v, err := s.Get(n, fsuefi.DefaultNamespaceGUID)
		if err != nil {
			t.Fatalf("Get(%q): %v", n, err)
		}
		if bytes.HasPrefix(v.Data, []byte("new:")) == false {
			t.Fatalf("%q was not overwritten: %q", n, v.Data)
		}
	}
	// A NEW unsafe name is still refused.
	for _, bad := range []string{"x/y", "..", "a%2Fb2", "ctl\x01"} {
		if err := s.WriteFile(bad, []byte("z"), 0o644); !errors.Is(err, fs.ErrInvalid) {
			t.Fatalf("WriteFile(%q) = %v, want ErrInvalid", bad, err)
		}
	}
}
