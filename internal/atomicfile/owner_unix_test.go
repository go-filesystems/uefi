//go:build unix

package atomicfile

import (
	"os"
	"syscall"
	"testing"
)

func TestOwnerOfOriginalIsRequested(t *testing.T) {
	p := setup(t)
	st, _ := os.Stat(p)
	want := st.Sys().(*syscall.Stat_t)
	var gotUID, gotGID = -1, -1
	old := chown
	defer func() { chown = old }()
	chown = func(name string, uid, gid int) error {
		gotUID, gotGID = uid, gid
		return nil
	}
	if err := Write(p, []byte("new")); err != nil {
		t.Fatal(err)
	}
	if gotUID != int(want.Uid) || gotGID != int(want.Gid) {
		t.Fatalf("chown(%d,%d), want (%d,%d)", gotUID, gotGID, want.Uid, want.Gid)
	}
}
