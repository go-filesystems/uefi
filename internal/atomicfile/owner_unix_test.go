//go:build unix

package atomicfile

import (
	"os"
	"syscall"
	"testing"
)

type chownSpy struct {
	file
	uid, gid int
	called   bool
}

func (c *chownSpy) Chown(uid, gid int) error {
	c.uid, c.gid, c.called = uid, gid, true
	return nil
}

func TestOwnerOfOriginalIsRequestedOnTheOpenHandle(t *testing.T) {
	p := setup(t)
	st, _ := os.Stat(p)
	want := st.Sys().(*syscall.Stat_t)
	spy := &chownSpy{}
	old := createTemp
	defer func() { createTemp = old }()
	createTemp = func(dir, pat string) (file, error) {
		f, err := os.CreateTemp(dir, pat)
		spy.file = f
		return spy, err
	}
	if err := Write(p, []byte("new")); err != nil {
		t.Fatal(err)
	}
	if !spy.called || spy.uid != int(want.Uid) || spy.gid != int(want.Gid) {
		t.Fatalf("Chown(%d,%d) called=%v, want (%d,%d)", spy.uid, spy.gid, spy.called, want.Uid, want.Gid)
	}
}
