// Package atomicfile replaces a file so that a crash leaves either the old
// content or the new one, never a truncated file.
package atomicfile

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// file is the part of *os.File that Write uses; tests replace createTemp to
// make each step fail.
type file interface {
	Name() string
	Write([]byte) (int, error)
	Chmod(os.FileMode) error
	Chown(uid, gid int) error
	Sync() error
	Close() error
}

var (
	evalSymlinks = filepath.EvalSymlinks
	createTemp   = func(dir, pattern string) (file, error) { return os.CreateTemp(dir, pattern) }
	rename       = os.Rename
	stat         = os.Stat
)

// Write replaces path with data: a temp file in the same directory is written,
// fsynced and renamed over the target, then the directory is fsynced. The mode
// and, where the caller may set them, the owner and group of an existing file
// are kept (hard links to it are not: the target gets a new inode); a symlink
// is followed so the link survives; a read-only target is refused (replacing
// by rename would bypass its protection).
func Write(path string, data []byte) error {
	target, err := evalSymlinks(path)
	if err != nil {
		return fmt.Errorf("uefi: resolve %s: %w", path, err)
	}
	st, err := stat(target)
	if err != nil {
		return fmt.Errorf("uefi: stat %s: %w", path, err)
	}
	mode := st.Mode().Perm()
	if mode&0o200 == 0 {
		return fmt.Errorf("uefi: store %s is read-only: %w", path, fs.ErrPermission)
	}
	dir := filepath.Dir(target)
	f, err := createTemp(dir, "."+filepath.Base(target)+".tmp-*")
	if err != nil {
		return fmt.Errorf("uefi: create temp: %w", err)
	}
	tmp := f.Name()
	fail := func(err error) error {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if _, err := f.Write(data); err != nil {
		return fail(fmt.Errorf("uefi: write temp: %w", err))
	}
	if err := f.Chmod(mode); err != nil {
		return fail(fmt.Errorf("uefi: chmod temp: %w", err))
	}
	keepOwner(f, st)
	if err := f.Sync(); err != nil {
		return fail(fmt.Errorf("uefi: fsync temp: %w", err))
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("uefi: close temp: %w", err)
	}
	if err := rename(tmp, target); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("uefi: rename temp: %w", err)
	}
	// Make the rename itself durable. Some platforms cannot fsync a directory;
	// the data is already in place, so that is not an error.
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}
