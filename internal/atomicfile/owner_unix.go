//go:build unix

package atomicfile

import (
	"io/fs"
	"syscall"
)

// keepOwner gives the replacement the owner and group of the file it replaces,
// as far as the caller may: a failure (not root, group not ours) is ignored,
// the data is intact and the mode is kept either way. It acts on the open
// handle (fchown), so the name cannot be swapped between create and chown.
func keepOwner(f file, st fs.FileInfo) {
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		_ = f.Chown(int(sys.Uid), int(sys.Gid))
	}
}
