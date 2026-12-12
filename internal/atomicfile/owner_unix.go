//go:build unix

package atomicfile

import (
	"io/fs"
	"os"
	"syscall"
)

var chown = os.Chown

// keepOwner gives the replacement the owner and group of the file it replaces,
// as far as the caller may: a failure (not root, group not ours) is ignored,
// the data is intact and the mode is kept either way.
func keepOwner(tmp string, st fs.FileInfo) {
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		_ = chown(tmp, int(sys.Uid), int(sys.Gid))
	}
}
