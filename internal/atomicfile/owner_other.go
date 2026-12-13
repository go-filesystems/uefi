//go:build !unix

package atomicfile

import "io/fs"

func keepOwner(file, fs.FileInfo) {}
