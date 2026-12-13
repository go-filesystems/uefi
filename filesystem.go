package filesystem_uefi

import (
	"errors"
	"fmt"
	"io/fs"
	"os"

	filesystem "github.com/go-filesystems/interface"
)

// Store is the full interface returned by Open.
// It combines UEFI variable operations (VariableStore) with the generic
// filesystem.Filesystem surface, allowing the store to be used by tooling
// that operates on any filesystem driver in this repository.
type Store interface {
	VariableStore
	filesystem.Filesystem
}

// Compile-time assertion that *store satisfies the combined Store interface.
var _ Store = (*store)(nil)

// DefaultNamespaceGUID is used by the filesystem.Filesystem adapter when no
// GUID is embedded in the path. It equals EFI_GLOBAL_VARIABLE_GUID.
//
//	{8be4df61-93ca-11d2-aa0d-00e098032b8c}
var DefaultNamespaceGUID = GUID{
	0x61, 0xdf, 0xe4, 0x8b,
	0xca, 0x93,
	0xd2, 0x11,
	0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c,
}

// unsafeName reports whether a variable name cannot be handed to a consumer as
// a file name: a store written by someone else may hold "/", "\", a control
// character (NUL included) or the names "." and "..", and a consumer that joins
// a listed name to a host path would be led outside its target directory.
func unsafeName(name string) bool {
	if name == "." || name == ".." {
		return true
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f || r == '/' || r == '\\' {
			return true
		}
	}
	return false
}

// escapeName returns name unchanged when it is safe, and otherwise percent-
// encodes the bytes that make it unsafe (and "%" itself, so that the escaped
// form is unambiguous). The name "." becomes "%2E" and ".." becomes "%2E%2E".
func escapeName(name string) string {
	unsafe := unsafeName(name)
	const hex = "0123456789ABCDEF"
	out := make([]byte, 0, len(name)+8)
	for i := 0; i < len(name); i++ {
		c := name[i]
		// A "%" is escaped in an unsafe name, and in a safe one when it is
		// followed by two hex digits: otherwise "a/b" (escaped "a%2Fb") and a
		// literal "a%2Fb" would list under one name and one would be lost.
		esc := c == '%' && (unsafe || (i+2 < len(name) && isHex(name[i+1]) && isHex(name[i+2])))
		if unsafe && (c < 0x20 || c == 0x7f || c == '/' || c == '\\' || (c == '.' && (name == "." || name == ".."))) {
			esc = true
		}
		if esc {
			out = append(out, '%', hex[c>>4], hex[c&15])
			continue
		}
		out = append(out, c)
	}
	return string(out)
}

// resolveName maps the name a consumer got from ListDir back to the variable
// name in the store: the first variable of DefaultNamespaceGUID whose
// escapeName form equals path. escapeName is injective, so at most one name
// matches, and a literal "a%2Fb" (listed as "a%252Fb") never collides with
// "a/b" (listed as "a%2Fb"). It returns path itself when nothing matches, so
// the caller's not-found error names what was asked.
func (s *store) resolveName(path string) string {
	for _, v := range s.vars {
		if v.GUID == DefaultNamespaceGUID && escapeName(v.Name) == path {
			return v.Name
		}
	}
	return path
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'A' && c <= 'F' || c >= 'a' && c <= 'f'
}

// checkWritableName refuses a name that ListDir could not hand back as itself.
func checkWritableName(op, name string) error {
	if escapeName(name) != name {
		return fmt.Errorf("uefi: %s %q: name holds a path separator, control character, is a dot name or holds a %%XX sequence: %w", op, name, fs.ErrInvalid)
	}
	return nil
}

// ReadFile returns the data of the UEFI variable whose name equals path.
// The DefaultNamespaceGUID is used as namespace. A name that ListDir escaped
// (see ListDir) is accepted in its escaped form.
func (s *store) ReadFile(path string) ([]byte, error) {
	v, err := s.Get(s.resolveName(path), DefaultNamespaceGUID)
	if err != nil {
		return nil, fmt.Errorf("uefi: ReadFile %q: %w", path, err)
	}
	out := make([]byte, len(v.Data))
	copy(out, v.Data)
	return out, nil
}

// WriteFile creates or replaces the UEFI variable whose name equals path.
// perm is ignored (UEFI variables carry their own attribute flags). A name
// that ListDir escaped replaces the variable it stands for, like ReadFile; a
// new name must be one ListDir would hand back unchanged.
func (s *store) WriteFile(path string, data []byte, _ os.FileMode) error {
	name := s.resolveName(path)
	if name == path {
		if err := checkWritableName("WriteFile", path); err != nil {
			return err
		}
	}
	return s.Set(Variable{
		Name:       name,
		GUID:       DefaultNamespaceGUID,
		Attributes: AttrNonVolatile | AttrBootServiceAccess | AttrRuntimeAccess,
		Data:       data,
	})
}

// DeleteFile removes the UEFI variable whose name equals path.
func (s *store) DeleteFile(path string) error {
	return s.Delete(s.resolveName(path), DefaultNamespaceGUID)
}

// ListDir lists all variables when path is "/" or "", and returns an error
// for any other path (UEFI variables have no directory hierarchy). A name that
// holds "/", "\", a control character or is "." or ".." is returned
// percent-escaped, so a listed name is always a single path component.
func (s *store) ListDir(path string) ([]filesystem.DirEntry, error) {
	if path != "/" && path != "" {
		// A flat namespace has exactly one directory. Anything else is a
		// path that is not there, and owes the same answer as a missing file.
		return nil, fmt.Errorf("uefi: ListDir: no such directory %q: %w", path, fs.ErrNotExist)
	}
	vars := s.List()
	entries := make([]filesystem.DirEntry, len(vars))
	for i, v := range vars {
		entries[i] = filesystem.NewDirEntry(0, escapeName(v.Name), 8) // DT_REG = 8
	}
	return entries, nil
}

// Stat returns the size of the UEFI variable whose name equals path.
func (s *store) Stat(path string) (filesystem.Stat, error) {
	v, err := s.Get(s.resolveName(path), DefaultNamespaceGUID)
	if err != nil {
		return nil, fmt.Errorf("uefi: Stat %q: %w", path, err)
	}
	return filesystem.NewStat(0o600, uint64(len(v.Data)), 0), nil
}

// ReadLink is not supported by UEFI variable stores.
func (s *store) ReadLink(_ string) (string, error) {
	return "", errors.New("uefi: ReadLink: not supported")
}

// MkDir is not supported by UEFI variable stores.
func (s *store) MkDir(_ string, _ os.FileMode) error {
	return errors.New("uefi: MkDir: not supported")
}

// DeleteDir is not supported by UEFI variable stores.
func (s *store) DeleteDir(_ string) error {
	return errors.New("uefi: DeleteDir: not supported")
}

// Rename copies the variable at oldPath to newPath (preserving attributes and
// data) then deletes the original. MkDir/ReadLink semantics are not meaningful
// for UEFI variables, so both paths must refer to variables in the flat
// namespace (DefaultNamespaceGUID).
func (s *store) Rename(oldPath, newPath string) error {
	oldName := s.resolveName(oldPath)
	v, err := s.Get(oldName, DefaultNamespaceGUID)
	if err != nil {
		return fmt.Errorf("uefi: Rename %q: %w", oldPath, err)
	}
	if oldName == newPath || oldPath == newPath {
		return nil // renaming onto itself must not delete the variable
	}
	if err := checkWritableName("Rename", newPath); err != nil {
		return err
	}
	v.Name = newPath
	if err := s.Set(v); err != nil {
		return fmt.Errorf("uefi: Rename %q → %q: %w", oldPath, newPath, err)
	}
	return s.Delete(oldName, DefaultNamespaceGUID)
}
