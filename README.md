<p align="center"><img src="https://raw.githubusercontent.com/go-filesystems/brand/main/social/go-filesystems-uefi.png" alt="go-filesystems/uefi" width="720"></p>

# uefi

[![Go Reference](https://pkg.go.dev/badge/github.com/go-filesystems/uefi.svg)](https://pkg.go.dev/github.com/go-filesystems/uefi)
[![License: BSD-3-Clause](https://img.shields.io/badge/License-BSD%203--Clause-blue.svg)](https://opensource.org/licenses/BSD-3-Clause)
[![CI](https://github.com/go-filesystems/uefi/actions/workflows/ci.yml/badge.svg)](https://github.com/go-filesystems/uefi/actions/workflows/ci.yml)

Pure-Go read/write access to UEFI variable stores in the OVMF/EDK2 NvVar binary format — no root privileges, no external tools, no CGO.

Targets the non-authenticated NvVar store (`OVMF_VARS.fd`, `QEMU_VARS.fd`). Typical use case: enrolling Secure Boot keys offline before starting a virtual machine.

## Support summary

| Feature | Status | Notes |
|---|---:|---|
| Open / Close | ✅ | Parses NvVar variable store header |
| List | ✅ | Returns all valid (non-deleted) variables |
| Get | ✅ | Lookup by name + GUID |
| Set | ✅ | Create or replace; rewrites store atomically (temp file in the same directory, fsync, rename, fsync of the directory; a read-only store file is refused) |
| Delete | ✅ | Removes a variable; rewrites store atomically |
| Rewrite fidelity | ✅ | Authenticated-variable `MonotonicCount` / `TimeStamp` / `PubKeyIndex` are kept (fields of `Variable`); records the parser cannot interpret are kept byte for byte; in-delete-transition (0x3E) records with no newer copy are honoured; a store with unerased bytes after its last record is refused for writing rather than having them destroyed; the store is replaced by a temp file and a rename (mode kept, owner and group kept where the caller may set them, symlink followed), so the store's directory must be writable and hard links, xattrs and security labels of the old file are not carried over |
| Boot variables | ✅ | `BootOrder` / `Boot####` / `BootNext` / `Timeout` semantic layer with `EFI_LOAD_OPTION` + device-path parse/marshal |
| Secure Boot enrolment | ✅ | `EnrollSecureBootKeys` (PK/KEK/db) over `EFI_SIGNATURE_LIST` |
| Format a fresh store | ✅ | `Format` (raw non-auth layout) / `FormatOVMF` (FV-wrapped + auth layout real QEMU OVMF prebuilts use, x86_64 or aarch64) |
| Authenticated (time-based) writes | ✅ | `WriteAuthenticatedVariable` builds + RSA/PKCS#7-signs (through [go-authn/cms](https://github.com/go-authn/cms)) an `EFI_VARIABLE_AUTHENTICATION_2` descriptor via `AuthSigner`; the store itself does not verify the signature — that's firmware's job at runtime. The stored Data is the payload alone (the descriptor is not part of the value, as in edk2 `AuthService.c`); `AttrAppendWrite` appends to the existing value, dropping signatures already present when the target is `db`, `dbx`, `dbt` or `KEK` (edk2 `FilterSignatureList`, `AuthService.c:1117-1237`; a malformed list is refused); an empty write without `AttrAppendWrite` deletes the variable (`AuthService.c:2215-2218`, `Variable.c:1999-2010`) |

## Module

```text
github.com/go-filesystems/uefi
```

## API

`Open`, `Format`, and `FormatOVMF` all return a `Store` interface — callers
never hold a concrete struct pointer.

### Open / Format

```go
func Open(path string) (Store, error)

// Format creates a fresh store in the legacy raw non-auth layout (signature
// GUID at offset 0, no firmware-volume wrapper).
func Format(path string, sizeBytes int64) (Store, error)

// FormatOVMF creates a fresh store in the FV-wrapped + auth layout real QEMU
// OVMF prebuilts use — OVMFX86_64 for OVMF_VARS.fd, OVMFAArch64 for
// QEMU_VARS.fd (ArmVirt). Prefer this over Format when targeting an actual
// OVMF boot, since OVMF reformats any other layout on first boot.
func FormatOVMF(path string, sizeBytes int64, flavor OVMFFlavor) (Store, error)
```

`Store` combines `VariableStore` (UEFI operations) and `filesystem.Filesystem` (generic adapter).

### Untrusted input

A store file is untrusted input. `Open` bounds what it spends before it spends
it, and an exceeded bound returns an error wrapping `safeio.ErrTooLarge`:

| Bound | Default | Why |
| --- | --- | --- |
| store file read into memory (`Open`, and the re-read in `Set`/`Delete`) | 256 MiB (`DefaultMaxFileSize`) | QEMU's aarch64 pflash slot is 64 MiB; a sparse 256 MiB file used to cost 268 MB |
| variables parsed (`DefaultMaxVariables`) | 65 536 | a 32-byte record costs about 500 bytes while it is parsed: a 16 MiB store of empty records took 255 MB |
| `Format` / `FormatOVMF` size | `DefaultMaxFileSize` | a store larger than `Open` reads could not be opened again |

```go
s, err := fsuefi.OpenLimits("OVMF_VARS.fd", fsuefi.Limits{MaxFileSize: 8 << 20, MaxVariables: 1024})
```

A zero `Limits` field takes its default. The header's `Size` field is clamped to
the bytes the file holds: it used to wrap a `uint32` (the store then read as
empty, silently) and let `Set` write a payload that `copy` cut short without an
error. Load options (64 KiB) and device paths (64 KiB) were already bounded.
Fuzz targets: `FuzzOpen`, `FuzzList`, `FuzzParseVariables`, `FuzzParseLoadOption`,
`FuzzParseDevicePath`.

### VariableStore interface

```go
type VariableStore interface {
    Close() error
    List() []Variable
    Get(name string, guid GUID) (Variable, error)
    Set(v Variable) error
    Delete(name string, guid GUID) error
}
```

### Types

```go
type Variable struct {
    Name       string
    GUID       GUID
    Attributes Attributes
    Data       []byte
}

type GUID [16]byte
type Attributes uint32

const (
    AttrNonVolatile                       Attributes = 0x00000001
    AttrBootServiceAccess                 Attributes = 0x00000002
    AttrRuntimeAccess                     Attributes = 0x00000004
    AttrHardwareErrorRecord               Attributes = 0x00000008
    AttrTimeBasedAuthenticatedWriteAccess Attributes = 0x00000020
    AttrAppendWrite                       Attributes = 0x00000040
)
```

## Implements `filesystem.Filesystem`

`Store` (the interface returned by `Open`) satisfies `filesystem.Filesystem` defined in
`github.com/go-filesystems/interface`. Variable names are mapped to paths;
`DefaultNamespaceGUID` (EFI global variable GUID) is used as namespace.

| filesystem.Filesystem method | Behaviour |
|---|---|
| `ReadFile(name)` | Returns `Variable.Data` for the variable named `name` |
| `WriteFile(name, data, _)` | Creates or replaces the variable; `perm` is ignored. A name `ListDir` escaped overwrites the variable it stands for; a new unsafe name is refused |
| `DeleteFile(name)` | Deletes the variable |
| `ListDir("/")` | Returns all variables as dir entries. A name holding `/`, `\`, a control character (NUL included) or equal to `.` or `..` is returned percent-escaped (`a/b` → `a%2Fb`, `%` → `%25` in such a name, and in any name where `%` is followed by two hex digits, so `a%2Fb` lists as `a%252Fb` and the mapping never merges two variables), so a listed name is one path component; `ReadFile`, `Stat`, `DeleteFile` and `Rename` accept the escaped form, `WriteFile` and `Rename` refuse such a name as the new one |
| `Stat(name)` | Returns `Size = len(Variable.Data)`, mode `0600` |
| `Rename(old, new)` | Copies variable data to `new`, then deletes `old` |
| `MkDir`, `DeleteDir`, `ReadLink` | Return "not supported" error |

```go
import (
    filesystem "github.com/go-filesystems/interface"
    fsuefi     "github.com/go-filesystems/uefi"
)

s, _ := fsuefi.Open("OVMF_VARS.fd")
defer s.Close()

var fs filesystem.Filesystem = s
data, _ := fs.ReadFile("BootOrder")
```

## Secure Boot use case

### Variables and GUIDs

Secure Boot variables live in two namespaces. GUIDs are exported directly by the package:

| Variable | Exported GUID constant | Content |
|---|---|---|
| `PK` | `EFIGlobalVariableGUID` | Platform Key — activates User Mode |
| `KEK` | `EFIGlobalVariableGUID` | Key Exchange Keys |
| `db` | `EFIImageSecurityDatabaseGUID` | Allowed certificates / hashes |
| `dbx` | `EFIImageSecurityDatabaseGUID` | Revoked certificates / hashes |

### Certificate format: `EFI_SIGNATURE_LIST`

Each Secure Boot variable's data is an `EFI_SIGNATURE_LIST`: an EDK2 binary structure
that wraps one or more DER-encoded X.509 certificates. The package exposes
`BuildEFISignatureList` to encode one:

```
Offset  Size  Field
     0    16  SignatureType GUID  ← EFICertX509GUID
    16     4  SignatureListSize
    20     4  SignatureHeaderSize ← always 0 for X.509
    24     4  SignatureSize       ← 16 (owner GUID) + len(certDER)
    28    16  SignatureOwner GUID
    44     n  DER certificate bytes
```

```go
sl := fsuefi.BuildEFISignatureList(fsuefi.EFIGlobalVariableGUID, certDER)
```

### Enrolling keys into `OVMF_VARS.fd`

`EnrollSecureBootKeys` enforces the required order (db → KEK → PK) and handles
`EFI_SIGNATURE_LIST` encoding internally:

```go
store, err := fsuefi.Open("my_vm_vars.fd")
if err != nil { log.Fatal(err) }
defer store.Close()

err = fsuefi.EnrollSecureBootKeys(store, fsuefi.SecureBootKeys{
    PK:  pkDER,  // DER-encoded X.509
    KEK: kekDER,
    DB:  dbDER,
})
```

> **Order**: `db` and `KEK` may be written in any order as long as `PK` is written
> **last**. Once `PK` is present, OVMF leaves *Setup Mode* and activates *User Mode*
> (Secure Boot enforced). Any subsequent change to `PK` or `KEK` must be signed with
> the previous key.

For a working end-to-end example (OVMF firmware discovery, disk image
creation, and the QEMU command lines for x86-64 and arm64), see
[`test/qemu_smoke_test.go`](./test/qemu_smoke_test.go) — it's a skip-gated
integration test that only runs when `qemu-system-*` and OVMF firmware are
present locally.

## Boot variable management

A semantic layer over the raw variable store models the UEFI boot manager:
`BootOrder`, `Boot####`, `BootNext`, `BootCurrent` and `Timeout`. Boot entries
are `EFI_LOAD_OPTION` records, each carrying an `EFI_DEVICE_PATH_PROTOCOL`
node list that is parsed and marshalled with exact byte round-trip. All parsing
is bounds-checked against malicious input via `go-volumes/safeio`.

```go
store, _ := fsuefi.Open("OVMF_VARS.fd")
defer store.Close()

// Build a Linux/Windows-style \EFI\BOOT\BOOTX64.EFI entry on GPT partition 1.
hd := fsuefi.HardDriveNode{
    PartitionNumber: 1, PartitionStart: 0x800, PartitionSize: 0x100000,
    MBRType: fsuefi.HDMBRTypeGPT, SignatureType: fsuefi.HDSigTypeGUID,
}
lo := &fsuefi.LoadOption{
    Attributes:  fsuefi.LoadOptionActive,
    Description: "UEFI OS",
    DevicePath: []fsuefi.DevicePathNode{
        hd.Node(),
        fsuefi.FilePathNode(`\EFI\BOOT\BOOTX64.EFI`),
    },
}

n, _ := fsuefi.AddBootEntry(store, lo)   // writes Boot#### + appends to BootOrder
fsuefi.SetBootNext(store, n)             // one-shot: boot this entry next time
fsuefi.SetTimeout(store, 5)              // menu timeout, seconds

println(lo.Text()) // HD(1,GPT,...,0x800,0x100000)/File(\EFI\BOOT\BOOTX64.EFI)
```

### Boot-manager API

```go
// Boot order (packed UINT16 LE array).
func BootOrder(store VariableStore) ([]uint16, error)
func SetBootOrder(store VariableStore, order []uint16) error

// Boot#### entries (EFI_LOAD_OPTION).
func BootEntry(store VariableStore, n uint16) (*LoadOption, error)
func SetBootEntry(store VariableStore, n uint16, lo *LoadOption) error
func DeleteBootEntry(store VariableStore, n uint16) error
func AddBootEntry(store VariableStore, lo *LoadOption) (uint16, error)
func ListBootEntries(store VariableStore) (map[uint16]*LoadOption, []uint16, error)

// One-shot, current, and timeout controls.
func BootNext(store VariableStore) (uint16, bool, error)
func SetBootNext(store VariableStore, n uint16) error
func ClearBootNext(store VariableStore) error
func BootCurrent(store VariableStore) (uint16, error)
func Timeout(store VariableStore) (uint16, bool, error)
func SetTimeout(store VariableStore, seconds uint16) error

// EFI_LOAD_OPTION and EFI_DEVICE_PATH_PROTOCOL codecs (exact byte round-trip).
func ParseLoadOption(b []byte) (*LoadOption, error)
func (lo *LoadOption) Marshal() ([]byte, error)
func ParseDevicePath(b []byte) ([]DevicePathNode, error)
func MarshalDevicePath(nodes []DevicePathNode) ([]byte, error)
func DevicePathText(nodes []DevicePathNode) string
```
