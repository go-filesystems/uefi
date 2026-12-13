package filesystem_uefi

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io/fs"
)

// efiSigListHeaderSize is sizeof(EFI_SIGNATURE_LIST): SignatureType (16),
// SignatureListSize (4), SignatureHeaderSize (4), SignatureSize (4).
const efiSigListHeaderSize = 28

// sigList is one validated EFI_SIGNATURE_LIST inside a buffer.
type sigList struct {
	typ        [16]byte
	header     []byte // the 28 bytes plus SignatureHeaderSize bytes
	sigSize    int
	signatures []byte
}

// parseSigLists validates and splits b the way edk2 AuthService.c
// GetSignatureListEntryCount (lines 1065-1101) checks each list: a list must
// fit in the buffer, hold its header, have a non-zero SignatureSize and a
// payload that is a whole number of signatures. It errors with fs.ErrInvalid
// otherwise; an empty b yields no lists.
func parseSigLists(b []byte) ([]sigList, error) {
	var out []sigList
	for len(b) > 0 {
		if len(b) < efiSigListHeaderSize {
			return nil, fmt.Errorf("uefi: signature list: %d trailing bytes, smaller than a header: %w", len(b), fs.ErrInvalid)
		}
		listSize := uint64(binary.LittleEndian.Uint32(b[16:20]))
		hdrSize := uint64(binary.LittleEndian.Uint32(b[20:24]))
		sigSize := uint64(binary.LittleEndian.Uint32(b[24:28]))
		if listSize < efiSigListHeaderSize || listSize > uint64(len(b)) {
			return nil, fmt.Errorf("uefi: signature list: SignatureListSize %d outside [%d, %d]: %w", listSize, efiSigListHeaderSize, len(b), fs.ErrInvalid)
		}
		full := efiSigListHeaderSize + hdrSize
		if full > listSize {
			return nil, fmt.Errorf("uefi: signature list: header size %d exceeds the list size %d: %w", full, listSize, fs.ErrInvalid)
		}
		if sigSize == 0 || (listSize-full)%sigSize != 0 {
			return nil, fmt.Errorf("uefi: signature list: payload of %d bytes is not a whole number of %d-byte signatures: %w", listSize-full, sigSize, fs.ErrInvalid)
		}
		l := sigList{header: b[:full], sigSize: int(sigSize), signatures: b[full:listSize]}
		copy(l.typ[:], b[:16])
		out = append(out, l)
		b = b[listSize:]
	}
	return out, nil
}

// filterSignatureList returns newData without the signatures already present in
// orig, as edk2 AuthService.c FilterSignatureList (lines 1117-1237) does for an
// EFI_VARIABLE_APPEND_WRITE to db, dbx, dbt or KEK (called at lines 291-313: "the
// driver shall not perform an append of EFI_SIGNATURE_DATA values that are
// already part of the existing variable value"). A signature is a duplicate when
// an original list has the same SignatureType and SignatureSize and the same
// bytes (owner GUID included, line 1181). A list keeps its header, with
// SignatureListSize rewritten to the kept signatures (lines 1221-1225); a list
// left with none is dropped. Empty newData is returned as is (line 1141).
// Malformed data in either argument is refused with fs.ErrInvalid.
func filterSignatureList(orig, newData []byte) ([]byte, error) {
	if len(newData) == 0 {
		return newData, nil
	}
	olds, err := parseSigLists(orig)
	if err != nil {
		return nil, err
	}
	news, err := parseSigLists(newData)
	if err != nil {
		return nil, err
	}
	var out []byte
	for _, nl := range news {
		var kept []byte
		for off := 0; off < len(nl.signatures); off += nl.sigSize {
			sig := nl.signatures[off : off+nl.sigSize]
			if !sigPresent(olds, nl, sig) {
				kept = append(kept, sig...)
			}
		}
		if len(kept) == 0 {
			continue
		}
		hdr := append([]byte(nil), nl.header...)
		binary.LittleEndian.PutUint32(hdr[16:20], uint32(len(hdr)+len(kept)))
		out = append(append(out, hdr...), kept...)
	}
	return out, nil
}

func sigPresent(olds []sigList, nl sigList, sig []byte) bool {
	for _, ol := range olds {
		if ol.typ != nl.typ || ol.sigSize != nl.sigSize {
			continue
		}
		for off := 0; off < len(ol.signatures); off += ol.sigSize {
			if bytes.Equal(ol.signatures[off:off+ol.sigSize], sig) {
				return true
			}
		}
	}
	return false
}

// filtersOnAppend reports whether edk2 filters an append to (name, guid):
// db, dbx and dbt under the image security database GUID, KEK under the global
// variable GUID (AuthService.c lines 291-313).
func filtersOnAppend(name string, guid GUID) bool {
	switch {
	case guid == EFIImageSecurityDatabaseGUID:
		return name == "db" || name == "dbx" || name == "dbt"
	case guid == EFIGlobalVariableGUID:
		return name == "KEK"
	}
	return false
}
