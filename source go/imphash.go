package main

import (
	"crypto/md5"
	"debug/pe"
	"encoding/binary"
	"encoding/hex"
	"strconv"
	"strings"
)

// Limits on the import-table walk. The table is attacker-controlled, so both
// dimensions are bounded; a table that exceeds them yields no imphash rather
// than a hash of a prefix, which would look valid and match nothing.
const (
	imphashMaxDescriptors = 1024
	imphashMaxImports     = 65536
)

// imphashUnavailable is shown where a report would otherwise omit the value.
const imphashUnavailable = "not computed (malformed import table or ordinal-only imports)"

// peImphash computes the standard import hash used by VirusTotal, YARA's
// pe.imphash() and pefile: MD5 over "library.function" pairs, lowercased, in
// import-table order.
//
// FlatScan's older PEInfo.ImportHash is a different value (an MD5 of the sorted
// "function:library" list), so it cannot be pivoted on outside FlatScan.
//
// It returns "" when no trustworthy value can be produced: no imports, a
// malformed or truncated table, or ordinal imports from a library whose
// ordinals the reference implementations resolve to names. Emitting an
// approximation would be worse than emitting nothing, because an analyst would
// search threat intel for a hash that cannot match.
func peImphash(file *pe.File, data []byte) string {
	if file == nil {
		return ""
	}
	var dir pe.DataDirectory
	is64 := false
	switch h := file.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		if h.NumberOfRvaAndSizes <= pe.IMAGE_DIRECTORY_ENTRY_IMPORT {
			return ""
		}
		dir = h.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_IMPORT]
	case *pe.OptionalHeader64:
		if h.NumberOfRvaAndSizes <= pe.IMAGE_DIRECTORY_ENTRY_IMPORT {
			return ""
		}
		dir = h.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_IMPORT]
		is64 = true
	default:
		return ""
	}
	if dir.VirtualAddress == 0 {
		return ""
	}
	at, ok := rvaToOffset(file, dir.VirtualAddress)
	if !ok {
		return ""
	}

	thunkSize := 4
	ordinalFlag := uint64(1) << 31
	if is64 {
		thunkSize = 8
		ordinalFlag = 1 << 63
	}

	sum := md5.New()
	count := 0
	for d := 0; ; d++ {
		if d >= imphashMaxDescriptors || at < 0 || at+20 > len(data) {
			return ""
		}
		desc := data[at : at+20]
		at += 20
		originalThunk := binary.LittleEndian.Uint32(desc[0:])
		nameRVA := binary.LittleEndian.Uint32(desc[12:])
		firstThunk := binary.LittleEndian.Uint32(desc[16:])
		if nameRVA == 0 && firstThunk == 0 {
			break
		}
		library, ok := peCString(file, data, nameRVA)
		if !ok || library == "" {
			return ""
		}
		library = strings.ToLower(library)
		resolvesOrdinals := library == "ws2_32.dll" || library == "wsock32.dll" || library == "oleaut32.dll"
		if dot := strings.LastIndexByte(library, '.'); dot >= 0 {
			switch library[dot+1:] {
			case "dll", "ocx", "sys":
				library = library[:dot]
			}
		}

		table := originalThunk
		if table == 0 {
			table = firstThunk
		}
		thunk, ok := rvaToOffset(file, table)
		if !ok {
			return ""
		}
		for ; ; thunk += thunkSize {
			if thunk < 0 || thunk+thunkSize > len(data) {
				return ""
			}
			value := readPtr(data[thunk:], is64)
			if value == 0 {
				break
			}
			if count >= imphashMaxImports {
				return ""
			}
			var name string
			if value&ordinalFlag != 0 {
				if resolvesOrdinals {
					return ""
				}
				name = "ord" + strconv.Itoa(int(value&0xffff))
			} else {
				// Skip the two-byte hint that precedes the name.
				name, ok = peCString(file, data, uint32(value&0x7fffffff)+2)
				if !ok || name == "" {
					return ""
				}
			}
			if count > 0 {
				sum.Write([]byte{','})
			}
			sum.Write([]byte(library + "." + strings.ToLower(name)))
			count++
		}
	}
	if count == 0 {
		return ""
	}
	return hex.EncodeToString(sum.Sum(nil))
}

// peCString reads a NUL-terminated name at an RVA. ok is false when the RVA is
// unmapped or the terminator is not found within a plausible name length.
func peCString(file *pe.File, data []byte, rva uint32) (string, bool) {
	const maxName = 512
	at, ok := rvaToOffset(file, rva)
	if !ok || at < 0 || at >= len(data) {
		return "", false
	}
	window := data[at:min(len(data), at+maxName)]
	for i, b := range window {
		if b == 0 {
			return string(window[:i]), true
		}
	}
	return "", false
}
