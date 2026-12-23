package main

import (
	"fmt"
	"strings"
)

// Single-byte-XOR string recovery.
//
// The older xorCandidates pass XORs a whole sample prefix and asks whether the
// result is mostly printable, which only succeeds when the entire file is
// encoded. Real samples encode individual strings inside an otherwise normal
// binary.
//
// This pass finds those by known plaintext. XORing every byte with the same key
// leaves the XOR of *adjacent* bytes unchanged, so the difference sequence of
// "http://" is the same under all 255 keys. One pass over the data therefore
// tests every key at once, and the key falls out of the first matching byte.

const (
	xorStringMaxResults = 32
	xorStringMaxLength  = 512
)

type xorCrib struct {
	text string
	wide bool
	// executable marks the DOS stub message, which identifies an encoded PE
	// rather than an encoded string.
	executable bool
	diff       []byte
}

var xorCribs, xorCribIndex = buildXORCribs()

func buildXORCribs() ([]xorCrib, [256][]int) {
	cribs := []xorCrib{
		{text: "http://"}, {text: "https://"},
		{text: "http://", wide: true}, {text: "https://", wide: true},
		{text: "This program cannot be run in", executable: true},
		{text: "powershell"}, {text: "cmd.exe /c"}, {text: "User-Agent:"},
		{text: "\\CurrentVersion\\Run"}, {text: "\\CurrentVersion\\Run", wide: true},
	}
	var index [256][]int
	for i := range cribs {
		raw := []byte(cribs[i].text)
		if cribs[i].wide {
			wide := make([]byte, 0, 2*len(raw))
			for _, b := range raw {
				wide = append(wide, b, 0)
			}
			raw = wide
		}
		diff := make([]byte, len(raw)-1)
		for j := range diff {
			diff[j] = raw[j] ^ raw[j+1]
		}
		cribs[i].diff = diff
		index[diff[0]] = append(index[diff[0]], i)
	}
	return cribs, index
}

type xorString struct {
	Offset     int
	Key        byte
	Value      string
	Wide       bool
	Executable bool
}

// findXORStrings returns the strings in data that are hidden under a non-zero
// single-byte XOR key, in offset order.
func findXORStrings(data []byte) []xorString {
	var out []xorString
	covered := 0
	for i := 0; i+1 < len(data) && len(out) < xorStringMaxResults; i++ {
		candidates := xorCribIndex[data[i]^data[i+1]]
		if len(candidates) == 0 {
			continue
		}
		for _, c := range candidates {
			crib := &xorCribs[c]
			key := data[i] ^ crib.text[0]
			if key == 0 || i < covered || i+len(crib.diff) >= len(data) {
				continue
			}
			matched := true
			for j, want := range crib.diff {
				if data[i+j]^data[i+j+1] != want {
					matched = false
					break
				}
			}
			if !matched {
				continue
			}
			start, end, value := expandXORString(data, i, key, crib.wide)
			out = append(out, xorString{Offset: start, Key: key, Value: value, Wide: crib.wide, Executable: crib.executable})
			covered = end
			break
		}
	}
	return out
}

// expandXORString grows a crib match in both directions while the decoded bytes
// stay printable.
func expandXORString(data []byte, at int, key byte, wide bool) (start, end int, value string) {
	step := 1
	if wide {
		step = 2
	}
	printable := func(i int) bool {
		if i < 0 || i+step > len(data) || !isASCIIStringByte(data[i]^key) {
			return false
		}
		return !wide || data[i+1]^key == 0
	}
	// NUL padding around the string encodes to the key itself, which is often a
	// printable character. Two such bytes in a row mark the string's edge.
	padding := func(i, outward int) bool {
		return !wide && data[i] == 0 && i+outward >= 0 && i+outward < len(data) && data[i+outward] == 0
	}
	start = at
	for at-start < xorStringMaxLength && printable(start-step) && !padding(start-step, -1) {
		start -= step
	}
	end = at
	for end-at < xorStringMaxLength && printable(end) && !padding(end, 1) {
		end += step
	}
	var b strings.Builder
	for i := start; i < end; i += step {
		b.WriteByte(data[i] ^ key)
	}
	return start, end, b.String()
}

// AnalyzeXORStrings records XOR-hidden strings as decoded artifacts, merges
// their indicators, and returns the matches so payload resolution can follow an
// encoded executable.
func AnalyzeXORStrings(result *ScanResult, data []byte, cfg Config) []xorString {
	if result == nil || cfg.Mode == "quick" {
		return nil
	}
	found := findXORStrings(data)
	if len(found) == 0 {
		return nil
	}
	texts, executables := 0, 0
	var firstText, firstExecutable xorString
	for _, item := range found {
		encoding := fmt.Sprintf("xor:0x%02x", item.Key)
		if item.Wide {
			encoding += "+utf16le"
		}
		iocs := ExtractIOCs(item.Value)
		result.DecodedArtifacts = append(result.DecodedArtifacts, DecodedArtifact{
			Encoding: encoding,
			Source:   fmt.Sprintf("raw bytes at offset %d", item.Offset),
			Offset:   int64(item.Offset),
			Chain:    []string{encoding},
			Preview:  previewString(item.Value, 240),
			IOCs:     iocs,
		})
		MergeIOCSet(&result.IOCs, iocs)
		if item.Executable {
			if executables++; executables == 1 {
				firstExecutable = item
			}
		} else if texts++; texts == 1 {
			firstText = item
		}
	}
	if executables > 0 {
		AddFindingDetailed(result, "High", "Obfuscation", "XOR-encoded executable embedded",
			fmt.Sprintf("DOS stub message recovered under a single-byte XOR key (%d occurrence(s)); first match key 0x%02x at 0x%x", executables, firstExecutable.Key, firstExecutable.Offset),
			24, int64(firstExecutable.Offset), "Defense Evasion", "Obfuscated Files or Information: Encrypted/Encoded File (T1027.013)",
			"Decode the region with the recovered key in an isolated lab and analyze the embedded executable separately.")
	}
	if texts > 0 {
		AddFindingDetailed(result, "Medium", "Obfuscation", "XOR-encoded strings recovered",
			fmt.Sprintf("%d URL, command, or registry string(s) hidden under a single-byte XOR key; first match key 0x%02x at 0x%x", texts, firstText.Key, firstText.Offset),
			18, int64(firstText.Offset), "Defense Evasion", "Obfuscated Files or Information: Encrypted/Encoded File (T1027.013)",
			"Treat the recovered strings as deliberately hidden configuration; pivot on the extracted endpoints.")
	}
	return found
}
