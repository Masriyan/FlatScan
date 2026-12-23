package main

import (
	"sort"
	"unicode/utf16"
)

type ExtractedString struct {
	Value    string
	Offset   int64
	Encoding string
}

func ExtractStrings(data []byte, minLen, limit int) ([]ExtractedString, int, bool) {
	// The two encodings are collected separately and then share the limit. With
	// one shared list the ASCII pass, which runs first, could use the whole
	// limit, and a large binary then reported no UTF-16 strings at all.
	var ascii, wide []ExtractedString
	total := 0
	add := func(value string, offset int64, encoding string) {
		total++
		list := &ascii
		if encoding != "ascii" {
			list = &wide
		}
		if len(*list) < limit {
			*list = append(*list, ExtractedString{Value: value, Offset: offset, Encoding: encoding})
		}
	}

	// ASCII string extraction — direct slice indexing avoids per-string
	// buffer allocation (previously thousands of make([]byte,0,64) per scan).
	for i := 0; i < len(data); {
		if !isASCIIStringByte(data[i]) {
			i++
			continue
		}
		start := i
		for i < len(data) && isASCIIStringByte(data[i]) {
			i++
		}
		if i-start >= minLen {
			add(string(data[start:i]), int64(start), "ascii")
		}
	}

	for base := 0; base < 2; base++ {
		for i := base; i+1 < len(data); {
			if !isASCIIStringByte(data[i]) || data[i+1] != 0x00 {
				i += 2
				continue
			}
			start := i
			runes := make([]uint16, 0, 64)
			for i+1 < len(data) && isASCIIStringByte(data[i]) && data[i+1] == 0x00 {
				runes = append(runes, uint16(data[i]))
				i += 2
			}
			if len(runes) >= minLen {
				add(string(utf16.Decode(runes)), int64(start), "utf16le")
			}
		}
	}

	if len(ascii)+len(wide) > limit {
		// A quarter is reserved for UTF-16; either side may use what the other
		// leaves free.
		wideShare := min(len(wide), max(limit/4, limit-len(ascii)))
		wide = wide[:wideShare]
		ascii = ascii[:min(len(ascii), limit-wideShare)]
	}
	results := append(ascii, wide...)
	truncated := total > len(results)

	sort.SliceStable(results, func(i, j int) bool {
		return results[i].Offset < results[j].Offset
	})
	return results, total, truncated
}

func isASCIIStringByte(b byte) bool {
	return b == '\t' || (b >= 0x20 && b <= 0x7e)
}
