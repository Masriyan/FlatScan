package main

import (
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf16"
)

var (
	hexCandidateRe = regexp.MustCompile(`(?i)\b(?:0x)?[a-f0-9]{16,}\b`)
	// delimitedHexRe matches a run of hex byte-pairs each separated by a single
	// non-hex, non-space punctuation byte — e.g. "70}6f}77h65g72". This custom
	// separator-delimited hex scheme is a common second-stage PowerShell/script
	// obfuscation layer (the live .ps1 sample decoded a Defender-tampering
	// command this way) that plain hexCandidateRe cannot see.
	delimitedHexRe = regexp.MustCompile(`(?:[0-9a-fA-F]{2}[^0-9a-fA-F\s]){8,}[0-9a-fA-F]{2}`)
	nonHexRe       = regexp.MustCompile(`[^0-9a-fA-F]`)
)

type decodeJob struct {
	Text   string
	Source string
	Offset int64
	Chain  []string
	Depth  int
}

func DecodeSuspiciousStrings(stringsFound []ExtractedString, cfg Config) []DecodedArtifact {
	if cfg.MaxDecodeDepth == 0 {
		return nil
	}

	limit := decodeLimitForMode(cfg.Mode)
	queue := make([]decodeJob, 0, limit)
	for _, item := range stringsFound {
		if len(queue) >= limit {
			break
		}
		if looksEncoded(item.Value) {
			queue = append(queue, decodeJob{
				Text:   item.Value,
				Source: item.Encoding + " string at offset " + int64ToString(item.Offset),
				Offset: item.Offset,
				Depth:  0,
			})
		}
	}

	var artifacts []DecodedArtifact
	seen := make(map[string]struct{})
	for len(queue) > 0 && len(artifacts) < limit {
		job := queue[0]
		queue = queue[1:]
		for _, decoded := range decodeText(job.Text) {
			if !isMostlyPrintable(decoded.Value) {
				continue
			}
			preview := previewString(decoded.Value, 240)
			key := decoded.Encoding + "\x00" + preview
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			chain := append(append([]string{}, job.Chain...), decoded.Encoding)
			artifact := DecodedArtifact{
				Encoding: decoded.Encoding,
				Source:   job.Source,
				Offset:   job.Offset,
				Chain:    chain,
				Preview:  preview,
				IOCs:     ExtractIOCs(decoded.Value),
			}
			artifacts = append(artifacts, artifact)
			if job.Depth+1 < cfg.MaxDecodeDepth && looksEncoded(decoded.Value) {
				queue = append(queue, decodeJob{
					Text:   decoded.Value,
					Source: "decoded " + decoded.Encoding,
					Offset: job.Offset,
					Chain:  chain,
					Depth:  job.Depth + 1,
				})
			}
		}
	}
	return artifacts
}

// decodeAllLayers recursively deobfuscates text and returns every distinct,
// mostly-printable decoded layer (base64/hex/delimited-hex/url) down to maxDepth.
// Used by the script and LNK analyzers to follow multi-stage encoding chains.
func decodeAllLayers(text string, maxDepth int) []string {
	if maxDepth <= 0 {
		maxDepth = 2
	}
	const maxLayers = 64
	var out []string
	seen := make(map[string]struct{})
	queue := []decodeJob{{Text: text, Depth: 0}}
	for len(queue) > 0 && len(out) < maxLayers {
		job := queue[0]
		queue = queue[1:]
		for _, decoded := range decodeText(job.Text) {
			if len(decoded.Value) < 4 || !isMostlyPrintable(decoded.Value) {
				continue
			}
			key := decoded.Value
			if len(key) > 160 {
				key = key[:160]
			}
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, decoded.Value)
			if job.Depth+1 < maxDepth && looksEncoded(decoded.Value) {
				queue = append(queue, decodeJob{Text: decoded.Value, Depth: job.Depth + 1})
			}
		}
	}
	return out
}

type decodedValue struct {
	Encoding string
	Value    string
}

// newDecodedValue converts decoded bytes to text. PowerShell's -EncodedCommand
// takes base64 of UTF-16LE, so half of its decoded bytes are NUL; without this
// conversion the result fails the printable check and the command is lost.
func newDecodedValue(encoding string, decoded []byte) decodedValue {
	if text, ok := decodeUTF16LEText(decoded); ok {
		return decodedValue{Encoding: encoding + "+utf16le", Value: text}
	}
	return decodedValue{Encoding: encoding, Value: string(decoded)}
}

// decodeUTF16LEText converts data when it is clearly UTF-16LE text: a BOM, or
// at least 85% of code units in the printable ASCII range.
func decodeUTF16LEText(data []byte) (string, bool) {
	if len(data) >= 2 && data[0] == 0xff && data[1] == 0xfe {
		data = data[2:]
	}
	if len(data) < 8 {
		return "", false
	}
	units := make([]uint16, 0, len(data)/2)
	ascii := 0
	for i := 0; i+1 < len(data); i += 2 {
		unit := uint16(data[i]) | uint16(data[i+1])<<8
		if unit == '\n' || unit == '\r' || unit == '\t' || (unit >= 0x20 && unit <= 0x7e) {
			ascii++
		}
		units = append(units, unit)
	}
	if ascii*100 < len(units)*85 {
		return "", false
	}
	return string(utf16.Decode(units)), true
}

// Byte classes for the candidate scanners below. A table lookup per byte finds
// the same tokens as the equivalent expressions at a small fraction of the cost;
// on large text those expressions were most of the scan time.
const (
	classBase64Std = 1 << iota
	classBase64URL
	classHex
)

var byteClass = func() (table [256]uint8) {
	for c := 0; c < 256; c++ {
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f', c >= 'A' && c <= 'F':
			table[c] = classBase64Std | classBase64URL | classHex
		case c >= 'g' && c <= 'z', c >= 'G' && c <= 'Z':
			table[c] = classBase64Std | classBase64URL
		case c == '+' || c == '/':
			table[c] = classBase64Std
		case c == '-' || c == '_':
			table[c] = classBase64URL
		}
	}
	return table
}()

const minEncodedRun = 16

// eachRun calls visit for every maximal run of at least minEncodedRun bytes of
// class, until visit returns false.
func eachRun(text string, class uint8, visit func(start, end int) bool) {
	start := -1
	for i := 0; i <= len(text); i++ {
		if i < len(text) && byteClass[text[i]]&class != 0 {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 && i-start >= minEncodedRun && !visit(start, i) {
			return
		}
		start = -1
	}
}

func hasRun(text string, class uint8) bool {
	found := false
	eachRun(text, class, func(int, int) bool {
		found = true
		return false
	})
	return found
}

// base64Candidates returns the base64-looking runs in text, with up to two
// padding characters. URL-safe values are returned whole; a pattern that tries
// the standard alphabet first cuts them at the first '-' or '_'.
func base64Candidates(text string) []string {
	var out []string
	padded := func(start, end int) string {
		for n := 0; n < 2 && end < len(text) && text[end] == '='; n++ {
			end++
		}
		return text[start:end]
	}
	eachRun(text, classBase64Std, func(start, end int) bool {
		out = append(out, padded(start, end))
		return true
	})
	eachRun(text, classBase64URL, func(start, end int) bool {
		if strings.ContainsAny(text[start:end], "-_") {
			out = append(out, padded(start, end))
		}
		return true
	})
	return out
}

// mayHoldDelimitedHex is a cheap necessary condition for delimitedHexRe: eight
// consecutive hex pairs, each followed by one separator.
func mayHoldDelimitedHex(text string) bool {
	isHex := func(i int) bool { return byteClass[text[i]]&classHex != 0 }
	for i := 0; i+26 <= len(text); i++ {
		pairs := 0
		for j := i; j+2 < len(text) && isHex(j) && isHex(j+1) && !isHex(j+2); j += 3 {
			if text[j+2] >= 0x80 { // multi-byte separator: let the expression decide
				return true
			}
			if pairs++; pairs == 8 {
				return true
			}
		}
	}
	return false
}

func decodeText(text string) []decodedValue {
	var out []decodedValue
	if strings.Contains(text, "%") {
		if unescaped, err := url.QueryUnescape(text); err == nil && unescaped != text {
			out = append(out, decodedValue{Encoding: "url-percent", Value: unescaped})
		}
	}

	for _, candidate := range base64Candidates(text) {
		if decoded, ok := tryBase64(candidate); ok {
			out = append(out, newDecodedValue("base64", decoded))
		}
	}

	var hexCandidates, delimitedCandidates []string
	if hasRun(text, classHex) {
		hexCandidates = hexCandidateRe.FindAllString(text, -1)
	}
	if mayHoldDelimitedHex(text) {
		delimitedCandidates = delimitedHexRe.FindAllString(text, -1)
	}
	for _, candidate := range hexCandidates {
		candidate = strings.TrimPrefix(strings.TrimPrefix(candidate, "0x"), "0X")
		if len(candidate)%2 != 0 {
			continue
		}
		if decoded, err := hex.DecodeString(candidate); err == nil {
			out = append(out, newDecodedValue("hex", decoded))
		}
	}

	for _, candidate := range delimitedCandidates {
		stripped := nonHexRe.ReplaceAllString(candidate, "")
		if len(stripped) < 16 {
			continue
		}
		if len(stripped)%2 != 0 {
			stripped = stripped[:len(stripped)-1]
		}
		if decoded, err := hex.DecodeString(stripped); err == nil {
			out = append(out, newDecodedValue("delimited-hex", decoded))
		}
	}
	return out
}

// reversedIOCs recovers URLs that are stored backwards. Only URLs qualify: they
// announce themselves with a reversed scheme, whereas the reverse of any IPv4
// address or of a domain such as "ti.example.com" is another valid-looking
// indicator that belongs to somebody else.
func reversedIOCs(text string) IOCSet {
	var out IOCSet
	lower := strings.ToLower(text)
	if !hasAny(lower, "//:ptth", "//:sptth", "//:ptf") {
		return out
	}
	for _, line := range strings.Split(text, "\n") {
		if !strings.Contains(line, "//:") {
			continue
		}
		found := ExtractIOCs(reverseString(line))
		for _, value := range found.URLs {
			fromURL := ExtractIOCs(value)
			out.URLs = appendUnique(out.URLs, fromURL.URLs...)
			out.Domains = appendUnique(out.Domains, fromURL.Domains...)
			out.IPv4 = appendUnique(out.IPv4, fromURL.IPv4...)
		}
	}
	return out
}

// reverseString returns the rune-reversed form of s. Malicious scripts and LNK
// command lines frequently store URLs/commands reversed (e.g. PowerShell's
// "-join $a[$a.Length..0]") so the literal evades plain string/IOC matching;
// reversing the whole buffer re-orients any such substring for extraction.
func reverseString(s string) string {
	runes := []rune(s)
	for i, j := 0, len(runes)-1; i < j; i, j = i+1, j-1 {
		runes[i], runes[j] = runes[j], runes[i]
	}
	return string(runes)
}

func tryBase64(candidate string) ([]byte, bool) {
	candidate = strings.TrimSpace(candidate)
	if len(candidate) < 16 {
		return nil, false
	}
	candidates := []string{candidate}
	if rem := len(candidate) % 4; rem != 0 {
		candidates = append(candidates, candidate+strings.Repeat("=", 4-rem))
	}
	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, value := range candidates {
		for _, encoding := range encodings {
			decoded, err := encoding.DecodeString(value)
			if err == nil && len(decoded) >= 4 {
				return decoded, true
			}
		}
	}
	return nil, false
}

func looksEncoded(value string) bool {
	if len(value) < 8 {
		return false
	}
	return strings.Contains(value, "%") ||
		hasRun(value, classBase64Std) || hasRun(value, classBase64URL) ||
		mayHoldDelimitedHex(value)
}

func isMostlyPrintable(value string) bool {
	if len(value) == 0 {
		return false
	}
	printable := 0
	total := 0
	for _, r := range value {
		total++
		if r == '\n' || r == '\r' || r == '\t' || (r >= 0x20 && r <= 0x7e) {
			printable++
		}
	}
	return total > 0 && float64(printable)/float64(total) >= 0.80
}

func decodeLimitForMode(mode string) int {
	switch mode {
	case "quick":
		return 60
	case "standard":
		return 250
	default:
		return 1000
	}
}

func int64ToString(value int64) string {
	if value == 0 {
		return "0"
	}
	negative := value < 0
	if negative {
		value = -value
	}
	var buf [20]byte
	i := len(buf)
	for value > 0 {
		i--
		buf[i] = byte('0' + value%10)
		value /= 10
	}
	if negative {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
