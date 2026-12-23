package main

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
)

func corpusZIP(t *testing.T, name string, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	f, err := w.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// A parser-readable DEX string table only: no classes, methods or instructions.
func corpusDEX(value string) []byte {
	const headerSize = 112
	data := make([]byte, headerSize+4)
	copy(data, "dex\n035\x00")
	binary.LittleEndian.PutUint32(data[56:], 1)
	binary.LittleEndian.PutUint32(data[60:], headerSize)
	binary.LittleEndian.PutUint32(data[headerSize:], headerSize+4)
	return append(append(append(data, byte(len(value))), value...), 0)
}

func runCorpusFile(t *testing.T, name string, data []byte) ScanResult {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{FilePath: path, Mode: "standard", MinStringLen: 5,
		RulePaths: filepath.Join("..", "rules"), PluginPaths: filepath.Join("..", "plugins"),
		MaxAnalyzeBytes: 8 << 20, MaxCarves: 20, MaxPayloadDepth: 2, MaxArchiveFiles: 10}
	got, err := ScanFile(cfg, NewProgress(false, nil))
	if err != nil {
		t.Fatalf("scan %s: %v", name, err)
	}
	return got
}

func TestRuleCorpusEndToEndVerdicts(t *testing.T) {
	// COFF header with an AMD64 machine ID; no code or entry point.
	pe := minimalValidPE()
	binary.LittleEndian.PutUint16(pe[0x84:], 0x8664)
	pdf := func(extra string) []byte {
		return buildTestPDF([][]byte{[]byte("<</Type/Catalog/Pages 2 0 R" + extra + ">>"), []byte("<</Type/Pages/Kids[]/Count 0>>")})
	}
	note := []byte("Quarterly meeting notes and approved budget.\n")
	cases := []struct {
		name     string
		data     []byte
		fileType string
		parsed   func(ScanResult) bool
		rules    []string
		findings []string
		score    int
		verdict  string
		overlap  map[string]corpusOverlap
	}{
		{"meeting.txt", note, "text", nil, nil, nil, 0, "No strong indicators", nil},
		{"note-marker.txt", []byte("Your files have been encrypted. Decrypt your files.\n"), "text", nil, []string{"starter.ransomware.note"}, []string{"Ransomware-style strings", "Ransomware note language"}, 42, "Suspicious", map[string]corpusOverlap{"ransomware-note-language": {2, 42}}},
		{"pages.pdf", pdf(""), "PDF document", func(r ScanResult) bool { return r.PDF != nil && r.PDF.ObjectCount == 2 }, nil, nil, 0, "No strong indicators", nil},
		{"empty-action.pdf", pdf("/OpenAction<</S/JavaScript/JS()>>"), "PDF document", func(r ScanResult) bool { return r.PDF != nil && r.PDF.ObjectCount == 2 }, nil, []string{"PDF executes JavaScript automatically on open"}, 26, "Low suspicion", nil},
		{"labels.dex", corpusDEX("Hello world"), "DEX bytecode", func(r ScanResult) bool { return len(r.DEXFiles) == 1 && r.DEXFiles[0].StringsParsed == 1 }, nil, nil, 0, "No strong indicators", nil},
		{"loader-label.dex", corpusDEX("Ldalvik/system/PathClassLoader;"), "DEX bytecode", func(r ScanResult) bool {
			return len(r.DEXFiles) == 1 && r.DEXFiles[0].StringsParsed == 1 && len(r.DEXFiles[0].APIHits) > 0
		}, []string{"plugin.android.dynamic-code", "recon.credential.dump"}, []string{"Dynamic DEX or class loading references", "Android dynamic code loading marker", "Credential dumping indicators"}, 48, "Suspicious", map[string]corpusOverlap{"android-class-loader-reference": {2, 18}}},
		{"notes.zip", corpusZIP(t, "meeting.txt", note), "ZIP container", func(r ScanResult) bool {
			return len(r.ArchiveEntries) == 1 && r.ArchiveEntries[0].Type == "text" && r.ArchiveEntries[0].SHA256 != ""
		}, nil, nil, 0, "No strong indicators", nil},
		{"header.zip", corpusZIP(t, "header.exe", pe), "ZIP container", func(r ScanResult) bool {
			return len(r.ArchiveEntries) == 1 && r.ArchiveEntries[0].Type == "PE executable" && r.ArchiveEntries[0].SHA256 != ""
		}, nil, []string{"Executable payload inside archive", "Suspicious archive entry"}, 30, "Suspicious", nil},
		{"header.exe", pe, "PE executable", func(r ScanResult) bool { return r.PE != nil }, nil, []string{"PE lacks ASLR and DEP"}, 3, "No strong indicators", nil},
		{"note-marker.exe", append(slices.Clone(pe), []byte("Your files have been encrypted. Decrypt your files.\n")...), "PE executable", func(r ScanResult) bool { return r.PE != nil }, []string{"starter.ransomware.note"}, []string{"PE lacks ASLR and DEP", "Ransomware-style strings", "Ransomware note language"}, 45, "Suspicious", map[string]corpusOverlap{"ransomware-note-language": {2, 42}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := runCorpusFile(t, tc.name, tc.data)
			if got.FileType != tc.fileType || (tc.parsed != nil && !tc.parsed(got)) || got.TruncatedAnalysis {
				t.Fatalf("incomplete parse for %s (type %q)", tc.name, got.FileType)
			}
			var ids, findings []string
			for _, m := range got.RuleMatches {
				ids = append(ids, m.RuleID)
			}
			for _, f := range got.Findings {
				if f.Title == "Format-specific parser error" {
					t.Errorf("parser error: %s", f.Evidence)
				}
				if f.Score > 0 {
					findings = append(findings, f.Title)
				}
			}
			slices.Sort(ids)
			slices.Sort(findings)
			slices.Sort(tc.findings)
			if !slices.Equal(ids, tc.rules) || !slices.Equal(findings, tc.findings) || got.RiskScore != tc.score || got.Verdict != tc.verdict {
				t.Errorf("got rules=%v findings=%v score=%d verdict=%q; want %v %v %d %q", ids, findings, got.RiskScore, got.Verdict, tc.rules, tc.findings, tc.score, tc.verdict)
			}
			if overlap := auditCorpusOverlap(got.Findings); !reflect.DeepEqual(overlap, tc.overlap) {
				t.Errorf("overlap=%v, want %v", overlap, tc.overlap)
			}
		})
	}
}

type corpusOverlap struct{ findings, rawPoints int }

// Only reviewed detector pairs qualify; neither free-form evidence nor broad
// technique names establish that two findings describe the same fixture signal.
func auditCorpusOverlap(findings []Finding) map[string]corpusOverlap {
	labels := map[string]string{
		"Ransomware-style strings":                "ransomware-note-language",
		"Ransomware note language":                "ransomware-note-language",
		"Dynamic DEX or class loading references": "android-class-loader-reference",
		"Android dynamic code loading marker":     "android-class-loader-reference",
	}
	totals := map[string]corpusOverlap{}
	for _, f := range findings {
		if id := labels[f.Title]; id != "" && f.Score > 0 {
			group := totals[id]
			group.findings++
			group.rawPoints += f.Score
			totals[id] = group
		}
	}
	var overlap map[string]corpusOverlap
	for id, group := range totals {
		if group.findings > 1 {
			if overlap == nil {
				overlap = make(map[string]corpusOverlap)
			}
			overlap[id] = group
		}
	}
	return overlap
}
