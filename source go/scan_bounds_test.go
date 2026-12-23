package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func inertArchive(t *testing.T, names ...string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for _, name := range names {
		entry, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := entry.Write([]byte("ordinary fixture")); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestScanSnapshotBindsHashAndArchiveEvidence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "evidence.zip")
	original := inertArchive(t, "original.txt")
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	if s, err := captureScanSnapshot(path, int64(len(original))-1, 4, nil); err == nil {
		s.close()
		t.Fatal("oversized input accepted")
	}
	s, err := captureScanSnapshot(path, int64(len(original)), 4, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	if err := os.WriteFile(path, inertArchive(t, "updated.txt"), 0600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(original)
	if s.size != int64(len(original)) || len(s.data) != 4 || s.hashes.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatal("snapshot metadata disagrees with original bytes")
	}
	result := ScanResult{Target: path, FileType: "ZIP container"}
	if err := analyzeFormats(&result, Config{Mode: "quick", MaxArchiveFiles: 1}, s.data, s, s.size, newFormatBudget(), func(string, ...any) {}); err != nil {
		t.Fatal(err)
	}
	if len(result.ArchiveEntries) != 1 || result.ArchiveEntries[0].Name != "original.txt" {
		t.Fatalf("unexpected entries: %+v", result.ArchiveEntries)
	}
}

func TestFormatBudgetZIPAndAPK(t *testing.T) {
	raw := inertArchive(t, "one.txt", "two.txt")
	budget := newFormatBudget()
	budget.metadata = int64(len(raw))
	if _, err := openBoundedZIP(bytes.NewReader(raw), int64(len(raw)), budget); !errors.Is(err, errZIPMetadataBudget) {
		t.Fatalf("metadata error = %v", err)
	}
	budget = newFormatBudget()
	budget.decompressed = int64(2 * len("ordinary fixture"))
	files, err := openBoundedZIP(bytes.NewReader(raw), int64(len(raw)), budget)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := budget.readEntry(files[0], 100); err != nil {
		t.Fatal(err)
	}
	if _, err := budget.readEntry(files[1], 100); !errors.Is(err, errZIPOutputBudget) {
		t.Fatalf("decompression error = %v", err)
	}
	raw = inertArchive(t, "one.txt", "lib/example.so")
	result := ScanResult{FileType: "APK package"}
	defer releaseFindingIndex(&result)
	if err := analyzeFormats(&result, Config{Mode: "quick", MaxArchiveFiles: 1}, raw, bytes.NewReader(raw), int64(len(raw)), newFormatBudget(), func(string, ...any) {}); err != nil {
		t.Fatal(err)
	}
	if result.APK == nil || result.APK.FileCount != 2 || len(result.APK.NativeLibraries) != 0 || len(result.ArchiveEntries) != 1 {
		t.Fatalf("APK ignored entry cap: %+v", result.APK)
	}
	if len(result.Findings) != 1 || result.Findings[0].Category != "Coverage" || result.Findings[0].Score != 0 {
		t.Fatalf("unexpected findings: %+v", result.Findings)
	}
}

func TestFormatBudgetDEX(t *testing.T) {
	makeDEX := func(value string) []byte {
		data := make([]byte, dexHeaderSize+4)
		copy(data, "dex\n035\x00")
		binary.LittleEndian.PutUint32(data[56:], 1)
		binary.LittleEndian.PutUint32(data[60:], dexHeaderSize)
		binary.LittleEndian.PutUint32(data[dexHeaderSize:], dexHeaderSize+4)
		data = binary.AppendUvarint(data, uint64(len(value)))
		return append(append(data, value...), 0)
	}
	budget := newFormatBudget()
	budget.decode = 8
	raw := makeDEX("hi")
	values, _, truncated, _ := parseDEXStrings(raw, 1, budget)
	if len(values) != 1 || truncated {
		t.Fatal("complete string not parsed")
	}
	values, _, truncated, _ = parseDEXStrings(raw, 1, budget)
	if len(values) != 0 || !truncated {
		t.Fatal("cumulative decode limit not applied")
	}
	values, _, truncated, _ = parseDEXStrings(makeDEX(strings.Repeat("a", maxDEXStringBytes)), 1, newFormatBudget())
	if len(values) != 0 || !truncated {
		t.Fatal("oversized string retained")
	}
}

func TestFinalizeRiskClearsPriorAccounting(t *testing.T) {
	result := ScanResult{BenignContext: &BenignContext{ScoreCap: 10}, Findings: []Finding{{Score: 25, Category: "Test"}}}
	FinalizeRisk(&result)
	if result.ScoreBreakdown["Test"] != 25 || result.BenignContext.OriginalScore != 25 {
		t.Fatal("expected initial score accounting")
	}
	result.Findings = nil
	FinalizeRisk(&result)
	if len(result.ScoreBreakdown) != 0 || result.BenignContext.OriginalScore != 0 {
		t.Fatal("stale score accounting")
	}
}
