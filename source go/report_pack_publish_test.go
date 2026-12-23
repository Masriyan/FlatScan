package main

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"testing"
)

func TestReportPackDoesNotPublishOnRenderFailure(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "pack")
	result := ScanResult{FileName: "notes.txt", Entropy: math.NaN()}
	if err := WriteReportPack(dir, result, Config{}); err == nil {
		t.Fatal("expected JSON rendering failure")
	}
	entries, err := os.ReadDir(parent)
	if err != nil || len(entries) != 0 {
		t.Fatalf("unexpected published or staged files: %v, %v", entries, err)
	}
}

func TestReportPackPublishesCompleteManifest(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "pack")
	result := ScanResult{FileName: "notes.txt", Hashes: Hashes{SHA256: "1234567890abcdef"}}
	if err := WriteReportPack(dir, result, Config{}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		SHA256 string
		Status string
		Files  []string
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.SHA256 != result.Hashes.SHA256 || manifest.Status != "complete" || len(manifest.Files) != 11 {
		t.Fatalf("unexpected manifest: %+v", manifest)
	}
	for _, name := range manifest.Files {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := WriteReportPack(dir, result, Config{}); err == nil {
		t.Fatal("existing pack accepted")
	}
}
