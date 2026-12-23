package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestSTIXBundleStructure(t *testing.T) {
	result := ScanResult{
		Version:   version,
		FileName:  "malware.exe",
		FileType:  "PE executable",
		RiskScore: 85,
		Verdict:   "Likely malicious",
		Hashes: Hashes{
			MD5:    "d41d8cd98f00b204e9800998ecf8427e",
			SHA1:   "da39a3ee5e6b4b0d3255bfef95601890afd80709",
			SHA256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
			SHA512: strings.Repeat("a", 128),
		},
		IOCs: IOCSet{
			URLs:    []string{"http://evil.example.com/c2"},
			Domains: []string{"evil.example.com"},
			IPv4:    []string{"10.20.30.40"},
		},
		Profile: AnalysisProfile{
			Classification: "Trojan Downloader",
			MalwareType:    []string{"downloader"},
		},
	}
	bundle := buildSTIXBundle(result)
	if bundle.Type != "bundle" {
		t.Fatalf("expected bundle type, got %q", bundle.Type)
	}
	if len(bundle.Objects) < 4 {
		t.Fatalf("expected at least 4 STIX objects (file, analysis, malware, observables), got %d", len(bundle.Objects))
	}
	// Verify File SCO exists
	dir := t.TempDir()
	path := filepath.Join(dir, "test.stix.json")
	if err := WriteSTIXBundle(path, result); err != nil {
		t.Fatalf("WriteSTIXBundle() error = %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}
	content := string(data)
	for _, want := range []string{
		`"type": "bundle"`,
		`"type": "file"`,
		`"type": "malware-analysis"`,
		`"type": "malware"`,
		`"type": "url"`,
		`"type": "domain-name"`,
		`"type": "ipv4-addr"`,
		`"product": "FlatScan"`,
		`"result": "malicious"`,
	} {
		if !strings.Contains(content, want) {
			t.Fatalf("STIX bundle missing %q", want)
		}
	}
}

func TestSTIXVerdictMapping(t *testing.T) {
	tests := []struct {
		score int
		want  string
	}{
		{0, "unknown"},
		{9, "unknown"},
		{10, "unknown"},
		{29, "unknown"},
		{30, "suspicious"},
		{54, "suspicious"},
		{55, "suspicious"},
		{79, "suspicious"},
		{80, "malicious"},
		{100, "malicious"},
	}
	for _, tt := range tests {
		result := ScanResult{
			RiskScore: tt.score,
			Hashes:    Hashes{SHA256: "abcd1234"},
		}
		bundle := buildSTIXBundle(result)
		// Find the malware-analysis object
		found := false
		for _, obj := range bundle.Objects {
			if ma, ok := obj.(stixMalwareAnalysis); ok {
				if ma.Result != tt.want {
					t.Errorf("score=%d: expected STIX result %q, got %q", tt.score, tt.want, ma.Result)
				}
				found = true
			}
		}
		if !found {
			t.Errorf("score=%d: no malware-analysis object in bundle", tt.score)
		}
	}
}

func TestSTIXObservationReferences(t *testing.T) {
	bundle := buildSTIXBundle(ScanResult{FileName: "fixture.txt", RiskScore: 100, BenignContext: &BenignContext{}, IOCs: IOCSet{
		URLs:    []string{"https://example.com/a'b", "https://example.com/a'b", "not a URL"},
		Domains: []string{"example.com"}, IPv4: []string{"192.0.2.1", "999.0.0.1", "::1"},
	}})
	data, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), `"pattern"`) || strings.Contains(string(data), "malicious-activity") {
		t.Fatal("unverified observations promoted to indicators")
	}
	// Observables carry deterministic UUIDv5 identifiers; the analysis object
	// describes one run and keeps a random UUIDv4.
	idPattern := regexp.MustCompile(`^(malware-analysis--[a-f0-9]{8}-[a-f0-9]{4}-4|(file|url|domain-name|ipv4-addr)--[a-f0-9]{8}-[a-f0-9]{4}-5)[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$`)
	ids := map[string]string{}
	var analysis stixMalwareAnalysis
	for _, obj := range bundle.Objects {
		switch o := obj.(type) {
		case stixFile:
			ids[o.ID] = o.Type
		case stixValueSCO:
			ids[o.ID] = o.Type
		case stixMalwareAnalysis:
			analysis = o
			ids[o.ID] = o.Type
		default:
			t.Fatalf("unexpected object %T for benign-context scan", o)
		}
	}
	if analysis.Result != "suspicious" || analysis.ResultBasis == "" || ids[analysis.SampleRef] != "file" || len(analysis.AnalysisSCORefs) != 3 {
		t.Fatalf("unexpected analysis: %+v", analysis)
	}
	for i, kind := range []string{"url", "domain-name", "ipv4-addr"} {
		if got := ids[analysis.AnalysisSCORefs[i]]; got != kind {
			t.Fatalf("reference %d points to %q, want %q", i, got, kind)
		}
	}
	for id, kind := range ids {
		if !idPattern.MatchString(id) || !strings.HasPrefix(id, kind+"--") {
			t.Errorf("invalid ID %q for %s", id, kind)
		}
	}
}

func TestSTIXPEExtension(t *testing.T) {
	for _, tt := range []struct {
		name string
		pe   PEInfo
		want string
	}{
		{"subsystem only", PEInfo{Subsystem: "windows-gui", Machine: "amd64"}, ""},
		{"ambiguous native", PEInfo{Subsystem: "native", Machine: "amd64", ImageCharacteristics: []string{"EXECUTABLE_IMAGE"}}, ""},
		{"exe", PEInfo{Subsystem: "windows-console", Machine: "amd64", ImageCharacteristics: []string{"EXECUTABLE_IMAGE"}}, "exe"},
		{"dll", PEInfo{Subsystem: "windows-gui", Machine: "amd64", ImageCharacteristics: []string{"DLL", "EXECUTABLE_IMAGE"}}, "dll"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			file := buildSTIXBundle(ScanResult{FileName: "fixture", PE: &tt.pe}).Objects[0].(stixFile)
			ext, exists := file.Extensions["windows-pebinary-ext"]
			if exists != (tt.want != "") || ext.PEType != tt.want || (exists && ext.Machine != "8664") {
				t.Fatalf("unexpected extensions: %+v", file.Extensions)
			}
		})
	}
}
