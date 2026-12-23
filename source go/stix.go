package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// STIX 2.1 bundle types for threat intelligence sharing.
// Spec: https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html

type stixBundle struct {
	Type    string `json:"type"`
	ID      string `json:"id"`
	Objects []any  `json:"objects"`
}

type stixMalwareAnalysis struct {
	Type            string   `json:"type"`
	SpecVersion     string   `json:"spec_version"`
	ID              string   `json:"id"`
	Created         string   `json:"created"`
	Modified        string   `json:"modified"`
	Product         string   `json:"product"`
	Version         string   `json:"version,omitempty"`
	ResultName      string   `json:"result_name,omitempty"`
	Result          string   `json:"result"`
	AnalysisSCORefs []string `json:"analysis_sco_refs,omitempty"`
	SampleRef       string   `json:"sample_ref"`
	RiskScore       int      `json:"x_risk_score"`
	ResultBasis     string   `json:"x_result_basis"`
}

type stixFile struct {
	Type        string               `json:"type"`
	SpecVersion string               `json:"spec_version"`
	ID          string               `json:"id"`
	Name        string               `json:"name,omitempty"`
	Size        int64                `json:"size,omitempty"`
	Hashes      map[string]string    `json:"hashes,omitempty"`
	MIMEType    string               `json:"mime_type,omitempty"`
	Extensions  map[string]stixPEExt `json:"extensions,omitempty"`
}

type stixPEExt struct {
	PEType     string `json:"pe_type"`
	Machine    string `json:"machine_hex,omitempty"`
	ImportHash string `json:"imphash,omitempty"`
}

type stixValueSCO struct {
	Type        string `json:"type"`
	SpecVersion string `json:"spec_version"`
	ID          string `json:"id"`
	Value       string `json:"value"`
}

type stixRelationship struct {
	Type             string `json:"type"`
	SpecVersion      string `json:"spec_version"`
	ID               string `json:"id"`
	Created          string `json:"created"`
	Modified         string `json:"modified"`
	RelationshipType string `json:"relationship_type"`
	SourceRef        string `json:"source_ref"`
	TargetRef        string `json:"target_ref"`
}

type stixMalware struct {
	Type        string   `json:"type"`
	SpecVersion string   `json:"spec_version"`
	ID          string   `json:"id"`
	Created     string   `json:"created"`
	Modified    string   `json:"modified"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	IsFamily    bool     `json:"is_family"`
	SampleRefs  []string `json:"sample_refs"`
}

// WriteSTIXBundle exports a ScanResult as a STIX 2.1 JSON bundle.
func WriteSTIXBundle(path string, result ScanResult) error {
	if dir := filepath.Dir(path); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}

	data, err := json.MarshalIndent(buildSTIXBundle(result), "", "  ")
	if err != nil {
		return fmt.Errorf("stix marshal: %w", err)
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

const stixResultBasis = "FlatScan static triage score: below 30 is unknown; 30–79 is suspicious; 80 or above is likely malicious (STIX malicious) and may describe the sample as malware. Benign context prevents malicious promotion. Extracted network values are unverified static observations, never promoted by the sample score."

func buildSTIXBundle(result ScanResult) stixBundle {
	now := time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	file := stixFile{
		Type: "file", SpecVersion: "2.1", ID: stixID("file"),
		Name: result.FileName, Size: max(0, result.Size), MIMEType: result.MIMEHint,
		Hashes: make(map[string]string),
	}
	for _, digest := range []struct {
		algorithm, value string
		size             int
	}{
		{"MD5", result.Hashes.MD5, 16}, {"SHA-1", result.Hashes.SHA1, 20},
		{"SHA-256", result.Hashes.SHA256, 32}, {"SHA-512", result.Hashes.SHA512, 64},
	} {
		if len(digest.value) == 2*digest.size {
			if _, err := hex.DecodeString(digest.value); err == nil {
				file.Hashes[digest.algorithm] = strings.ToLower(digest.value)
			}
		}
	}
	if file.Name == "" && len(file.Hashes) == 0 {
		file.Name = "Unknown sample" // STIX file requires a name or hashes.
	}
	if peExt := stixPEExtension(result.PE); peExt.PEType != "" && (peExt.Machine != "" || peExt.ImportHash != "") {
		file.Extensions = map[string]stixPEExt{"windows-pebinary-ext": peExt}
	}

	file.ID = stixFileID(file)

	verdict := "unknown"
	switch {
	case result.RiskScore >= 80 && result.BenignContext == nil:
		verdict = "malicious"
	case result.RiskScore >= 30:
		verdict = "suspicious"
	}
	analysis := stixMalwareAnalysis{
		Type: "malware-analysis", SpecVersion: "2.1", ID: stixID("malware-analysis"),
		Created: now, Modified: now, Product: "FlatScan", Version: result.Version,
		ResultName: result.Verdict, Result: verdict, SampleRef: file.ID,
		RiskScore: result.RiskScore, ResultBasis: stixResultBasis,
	}

	objects := []any{file}
	iocs := actionableIOCs(result.IOCs)
	for _, group := range []struct {
		kind   string
		values []string
	}{{"url", iocs.URLs}, {"domain-name", iocs.Domains}, {"ipv4-addr", iocs.IPv4}} {
		seen := make(map[string]bool)
		for _, raw := range group.values {
			if len(seen) >= 50 {
				break
			}
			value := stixObservableValue(group.kind, raw)
			if value == "" || seen[value] {
				continue
			}
			seen[value] = true
			sco := stixValueSCO{Type: group.kind, SpecVersion: "2.1", ID: stixSCOID(group.kind, map[string]any{"value": value}), Value: value}
			objects = append(objects, sco)
			analysis.AnalysisSCORefs = append(analysis.AnalysisSCORefs, sco.ID)
		}
	}
	objects = append(objects, analysis)

	if verdict == "malicious" {
		malware := stixMalware{
			Type: "malware", SpecVersion: "2.1", ID: stixID("malware"), Created: now, Modified: now,
			Name: nonEmpty(file.Name, "Likely malicious sample"), Description: stixResultBasis,
			SampleRefs: []string{file.ID},
		}
		objects = append(objects, malware, stixRelationship{
			Type: "relationship", SpecVersion: "2.1", ID: stixID("relationship"),
			Created: now, Modified: now, RelationshipType: "characterizes",
			SourceRef: analysis.ID, TargetRef: malware.ID,
		})
	}
	return stixBundle{Type: "bundle", ID: stixID("bundle"), Objects: objects}
}

func stixPEExtension(pe *PEInfo) stixPEExt {
	if pe == nil {
		return stixPEExt{}
	}
	// pe_type is mandatory when the extension is present. The subsystem
	// alone cannot distinguish executables, DLLs and drivers.
	var kind string
	switch {
	case slices.Contains(pe.ImageCharacteristics, "DLL"):
		kind = "dll"
	case slices.Contains(pe.ImageCharacteristics, "EXECUTABLE_IMAGE") &&
		(pe.Subsystem == "windows-gui" || pe.Subsystem == "windows-console"):
		kind = "exe"
	default:
		return stixPEExt{}
	}
	machine := map[string]string{"i386": "014c", "amd64": "8664", "arm": "01c0", "arm64": "aa64"}[pe.Machine]
	if raw, ok := strings.CutPrefix(pe.Machine, "0x"); ok {
		if code, err := strconv.ParseUint(raw, 16, 16); err == nil {
			machine = fmt.Sprintf("%04x", code)
		}
	}
	return stixPEExt{PEType: kind, Machine: machine, ImportHash: pe.Imphash}
}

func stixObservableValue(kind, value string) string {
	switch kind {
	case "url":
		if parsed, err := url.Parse(value); err == nil && parsed.IsAbs() && parsed.Hostname() != "" {
			return value
		}
	case "domain-name":
		domain := strings.ToLower(strings.TrimSuffix(value, "."))
		if _, err := netip.ParseAddr(domain); err == nil || len(domain) > 253 {
			return ""
		}
		for _, label := range strings.Split(domain, ".") {
			if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return ""
			}
			for _, c := range label {
				if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
					return ""
				}
			}
		}
		return domain
	case "ipv4-addr":
		if ip, err := netip.ParseAddr(value); err == nil && ip.Is4() {
			return ip.String()
		}
	}
	return ""
}

// stixSCOID derives the identifier STIX 2.1 section 2.9 recommends for
// observables: a UUIDv5 over the object's ID-contributing properties as
// canonical JSON. The same URL then has the same ID in every export and from
// every tool, so an intel platform merges repeated sightings.
func stixSCOID(objectType string, contributing map[string]any) string {
	namespace := [16]byte{0x00, 0xab, 0xed, 0xb4, 0xaa, 0x42, 0x46, 0x6c, 0x9c, 0x01, 0xfe, 0xd2, 0x33, 0x15, 0xa9, 0xb7}
	var name bytes.Buffer
	// encoding/json sorts map keys; HTML escaping must be off to match RFC 8785.
	encoder := json.NewEncoder(&name)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(contributing); err != nil {
		return stixID(objectType)
	}
	sum := sha1.New()
	sum.Write(namespace[:])
	sum.Write(bytes.TrimSuffix(name.Bytes(), []byte("\n")))
	id := sum.Sum(nil)[:16]
	id[6] = id[6]&0x0f | 0x50
	id[8] = id[8]&0x3f | 0x80
	return fmt.Sprintf("%s--%x-%x-%x-%x-%x", objectType, id[:4], id[4:6], id[6:8], id[8:10], id[10:])
}

// stixFileID uses the file's ID-contributing properties. Of the hashes only one
// contributes, chosen in the order the specification gives.
func stixFileID(file stixFile) string {
	contributing := map[string]any{}
	for _, algorithm := range []string{"MD5", "SHA-1", "SHA-256", "SHA-512"} {
		if digest := file.Hashes[algorithm]; digest != "" {
			contributing["hashes"] = map[string]string{algorithm: digest}
			break
		}
	}
	if file.Name != "" {
		contributing["name"] = file.Name
	}
	if len(file.Extensions) > 0 {
		// Round-trip through a map so that nested keys are sorted as well.
		if data, err := json.Marshal(file.Extensions); err == nil {
			var extensions map[string]any
			if json.Unmarshal(data, &extensions) == nil {
				contributing["extensions"] = extensions
			}
		}
	}
	return stixSCOID("file", contributing)
}

// UUIDv4 is used for the objects that describe one particular analysis run;
// references reuse IDs from that bundle.
func stixID(objectType string) string {
	var id [16]byte
	rand.Read(id[:])
	id[6] = id[6]&0x0f | 0x40
	id[8] = id[8]&0x3f | 0x80
	return fmt.Sprintf("%s--%x-%x-%x-%x-%x", objectType, id[:4], id[4:6], id[6:8], id[8:10], id[10:])
}
