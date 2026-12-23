package main

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

const misnamedSectionTitle = "PE section names contradict their contents"

// Names that toolchains reserve for data. No compiler or linker puts the
// program's entry point in one of these.
var peDataSectionNames = []string{
	".rdata", ".data", ".idata", ".edata", ".pdata", ".xdata", ".reloc", ".rsrc", ".tls", ".bss", ".debug", ".crt",
	".didat", ".sxdata", ".00cfg", ".gfids", ".giats", ".gehcont", ".voltbl", ".retplne",
}

// Names of small compiler tables, a few hundred bytes to some tens of kilobytes.
var peTableSectionNames = []string{".00cfg", ".gfids", ".giats", ".gehcont", ".voltbl", ".retplne", ".sxdata", ".didat", ".tls"}

// checkPESectionRoles finds files whose section names were shuffled or borrowed
// after linking, a cheap way for malware builders to make every sample differ.
func checkPESectionRoles(result *ScanResult, info *PEInfo) {
	var signs []string
	if slices.Contains(peDataSectionNames, strings.ToLower(info.EntryPointSection)) {
		signs = append(signs, "the entry point is in "+info.EntryPointSection+", a data section name")
	}
	for _, section := range info.Sections {
		if section.RawSize >= 1<<20 && slices.Contains(peTableSectionNames, strings.ToLower(section.Name)) {
			signs = append(signs, fmt.Sprintf("%s, normally a small compiler table, holds %d bytes", section.Name, section.RawSize))
		}
	}
	if len(signs) == 0 {
		return
	}
	AddFindingDetailed(result, "High", "Packing", misnamedSectionTitle, strings.Join(signs, "; "), 34, 0,
		"Defense Evasion", "Masquerading (T1036)",
		"Ignore the section names and locate code and payload by content. Hunt for siblings by structure, because names and hashes change per build.")
}

const packedStructureTitle = "Packed or protected PE structure"

// AssessPEStructure weighs how a PE is built, after format analysis and packer
// detection. Weights were chosen on one half of a corpus of 970 malware and
// 518 legitimate PE files, grouped by family and product, and checked on the
// other half (Docs/audit-2026-12.md, section 24).
//
// Score groups count entropy once, because five entropy findings describe one
// fact. A writable entry point, a writable and executable section and a gutted
// import table are different facts, though, and legitimate software rarely
// shows two of them together.
func AssessPEStructure(result *ScanResult) {
	if result == nil || result.PE == nil {
		return
	}
	// Nearly every Windows program has some URL, path or version string: these
	// two were as common in legitimate files as in malware. They stay visible
	// but say nothing about risk.
	for i := range result.Findings {
		switch result.Findings[i].Title {
		case "Static configuration artifacts extracted", "High IOC density":
			result.Findings[i].Severity, result.Findings[i].Score = "Info", 0
		}
	}

	facts := map[string]bool{}
	loader := false
	for _, f := range result.Findings {
		switch f.Title {
		case "Very high file entropy", "High file entropy", "High-entropy PE section":
			facts["encrypted or compressed content"] = true
		case "Writable and executable PE section":
			facts["writable and executable section"] = true
		case "PE entry point in writable section":
			facts["entry point in a writable section"] = true
		case "Sparse PE imports with elevated entropy":
			facts["almost no imports"] = true
		case "Dynamic API resolution with executable memory", "Direct PEB access":
			loader = true
		}
		if findingScoreGroups[f.Title] == "packer-identity" {
			facts["packer marker or section name"] = true
		}
	}
	if len(facts) == 0 {
		return
	}
	severity, score := "Low", 6
	switch {
	case len(facts) >= 3:
		severity, score = "High", 28
	case len(facts) == 2:
		severity, score = "Medium", 18
	}
	evidence := strings.Join(slices.Sorted(maps.Keys(facts)), "; ")
	if loader {
		score += 8
		evidence += "; resolves APIs at run time"
	}
	AddFindingDetailed(result, severity, "Packing", packedStructureTitle,
		fmt.Sprintf("%d independent structural signs: %s", len(facts), evidence), score, 0,
		"Defense Evasion", "Obfuscated Files or Information: Software Packing (T1027.002)",
		"Unpack the sample before relying on its strings or imports. Commercial protectors and installers can look the same; check the signer.")
}
