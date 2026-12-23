package main

import "strings"

// APIChain is a set of API groups that together implement one technique.
//
// Requires lists the groups; the chain fires when every group has at least one
// member present. Members are named APIs, matched exactly. The first version
// required broad API *families* instead, and those contain calls every program
// makes: ResumeThread + CreateProcess + OpenProcess was enough to report
// "Process hollowing" as Critical on an ordinary tray application.
type APIChain struct {
	ID             string
	Name           string
	Severity       string
	Score          int
	Tactic         string
	Technique      string
	Recommendation string
	Requires       [][]string
	// RequiresFinding, when set, also requires a finding in that category, for
	// chains whose second half is a behavior rather than an API.
	RequiresFinding string
}

var (
	remoteAllocAPIs  = []string{"VirtualAllocEx", "NtAllocateVirtualMemory", "ZwMapViewOfSection"}
	remoteWriteAPIs  = []string{"WriteProcessMemory", "NtWriteVirtualMemory", "ZwMapViewOfSection"}
	remoteThreadAPIs = []string{"CreateRemoteThread", "NtCreateThreadEx", "RtlCreateUserThread", "QueueUserAPC"}
	networkAPIs      = []string{"URLDownloadToFile", "InternetOpen", "InternetReadFile", "WinHttpOpen", "WinHttpReadData", "WSAStartup"}
)

var apiChains = []APIChain{
	{
		ID:             "chain-dll-injection",
		Name:           "Classic DLL injection chain",
		Severity:       "Critical",
		Score:          40,
		Tactic:         "Defense Evasion",
		Technique:      "Process Injection (T1055)",
		Recommendation: "Correlate process injection artifacts in EDR telemetry; capture memory from injected processes.",
		Requires:       [][]string{{"OpenProcess"}, remoteAllocAPIs, remoteWriteAPIs, remoteThreadAPIs, {"LoadLibrary"}},
	},
	{
		ID:             "chain-process-hollowing",
		Name:           "Process hollowing chain",
		Severity:       "Critical",
		Score:          38,
		Tactic:         "Defense Evasion",
		Technique:      "Process Hollowing (T1055.012)",
		Recommendation: "Look for CreateProcess+SUSPENDED followed by WriteProcessMemory and ResumeThread in EDR logs.",
		Requires:       [][]string{{"CreateProcess"}, remoteWriteAPIs, {"SetThreadContext"}, {"ResumeThread"}},
	},
	{
		ID:             "chain-keylogger-exfil",
		Name:           "Keylogger with exfiltration",
		Severity:       "High",
		Score:          30,
		Tactic:         "Collection",
		Technique:      "Input Capture (T1056)",
		Recommendation: "Block outbound connections to extracted network IOCs and rotate credentials on affected hosts.",
		Requires:       [][]string{{"SetWindowsHookEx", "GetAsyncKeyState"}, networkAPIs},
		// The hook API alone is also how accessibility tools and hotkey
		// managers work, so the keylogging cluster must have fired as well.
		RequiresFinding: "Collection",
	},
	{
		ID:              "chain-cred-webhook",
		Name:            "Credential theft + webhook exfiltration",
		Severity:        "High",
		Score:           28,
		Tactic:          "Credential Access",
		Technique:       "Credentials from Web Browsers (T1555.003)",
		Recommendation:  "Revoke captured credentials and block webhook endpoints found in IOCs.",
		Requires:        [][]string{{"(credential access)"}},
		RequiresFinding: "Exfiltration",
	},
	{
		ID:             "chain-persist-evade",
		Name:           "Persistence with evasion",
		Severity:       "High",
		Score:          25,
		Tactic:         "Persistence",
		Technique:      "Boot or Logon Autostart Execution (T1547)",
		Recommendation: "Inspect startup locations, run keys, and services for malicious entries.",
		// IsDebuggerPresent is deliberately absent: the C runtime imports it.
		Requires:        [][]string{{"CreateService", "RegSetValue"}, {"CheckRemoteDebuggerPresent", "NtQueryInformationProcess"}},
		RequiresFinding: "Persistence",
	},
	{
		ID:              "chain-crypto-wipe",
		Name:            "Ransomware: encrypt + inhibit recovery",
		Severity:        "Critical",
		Score:           45,
		Tactic:          "Impact",
		Technique:       "Data Encrypted for Impact (T1486)",
		Recommendation:  "Isolate the host immediately, preserve memory, and initiate incident response.",
		Requires:        [][]string{{"CryptEncrypt", "BCryptGenerateSymmetricKey", "BCryptImportKeyPair", "CryptDeriveKey", "CryptDecrypt", "BCryptDecrypt"}},
		RequiresFinding: "Wiper",
	},
	{
		ID:             "chain-namedpipe-inject",
		Name:           "Named pipe C2 with code injection",
		Severity:       "High",
		Score:          30,
		Tactic:         "Command and Control",
		Technique:      "Non-Application Layer Protocol (T1095)",
		Recommendation: "Hunt for named pipe creation events matching extracted pipe names in EDR telemetry.",
		Requires:       [][]string{{"CreateNamedPipe", "ConnectNamedPipe", "TransactNamedPipe"}, remoteWriteAPIs, remoteThreadAPIs},
	},
}

func DetectAPIChains(result *ScanResult) {
	present := make(map[string]bool)
	for _, fn := range result.Functions {
		present[fn.Name] = true
	}
	if result.PE != nil {
		for _, imported := range result.PE.Imports {
			if strings.HasPrefix(strings.ToLower(imported), "getasynckeystate") {
				present["GetAsyncKeyState"] = true
			}
		}
	}
	categories := make(map[string]bool)
	for _, f := range result.Findings {
		if f.Score > 0 {
			categories[f.Category] = true
		}
	}
	if categories["Credential Access"] {
		present["(credential access)"] = true
	}

	for _, chain := range apiChains {
		if chain.RequiresFinding != "" && !categories[chain.RequiresFinding] {
			continue
		}
		matched, ok := chain.match(present)
		if !ok {
			continue
		}
		if chain.RequiresFinding != "" {
			matched = append(matched, "("+strings.ToLower(chain.RequiresFinding)+" finding)")
		}
		AddFindingDetailed(result, chain.Severity, "Chain", chain.Name, "behavioral API chain: "+strings.Join(matched, " + "), chain.Score, 0, chain.Tactic, chain.Technique, chain.Recommendation)
	}
}

// match returns the first present member of each group, which becomes the
// finding's evidence.
func (c APIChain) match(present map[string]bool) ([]string, bool) {
	matched := make([]string, 0, len(c.Requires))
	for _, group := range c.Requires {
		found := ""
		for _, name := range group {
			if present[name] {
				found = name
				break
			}
		}
		if found == "" {
			return nil, false
		}
		matched = append(matched, found)
	}
	return matched, true
}
