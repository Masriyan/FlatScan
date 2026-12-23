package main

// Score groups.
//
// Several detectors look at the same evidence from different angles: the
// signature stage, the correlation clusters, the capability rules and the API
// chains can all fire on one WriteProcessMemory/CreateRemoteThread pair. Each
// finding is useful to read, but adding their scores counts one observation
// several times. Findings in the same group therefore share one contribution to
// the risk score: the highest. The others stay in the report, marked with the
// group they belong to and ScoreSuperseded, so the arithmetic can be checked.

var findingScoreGroups = map[string]string{ //nolint:gosec // G101: finding titles, not credentials
	"Process injection API chain":                "process-injection",
	"Capability: Process injection":              "process-injection",
	"Classic DLL injection chain":                "process-injection",
	"Process hollowing chain":                    "process-injection",
	"Process hollowing API chain":                "process-injection",
	"Named pipe C2 with code injection":          "process-injection",
	"Browser credential theft":                   "browser-credentials",
	"Capability: Browser credential theft":       "browser-credentials",
	"Chromium credential decryption workflow":    "browser-credentials",
	"Security tooling bypass indicator":          "impair-defenses",
	"Capability: Disable security tooling":       "impair-defenses",
	"Microsoft Defender tampering":               "impair-defenses",
	"AMSI/ETW bypass indicator":                  "impair-defenses",
	"Keylogging + collection":                    "keylogging",
	"Keylogger with exfiltration":                "keylogging",
	"Windows persistence indicator":              "windows-persistence",
	"Capability: Scheduled-task persistence":     "windows-persistence",
	"Scheduled task creation":                    "windows-persistence",
	"Registry Run-key persistence":               "windows-persistence",
	"Persistence with evasion":                   "windows-persistence",
	"Downloader behavior indicators":             "downloader",
	"Remote download-and-execute cradle":         "downloader",
	"Remote file download":                       "downloader",
	"Shadow copy / recovery deletion":            "recovery-inhibition",
	"Ransomware: encrypt + inhibit recovery":     "recovery-inhibition",
	"Sandbox or analyst tool awareness":          "vm-awareness",
	"Explicit VM fingerprinting registry checks": "vm-awareness",
	"Very high file entropy":                     "high-entropy",
	"High file entropy":                          "high-entropy",
	"Multiple high-entropy regions":              "high-entropy",
	"Large high-entropy blob detected":           "high-entropy",
	"High-entropy PE section":                    "high-entropy",
	"High-entropy .NET resource section":         "high-entropy",
	"High-entropy ELF code section":              "high-entropy",
	"Known packer or protector marker":           "packer-identity",
	"Suspicious PE section name":                 "packer-identity",
	"UPX packer detected":                        "packer-identity",
	"Themida/WinLicense protector detected":      "packer-identity",
	"VMProtect protector detected":               "packer-identity",
	"MPRESS packer detected":                     "packer-identity",
	"ASPack packer detected":                     "packer-identity",
	"Enigma Protector detected":                  "packer-identity",
	"PELock protector detected":                  "packer-identity",
	"XOR-encoded executable embedded":            "encoded-payload",
	"Obfuscated executable payload resolved":     "encoded-payload",
}

// assignScoreGroups marks each grouped finding and records which one carries
// the group's contribution. Findings must already be in their final order, so
// that ties resolve deterministically to the first.
func assignScoreGroups(findings []Finding) {
	best := map[string]int{}
	for i := range findings {
		group := findingScoreGroups[findings[i].Title]
		findings[i].ScoreGroup = group
		findings[i].ScoreSuperseded = false
		if group == "" {
			continue
		}
		if j, ok := best[group]; !ok || findings[i].Score > findings[j].Score {
			best[group] = i
		}
	}
	for i := range findings {
		if group := findings[i].ScoreGroup; group != "" && best[group] != i && findings[i].Score > 0 {
			findings[i].ScoreSuperseded = true
		}
	}
}
