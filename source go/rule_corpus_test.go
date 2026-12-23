package main

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestBundledRuleFalsePositives(t *testing.T) {
	cfg := Config{RulePaths: filepath.Join("..", "rules"), PluginPaths: filepath.Join("..", "plugins")}
	var ids []string
	counts := map[string]int{}
	for _, path := range []string{cfg.RulePaths, cfg.PluginPaths} {
		pack, warnings, err := loadRulePackPath(path)
		if err != nil || len(warnings) != 0 || len(pack.Rules) == 0 {
			t.Fatalf("load %s: %d rules, warnings %v, error %v", path, len(pack.Rules), warnings, err)
		}
		for _, rule := range pack.Rules {
			if _, exists := counts[rule.ID]; exists || rule.ID == "" {
				t.Fatalf("missing or duplicate rule ID %q", rule.ID)
			}
			ids = append(ids, rule.ID)
			counts[rule.ID] = 0
		}
	}

	// Inert, synthetic rule-engine inputs; labels describe why the strings
	// occur in benign material. Known hits are a baseline, not desired behavior.
	corpus := []struct {
		name, fileType, text string
		knownFPs             []string
	}{
		{"meeting-notes", "ASCII text", "The quarterly budget meeting starts on Thursday.", nil},
		{"support-runbook", "ASCII text", "Record the hostname and attach tasklist and netstat output to the support ticket.", []string{"recon.system.info", "recon.process.enum", "recon.network.enum"}},
		{"certificate-inventory", "ASCII text", "The public CA certificate is stored as root-ca.pem.", []string{"cred.ssh.keys", "net.exfil.ftp"}},
		{"backup-documentation", "ASCII text", "Backups help recover your files after a failed disk replacement.", []string{"starter.ransomware.note"}},
		{"transfer-settings", "ASCII text", "Legacy read-only mirror: ftp://mirror.example.test/pub", []string{"net.exfil.ftp"}},
		{"browser-near-miss", "ASCII text", "Browser settings refer to Local State and Cookies.", nil},
		{"android-help-view", "DEX bytecode", "setJavaScriptEnabled PathClassLoader", []string{"plugin.android.webview", "plugin.android.dynamic-code"}},
		{"android-api-reference", "ASCII text", "setJavaScriptEnabled PathClassLoader", nil},
	}
	for _, tc := range corpus {
		t.Run(tc.name, func(t *testing.T) {
			result := &ScanResult{FileType: tc.fileType}
			defer releaseFindingIndex(result)
			ApplyRulePacksWithCorpus(result, nil, cfg, func(string, ...any) {}, strings.ToLower(tc.text))
			want := map[string]bool{}
			for _, id := range tc.knownFPs {
				want[id] = true
			}
			seen := map[string]bool{}
			for _, match := range result.RuleMatches {
				id := match.RuleID
				if seen[id] {
					continue // count files, not match records
				}
				seen[id] = true
				counts[id]++
				if !want[id] {
					t.Errorf("new false positive: %s (%v)", id, match.Evidence)
				}
			}
			for _, id := range tc.knownFPs {
				if !seen[id] {
					t.Errorf("baseline hit %s disappeared; verify the improvement and update this fixture", id)
				}
			}
		})
	}
	for _, id := range ids {
		t.Logf("%s: %d/%d benign samples matched (%.1f%%)", id, counts[id], len(corpus), 100*float64(counts[id])/float64(len(corpus)))
	}
}

func TestDuplicateEvidenceRiskAccounting(t *testing.T) {
	result := &ScanResult{}
	defer releaseFindingIndex(result)
	for _, title := range []string{"Detector A", "Detector A", "Detector B"} {
		AddFindingDetailed(result, "Low", "Audit", title, "same evidence", 6, 0, "", "", "")
	}
	FinalizeRisk(result)
	if len(result.Findings) != 2 || result.RiskScore != 12 || result.ScoreBreakdown["Audit"] != 12 {
		t.Fatalf("got %d findings, score %d, breakdown %v; want 2 findings and 12 points", len(result.Findings), result.RiskScore, result.ScoreBreakdown)
	}
}
