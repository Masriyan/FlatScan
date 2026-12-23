package main

import (
	"regexp"
	"strings"
)

// Malware config extractor framework (improvementprompt-v3 Task 6).
//
// config_extract.go handles generic crypto/encoding artifacts. This recovers the
// structured operator-config primitives analysts pivot on — C2, mutex, bot
// token, webhook, wallet, campaign/build IDs, version — from the corpus and the
// already-extracted IOCs, keyed to the detected family when one is identified.
// It is regex/marker-driven (not family-binary-specific), so it works without a
// per-family sample to test against while still producing a clean config view.

var (
	telegramBotRe = regexp.MustCompile(`(?i)bot\d{8,10}:[A-Za-z0-9_-]{30,40}`)
	campaignRe    = regexp.MustCompile(`(?i)(?:campaign|build|botnet|group)[_\- ]?(?:id|name|tag)?\s*[:=]\s*["']?([A-Za-z0-9._\-]{2,40})`)
	versionRe     = regexp.MustCompile(`(?i)\b(?:version|ver|build)\s*[:=]\s*["']?(v?\d+(?:\.\d+){1,3})`)
)

// ExtractMalwareConfig builds the structured config view. It runs after family
// classification and IOC extraction so it can attach the family label and reuse
// the triaged IOCs.
// text must keep its original case (see configSourceText).
func ExtractMalwareConfig(result *ScanResult, text string) {
	if result == nil {
		return
	}
	cfg := &MalwareConfig{}

	// Family label from the top named hypothesis, if any.
	for _, fm := range result.FamilyMatches {
		if fm.Category == "stealer" || fm.Category == "rat" {
			cfg.Family = fm.Family
			break
		}
	}

	// Network indicators that are specific to the sample.
	urls, domains := detectionNetworkValues(result.IOCs)
	endpoints := append(append([]string{}, urls...), domains...)
	for _, ip := range result.IOCs.IPv4 {
		if actionableIOCCategory(classifyIOCValue("ipv4", ip).Category) {
			endpoints = append(endpoints, ip)
		}
	}
	endpoints = limitStrings(uniqueSorted(endpoints), 25)
	// Almost every program contains an address of some kind, so an endpoint is
	// called C2 only when something else says the file is malicious.
	corroborated := hasC2Corroboration(result)
	if corroborated {
		cfg.C2 = endpoints
	} else {
		cfg.NetworkObservables = endpoints
	}

	cfg.Mutexes = result.IOCs.Mutexes
	cfg.Wallets = result.IOCs.CryptoWallets

	// Webhooks (Discord/Telegram) from the URL set.
	for _, u := range result.IOCs.URLs {
		lu := strings.ToLower(u)
		if strings.Contains(lu, "/api/webhooks") || strings.Contains(lu, "api.telegram.org/bot") {
			cfg.Webhooks = append(cfg.Webhooks, u)
		}
	}
	cfg.Webhooks = uniqueSorted(cfg.Webhooks)

	// Telegram bot tokens, campaign/build IDs, version — from the corpus.
	cfg.BotTokens = uniqueSorted(telegramBotRe.FindAllString(text, 8))
	cfg.CampaignID = uniqueSorted(firstSubmatches(campaignRe, text, 8))
	versions := firstSubmatches(versionRe, text, 6)
	cfg.Version = uniqueSorted(versions)

	if malwareConfigEmpty(cfg) {
		return
	}
	result.MalwareConfig = cfg

	// A recovered operator config is strong, actionable intelligence.
	count := len(cfg.C2) + len(cfg.Mutexes) + len(cfg.BotTokens) + len(cfg.Webhooks) + len(cfg.Wallets) + len(cfg.CampaignID)
	if count == 0 || !corroborated && len(cfg.BotTokens)+len(cfg.Webhooks) == 0 {
		return
	}
	conf := clampInt(50+count*5, 0, 92)
	label := "extracted operator configuration"
	if cfg.Family != "" {
		label = cfg.Family + " configuration extracted"
	}
	// Informational (score 0): the recovered fields are already counted as IOCs
	// elsewhere, so this re-presentation must not inflate the risk score. It
	// gives analysts a consolidated, pivotable config view, not new evidence.
	AddCorrelatedFinding(result, "Info", "Configuration",
		"Malware configuration recovered",
		label+": "+malwareConfigSummary(cfg),
		0, 0,
		"Command and Control", "Application Layer Protocol (T1071)",
		"Block the recovered C2/webhook indicators and pivot threat-intel on the campaign/build IDs and mutexes.",
		count, conf)
}

// configSourceText joins the strings that can carry bot tokens, campaign IDs or
// versions, keeping their original case. The shared corpus is lowercased, and
// these values are case-sensitive: a lowercased Telegram token or campaign ID
// matches nothing when it is searched for.
func configSourceText(extracted []ExtractedString, decoded []DecodedArtifact) string {
	var b strings.Builder
	add := func(value string) {
		if len(value) > 1<<16 || b.Len()+len(value) >= 8<<20 {
			return
		}
		if hasAny(strings.ToLower(value), "bot", "campaign", "build", "group", "ver") {
			b.WriteString(value)
			b.WriteByte('\n')
		}
	}
	for _, item := range extracted {
		add(item.Value)
	}
	for _, item := range decoded {
		add(item.Preview)
	}
	return b.String()
}

func firstSubmatches(re *regexp.Regexp, corpus string, limit int) []string {
	var out []string
	for _, m := range re.FindAllStringSubmatch(corpus, limit*2) {
		if len(m) > 1 && strings.TrimSpace(m[1]) != "" {
			out = append(out, m[1])
		}
		if len(out) >= limit {
			break
		}
	}
	return out
}

// hasC2Corroboration reports whether anything besides the endpoint itself
// supports calling it command-and-control: a strong family hypothesis or a
// high-severity finding that is not itself derived from the endpoint list.
func hasC2Corroboration(result *ScanResult) bool {
	for _, fm := range result.FamilyMatches {
		if fm.Score >= 70 || fm.Score >= 60 && len(fm.Evidence) >= 2 {
			return true
		}
	}
	for _, f := range result.Findings {
		if f.Score >= 20 && severityRank(f.Severity) >= severityRank("High") && f.Category != "Packing" {
			return true
		}
	}
	return false
}

func malwareConfigEmpty(c *MalwareConfig) bool {
	return len(c.C2) == 0 && len(c.NetworkObservables) == 0 && len(c.Mutexes) == 0 && len(c.BotTokens) == 0 &&
		len(c.Webhooks) == 0 && len(c.Wallets) == 0 && len(c.CampaignID) == 0 &&
		len(c.BuildID) == 0 && len(c.Version) == 0
}

func malwareConfigSummary(c *MalwareConfig) string {
	var parts []string
	if len(c.C2) > 0 {
		parts = append(parts, itoa(len(c.C2))+" C2")
	}
	if len(c.Webhooks) > 0 {
		parts = append(parts, itoa(len(c.Webhooks))+" webhook")
	}
	if len(c.BotTokens) > 0 {
		parts = append(parts, itoa(len(c.BotTokens))+" bot-token")
	}
	if len(c.Mutexes) > 0 {
		parts = append(parts, itoa(len(c.Mutexes))+" mutex")
	}
	if len(c.Wallets) > 0 {
		parts = append(parts, itoa(len(c.Wallets))+" wallet")
	}
	if len(c.CampaignID) > 0 {
		parts = append(parts, itoa(len(c.CampaignID))+" campaign-id")
	}
	return strings.Join(parts, ", ")
}

func itoa(n int) string { return int64ToString(int64(n)) }
