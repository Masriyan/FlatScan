package main

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var (
	shellFetchRe    = regexp.MustCompile(`(?m)(?:^|[\s;&|(/])(?:wget|curl|tftp|ftpget|lwp-download)\s`)
	shellRawIPURLRe = regexp.MustCompile(`(?m)(?:https?|ftp|tftp)://(\d{1,3}(?:\.\d{1,3}){3})\b|^\s*\w*(?:host|ip|serv|addr|url|c2|cnc)\w*=["']?(\d{1,3}(?:\.\d{1,3}){3})\b|(?:tftp|ftpget)\s[^\n;|]{0,60}?(\d{1,3}(?:\.\d{1,3}){3})\b`)
	shellChmodRe    = regexp.MustCompile(`chmod\s+(?:-r\s+)?(?:\+x|a\+x|u\+x|[0-7]?7[0-7]{2})\b`)
	shellRunLocalRe = regexp.MustCompile(`(?m)(?:^|[;&|\s])(?:\./[\w.$*{}-]+|/(?:tmp|var/tmp|var/run|dev/shm)/[\w.$/{}-]+|(?:ba|da|a)?sh\s+[\w./$-]+\.sh|["']?\$\{?\w+\}?/[\w.${}-]+["']?\s*(?:&|\d?>|$)|["']?\$\{?(?:bin|n|f|name|file|out|tmp)\w*\}?["']?\s*(?:&|$))`)
	shellPipeRunRe  = regexp.MustCompile(`(?:wget|curl)[^\n|;]{0,300}\|\s*(?:sudo\s+)?(?:ba|da|a|z)?sh\b`)
	writableDirRe   = regexp.MustCompile(`cd\s+/(?:tmp|var/run|var/tmp|mnt|dev/shm|run)\b[^\n;]{0,40}\|\|\s*cd\s+/|/tmp\s+/(?:var/run|var/tmp|dev/shm|mnt)\s+/`)
	shellArchRe     = regexp.MustCompile(`(?:^|[^a-z0-9])(mips|mipsel|mpsl|armv?[4-7]l?|arm64|aarch64|sh4|ppc|powerpc|m68k|spc|sparc|i[56]86|x86|x86_64|arc|riscv64)(?:$|[^a-z0-9])`)
	shellSelfDelRe  = regexp.MustCompile(`rm\s+(?:-r?f\s+)?(?:--\s+)?["']?\$0|history\s+-c|unset\s+histfile|histfile=/dev/null`)
)

const maxDropperText = 1 << 20

var octalEscapeRe = regexp.MustCompile(`(?:\\0?[0-3][0-7]{2}){40,}`)

// decodeOctalEscapes returns the text of long runs of \0043-style escapes that
// a script passes to printf or echo -e, or "" when there are none.
func decodeOctalEscapes(text string) string {
	if strings.Count(text, `\0`)+strings.Count(text, `\1`) < 40 {
		return ""
	}
	var out strings.Builder
	for _, run := range octalEscapeRe.FindAllString(text, 20) {
		for _, code := range strings.Split(run, `\`)[1:] {
			if n, err := strconv.ParseUint(code, 8, 8); err == nil {
				out.WriteByte(byte(n))
			}
		}
	}
	return strings.ToLower(out.String())
}

// detectShellDropper recognizes the download, mark executable, run sequence of
// Linux and IoT malware. Installers use the same three steps, so the score
// depends on what surrounds them: a bare IP address, a hunt for any writable
// directory, or one payload per CPU architecture.
func detectShellDropper(result *ScanResult, lower, source string) {
	// Droppers are short. The limit also keeps these expressions off large logs.
	lower = lower[:min(len(lower), maxDropperText)]
	if hidden := decodeOctalEscapes(lower); hidden != "" {
		AddFindingDetailed(result, "High", "Obfuscation", "Shell script body hidden in octal escapes",
			fmt.Sprintf("%d characters are written as octal codes in %s: %s", len(hidden), source, previewString(hidden, 160)), 34, 0,
			"Defense Evasion", "Obfuscated Files or Information (T1027.010)",
			"The decoded text is the real script. FlatScan has already searched it for indicators.")
		MergeIOCSet(&result.IOCs, ExtractIOCs(hidden))
		lower += "\n" + hidden
	}
	if !hasAny(lower, "wget", "curl", "tftp", "ftpget", "lwp-download") || !shellFetchRe.MatchString(lower) {
		return
	}
	pipe := shellPipeRunRe.MatchString(lower)
	runs := shellChmodRe.MatchString(lower) && shellRunLocalRe.MatchString(lower)
	if !pipe && !runs {
		return
	}
	var signs []string
	// Loopback, private and documentation addresses are what test and
	// administration scripts use.
	rawIP := slices.ContainsFunc(shellRawIPURLRe.FindAllStringSubmatch(lower, 50), func(m []string) bool {
		ip := normalizeIPv4(m[1] + m[2] + m[3])
		return ip != "" && !isVersionLikeIPv4(ip) && actionableIOCCategory(classifyIOCValue("ipv4", ip).Category)
	})
	if rawIP {
		signs = append(signs, "payload host is a bare IP address")
	}
	if writableDirRe.MatchString(lower) {
		signs = append(signs, "tries one writable directory after another")
	}
	var arches []string
	for _, m := range shellArchRe.FindAllStringSubmatch(lower, 400) {
		if !slices.Contains(arches, m[1]) {
			arches = append(arches, m[1])
		}
	}
	// Installers map uname output to one download; droppers also name the
	// router and set-top-box CPUs that no desktop software ships for.
	embedded := slices.ContainsFunc(arches, func(a string) bool {
		return slices.Contains([]string{"mpsl", "sh4", "m68k", "spc", "arc", "armv4l", "arm4", "arm5"}, a)
	})
	if len(arches) >= 4 && embedded {
		signs = append(signs, fmt.Sprintf("names %d CPU architectures, including embedded ones", len(arches)))
	}
	if hasAny(lower, "busybox wget", "busybox tftp", "busybox curl", "tftp -g", "tftp -r", "ftpget") {
		signs = append(signs, "falls back to BusyBox or TFTP download")
	}
	if shellSelfDelRe.MatchString(lower) {
		signs = append(signs, "removes itself or the shell history")
	}
	if len(signs) >= 2 && hasAny(lower, "killall -9", "pkill -9", "kill -9") { // service scripts kill their own processes
		signs = append(signs, "kills competing processes")
	}
	if len(signs) == 0 {
		return
	}
	severity, score := "Medium", 14
	switch {
	case len(signs) >= 3:
		severity, score = "High", 58
	case len(signs) == 2:
		severity, score = "High", 36
	case rawIP:
		score = 22
	}
	AddCorrelatedFinding(result, severity, "Execution", "Shell dropper downloads and runs a payload",
		"in "+source+": "+strings.Join(signs, "; "), score, 0,
		"Command and Control", "Ingress Tool Transfer (T1105)",
		"Fetch the listed payloads in an isolated lab, block the host, and check /tmp, /var/run and /dev/shm on affected devices.",
		len(signs)+1, clampInt(45+len(signs)*12, 0, 94))
}
