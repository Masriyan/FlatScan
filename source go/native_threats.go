package main

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Detections for current Linux, IoT and macOS malware: small network loaders,
// DDoS bots and cross-platform implants. Each one needs several independent
// indicators, because any single word below also appears in legitimate software.

// kernelThreadNameRe matches a name that belongs to kernel threads. Kernel
// threads have no executable, so a program that carries one is naming itself
// (or a child) after it. A trailing CPU:worker pair or a complete known name is
// required; "[kworker/%s]" in a process viewer does not match.
var kernelThreadNameRe = regexp.MustCompile(`\[(?:kworker/u?\d+:\d+[a-z]?|ksoftirqd/\d+|kthreadd|migration/\d+|rcu_sched|watchdog/\d+|kswapd0|kdevtmpfs)\]`)

type indicatorGroup struct {
	Label  string
	Tokens []string
}

var ddosIndicators = []indicatorGroup{
	{"flood command names", []string{"udpflood", "udp_flood", "synflood", "syn_flood", "ackflood", "ack_flood", "tcpflood", "tcp_flood", "httpflood", "http_flood", "http-flood", "[flood]", "flood_udp", "flood_tcp", "attack_udp", "attack_tcp", "attack_method", "attack_gre", "udpbypass", "tcpbypass", "udpplain", "stdhex", "greip", "greeth"}},
	{"game-server query amplification", []string{"tsource engine query"}},
	{"Cloudflare challenge bypass", []string{"/cdn-cgi/l/chk_captcha", "cf_clearance", "__cfduid"}},
	{"slow-HTTP attack", []string{"slowloris", "rudy attack", "http-slow"}},
	{"bot-killer list", []string{"botkill", "killer_init", "/proc/%d/exe", "/proc/%s/exe", "killing pid"}},
	{"IoT device credentials", []string{"xc3511", "vizxv", "7ujmko0admin", "7ujmko0vizxv", "juantech", "hi3518", "dreambox", "tsgoingon", "zlxx."}},
	{"IoT exploit request", []string{"/gponform/diag_form", "/hnap1", "/ctrlt/deviceupgrade", "/setup.cgi?next_file=netgear", "/picsdesc.xml", "/boaform/admin", "/goform/set_limitclient_cfg", "${jndi:", "/cgi-bin/;", "/tmunblock.cgi", "/shell?cd+/tmp"}},
	{"dropper command", []string{"busybox wget", "busybox tftp", "/bin/busybox chmod", "tftp -g -l", "tftp -r", "chmod 777 *", "wget http://"}},
}

var implantTerms = []indicatorGroup{
	{"implant or beacon naming", []string{"beacon-implant", "beacon_implant", "implant-core", "redeploy latest listener", "implant missing", "http-beacon", "beacon interval", "beacon_interval", "sleep_jitter", "bad beacon url", "register_implant"}},
	{"remote shell session", []string{"interactive session not found", "empty shell command", "reverse shell", "reverse_shell", "shell session", "remote shell"}},
	{"SOCKS tunnel control", []string{"start socks5 proxy", "stop socks5 proxy", "socks5 server started", "reverse socks", "too many concurrent tunnel sessions"}},
	{"screen capture", []string{"screenshot jpeg", "take screenshot", "/screenshot/mod.rs", "screenshot failed", "capture_screen"}},
	{"operator file transfer", []string{"empty download path", "upload: malformed payload", "exfiltrat", "download resumed:"}},
	{"process injection or in-memory loading", []string{"execute-assembly", "inline-execute", "inject shellcode", "process_inject", "reflective load"}},
}

func matchIndicatorGroups(corpus string, groups []indicatorGroup) []string {
	var hits []string
	for _, group := range groups {
		for _, token := range group.Tokens {
			if strings.Contains(corpus, token) {
				hits = append(hits, group.Label+" ("+token+")")
				break
			}
		}
	}
	return hits
}

// DetectNativeThreats looks for loader, bot and implant behavior in
// executables. corpus is the shared lowercased string corpus.
func DetectNativeThreats(result *ScanResult, corpus string) {
	if result == nil {
		return
	}
	unix := result.FileType == "ELF binary" || result.FileType == "Mach-O binary"
	if !unix && result.FileType != "PE executable" {
		return
	}

	if unix {
		fileless := hasAnyWord(corpus, "memfd_create", "fexecve")
		execs := fileless || hasAnyWord(corpus, "execve", "execvp", "_execvp", "_execve", "execv", "_execv", "execl", "mprotect")
		connects := hasAnyWord(corpus, "connect", "_connect")
		name := kernelThreadNameRe.FindString(corpus)
		if name != "" && (connects || execs) {
			AddFindingDetailed(result, "High", "Evasion", "Process disguised as a kernel thread",
				fmt.Sprintf("carries the kernel thread name %s next to network or process-execution calls", name), 32, 0,
				"Defense Evasion", "Masquerading: Break Process Trees / Process Name (T1036)",
				"On the host, compare /proc/<pid>/exe for processes with this name: a real kernel thread has none.")
		}
		var remote string
		for _, ip := range result.IOCs.IPv4 {
			if actionableIOCCategory(classifyIOCValue("ipv4", ip).Category) {
				remote = ip
				break
			}
		}
		if connects && execs && remote != "" && result.Size < 128<<10 && (fileless || name != "") {
			AddFindingDetailed(result, "High", "Execution", "Small network loader with fileless execution",
				fmt.Sprintf("%d-byte program connects to %s and can run a downloaded program without a normal file on disk", result.Size, remote), 30, 0,
				"Defense Evasion", "Reflective Code Loading (T1620)",
				"Treat the address as a staging server. The second stage exists only in memory: collect it from /proc/<pid>/exe or a memory image.")
		}
	}

	if result.FileType == "ELF binary" && result.Size < 4096 && (result.ELF == nil || len(result.ELF.Imports) == 0) && !strings.Contains(corpus, ".so") {
		AddFindingDetailed(result, "High", "Execution", "Tiny static ELF stub",
			fmt.Sprintf("complete program in %d bytes with no libraries or imports; compilers do not produce this", result.Size), 32, 0,
			"Execution", "Command and Scripting Interpreter: Unix Shell (T1059.004)",
			"Disassemble the entry point: files of this size are hand-made shellcode loaders or downloaders.")
	}
	if result.FileType == "PE executable" && strings.Contains(corpus, "impersonatenamedpipeclient") &&
		hasAny(corpus, "createprocesswithtoken", "createprocessasuser") && hasAny(corpus, "pipe\\spoolss", "rpcremotefindfirstprinterchangenotification", "seimpersonateprivilege") &&
		hasAny(corpus, "\\pipe\\%", "spool", "efsrpc") {
		AddFindingDetailed(result, "High", "Privilege escalation", "Named-pipe token impersonation tool",
			"impersonates a client of its own pipe, abuses the print spooler or a similar service, and starts a process with the stolen token", 36, 0,
			"Privilege Escalation", "Access Token Manipulation: Token Impersonation/Theft (T1134.001)",
			"This is the PrintSpoofer/Potato technique. Look for service accounts that spawn SYSTEM processes.")
	}

	exploits := matchIndicatorGroups(corpus, ddosIndicators[slices.IndexFunc(ddosIndicators, func(g indicatorGroup) bool { return g.Label == "IoT exploit request" }):][:1])
	if hits := matchIndicatorGroups(corpus, ddosIndicators); len(hits) == 1 && len(exploits) == 1 && unix {
		AddFindingDetailed(result, "High", "Botnet", "Router or IoT exploit request in a program",
			exploits[0], 30, 0, "Initial Access", "Exploit Public-Facing Application (T1190)",
			"The program attacks other devices. Block its outbound scanning and patch the targeted router model.")
	} else if len(hits) >= 2 {
		score := 26
		if len(hits) >= 3 {
			score = 40
		}
		AddCorrelatedFinding(result, "High", "Botnet", "DDoS or IoT bot indicators",
			strings.Join(hits, "; "), score, 0, "Impact", "Network Denial of Service (T1498)",
			"Block the control servers, and rotate default credentials on exposed devices.", len(hits), clampInt(45+len(hits)*12, 0, 92))
	}
	if hits := matchIndicatorGroups(corpus, implantTerms); len(hits) >= 3 {
		AddCorrelatedFinding(result, "High", "Remote access", "Command-and-control implant features",
			strings.Join(hits, "; "), 40, 0, "Command and Control", "Remote Access Tools (T1219)",
			"Extract the beacon address and session key, then hunt for the same build on other platforms: these implants ship for several operating systems.", len(hits), clampInt(45+len(hits)*12, 0, 92))
	}
}
