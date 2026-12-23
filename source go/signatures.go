package main

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// A real onion-service name: 16 (v2) or 56 (v3) base32 characters.
var onionServiceRe = regexp.MustCompile(`\b(?:[a-z2-7]{16}|[a-z2-7]{56})\.onion\b`)

var encodedCommandRe = regexp.MustCompile(`[ \t][-/]e(?:c|nc|ncodedcommand)?[ \t]+["']?[a-z0-9+/]{20,}`)

type apiPattern struct {
	Needle   string
	Name     string
	Family   string
	Severity string
}

var apiPatterns = []apiPattern{
	// Memory / injection
	{"virtualalloc", "VirtualAlloc", "memory allocation", "Medium"},
	{"virtualallocex", "VirtualAllocEx", "process injection", "High"},
	{"writeprocessmemory", "WriteProcessMemory", "process injection", "High"},
	{"createremotethread", "CreateRemoteThread", "process injection", "High"},
	{"ntcreatethreadex", "NtCreateThreadEx", "process injection", "High"},
	{"queueuserapc", "QueueUserAPC", "process injection", "Medium"},
	{"setwindowshookex", "SetWindowsHookEx", "process injection", "Medium"},
	{"openprocess", "OpenProcess", "process access", "Medium"},
	{"readprocessmemory", "ReadProcessMemory", "process access", "Medium"},
	// NT-level injection APIs
	{"zwmapviewofsection", "ZwMapViewOfSection", "process injection", "High"},
	{"ntallocatevirtualmemory", "NtAllocateVirtualMemory", "process injection", "High"},
	{"ntwritevirtualmemory", "NtWriteVirtualMemory", "process injection", "High"},
	{"setthreadcontext", "SetThreadContext", "process injection", "High"},
	{"getthreadcontext", "GetThreadContext", "process access", "Medium"},
	{"resumethread", "ResumeThread", "process injection", "Medium"},
	{"rtlcreateuserthread", "RtlCreateUserThread", "process injection", "High"},
	// Anti-analysis / evasion
	{"ntqueryinformationprocess", "NtQueryInformationProcess", "anti-analysis", "Medium"},
	{"isdebuggerpresent", "IsDebuggerPresent", "anti-debugging", "Medium"},
	{"checkremotedebuggerpresent", "CheckRemoteDebuggerPresent", "anti-debugging", "Medium"},
	{"gettickcount64", "GetTickCount64", "timing evasion", "Medium"},
	{"queryperformancecounter", "QueryPerformanceCounter", "timing evasion", "Medium"},
	{"getvolumeinformation", "GetVolumeInformation", "sandbox fingerprinting", "Medium"},
	{"ntquerysysteminformation", "NtQuerySystemInformation", "sandbox detection", "Medium"},
	// Dynamic loading
	{"loadlibrary", "LoadLibrary", "dynamic loading", "Low"},
	{"getprocaddress", "GetProcAddress", "dynamic loading", "Low"},
	{"dlopen", "dlopen", "dynamic loading", "Low"},
	{"dlsym", "dlsym", "dynamic loading", "Low"},
	// Downloader / network
	{"urldownloadtofile", "URLDownloadToFile", "downloader", "High"},
	{"internetopen", "InternetOpen", "network", "Medium"},
	{"internetreadfile", "InternetReadFile", "network", "Medium"},
	{"winhttpopen", "WinHttpOpen", "network", "Medium"},
	{"winhttpreaddata", "WinHttpReadData", "network", "Medium"},
	{"wsastartup", "WSAStartup", "network", "Low"},
	// Named pipe C2
	{"createnamedpipe", "CreateNamedPipe", "named pipe C2", "Medium"},
	{"connectnamedpipe", "ConnectNamedPipe", "named pipe C2", "Medium"},
	{"transactnamedpipe", "TransactNamedPipe", "named pipe C2", "Medium"},
	// Lateral movement recon
	{"netshareenum", "NetShareEnum", "lateral movement recon", "Medium"},
	{"netgroupgetusers", "NetGroupGetUsers", "lateral movement recon", "Medium"},
	// Cryptography
	{"cryptdecrypt", "CryptDecrypt", "cryptography", "Medium"},
	{"cryptencrypt", "CryptEncrypt", "cryptography", "Medium"},
	{"bcryptdecrypt", "BCryptDecrypt", "cryptography", "Medium"},
	{"bcryptgeneratesymmetrickey", "BCryptGenerateSymmetricKey", "cryptography", "Medium"},
	{"bcryptimportkeypair", "BCryptImportKeyPair", "cryptography", "Medium"},
	{"crypthashdata", "CryptHashData", "cryptography", "Low"},
	{"cryptderivekey", "CryptDeriveKey", "cryptography", "Medium"},
	// Persistence / execution
	{"createservice", "CreateService", "persistence", "High"},
	{"regsetvalue", "RegSetValue", "persistence", "Medium"},
	{"shellexecute", "ShellExecute", "execution", "Medium"},
	{"createprocess", "CreateProcess", "execution", "Medium"},
	// Linux
	{"ptrace", "ptrace", "linux anti-debug/process access", "Medium"},
	{"mprotect", "mprotect", "linux memory permission", "Medium"},
	{"execve", "execve", "execution", "Medium"},
	{"system(", "system", "execution", "Medium"},
}

func AnalyzePatterns(result *ScanResult, stringsFound []ExtractedString, cfg Config) {
	corpus := buildCorpus(stringsFound, result.DecodedArtifacts, defaultMaxCorpusBytes)
	AnalyzePatternsWithCorpus(result, stringsFound, cfg, corpus)
}

// AnalyzePatternsWithCorpus runs all signature/pattern matching using a
// pre-built corpus string. Use this when the corpus is shared across modules.
func AnalyzePatternsWithCorpus(result *ScanResult, stringsFound []ExtractedString, cfg Config, corpus string) {
	for _, api := range apiPatterns {
		if strings.Contains(corpus, api.Needle) {
			result.Functions = append(result.Functions, FunctionHit{
				Name:     api.Name,
				Family:   api.Family,
				Severity: api.Severity,
				Source:   "strings/imports",
			})
		}
	}

	if hasAll(corpus, "writeprocessmemory") && hasAny(corpus, "createremotethread", "ntcreatethreadex", "queueuserapc") && hasAny(corpus, "virtualallocex", "virtualalloc") {
		AddFinding(result, "High", "Behavior", "Process injection API chain", "memory allocation, process write, and remote execution APIs are present", 24, 0)
	}
	if hasAll(corpus, "loadlibrary", "getprocaddress") && hasAny(corpus, "virtualalloc", "virtualprotect", "ntprotectvirtualmemory") {
		// Every MSVC, Go and Rust runtime imports this combination, so it is
		// context for other findings rather than a signal of its own.
		AddFinding(result, "Low", "Behavior", "Dynamic API resolution with executable memory", "LoadLibrary/GetProcAddress and memory permission APIs are present", 3, 0)
	}
	if hasAny(corpus, "checkremotedebuggerpresent", "ntqueryinformationprocess", "ntsetinformationthread") {
		AddFinding(result, "Medium", "Evasion", "Anti-debugging reference", "remote-debugger or NT process-information debugger checks are present", 10, 0)
	} else if hasAny(corpus, "isdebuggerpresent", "outputdebugstring") {
		// The Visual C++ runtime imports both for its own crash handling.
		AddFinding(result, "Low", "Evasion", "Anti-debugging reference", "IsDebuggerPresent or OutputDebugString is referenced; the standard C runtime also imports these", 2, 0)
	}
	if hasAny(corpus, "vmware", "vboxservice", "virtualbox", "qemu", "xenservice", "wireshark", "procmon", "processhacker", "x64dbg", "ollydbg") {
		AddFindingDetailed(result, "Medium", "Evasion", "Sandbox or analyst tool awareness", "virtualization, debugger, or analyst tool strings are present", 11, 0, "Defense Evasion", "Virtualization/Sandbox Evasion (T1497)", "Run the sample in an isolated lab with VM artifact controls varied, and correlate with dynamic anti-analysis behavior.")
	}
	if hasAny(corpus, "ven_vmware", "vmware tools", "vbox_", "virtualbox") && hasAny(corpus, "hardware\\acpi", "currentcontrolset\\enum", "software\\vmware") {
		AddFindingDetailed(result, "High", "Evasion", "Explicit VM fingerprinting registry checks", "VMware or VirtualBox registry/device identifiers are embedded", 20, 0, "Defense Evasion", "Virtualization/Sandbox Evasion (T1497)", "Treat VM-check strings as an anti-analysis signal; repeat dynamic analysis with hardened sandbox artifacts.")
	}
	// Bare "amsi" is a substring of the Unicode script names "Siddham" +
	// "Sinhala"/"SignWriting" as Go and Rust lay them out, so it matched every
	// binary carrying those tables. EtwEventWrite alone is ordinary telemetry;
	// patching it also needs a way to make its code page writable.
	if hasAnyWord(corpus, "amsi") || hasAny(corpus, "amsiscanbuffer", "amsiinitfailed", "amsiutils", "amsicontext", "disableantispyware", "add-mppreference", "set-mppreference") ||
		hasAny(corpus, "etweventwrite") && hasAny(corpus, "virtualprotect", "ntprotectvirtualmemory") {
		AddFindingDetailed(result, "High", "Evasion", "Security tooling bypass indicator", "AMSI, ETW, or Microsoft Defender bypass strings are present", 20, 0, "Defense Evasion", "Impair Defenses (T1562)", "Review endpoint telemetry for security tool tampering around first execution time.")
	}
	if hasAny(corpus, "urldownloadtofile", "winhttpopen", "internetopen", "downloadstring", "webclient") && (len(result.IOCs.URLs) > 0 || len(result.IOCs.Domains) > 0 || len(result.IOCs.IPv4) > 0) {
		AddFindingDetailed(result, "High", "Network", "Downloader behavior indicators", "network download APIs and network IOCs are present", 22, 0, "Command and Control", "Application Layer Protocol (T1071)", "Block and hunt for extracted network indicators in proxy, DNS, and EDR telemetry.")
	}
	// "bot" goes through hasAnyWord, plus its distinctive compounds: as a bare
	// substring it matched "both"/"bottom" in ordinary binaries and fired this
	// finding on clean system utilities.
	//
	// "user-agent", "/api/", "telegram" and "bot" describe any HTTP client, so
	// two of them are required where one specific marker is enough.
	generic := 0
	for _, present := range []bool{
		hasAny(corpus, "user-agent"), hasAny(corpus, "/api/"), hasAnyWord(corpus, "telegram"), hasAnyWord(corpus, "bot"),
	} {
		if present {
			generic++
		}
	}
	if len(result.IOCs.URLs) > 0 && (generic >= 2 ||
		hasAny(corpus, "gate.php", "api.telegram.org/bot", "discord.com/api/webhooks", "botnet", "bot_id", "bot_token", "botid")) {
		AddFindingDetailed(result, "Medium", "Network", "Command-and-control style network strings", "URLs appear alongside bot, API, webhook, or user-agent strings", 12, 0, "Command and Control", "Web Service (T1102)", "Review HTTP telemetry for the listed URLs and any adjacent API/webhook traffic.")
	}
	if webhook := firstMatchingURL(result.IOCs.URLs, "discord.com/api/webhooks", "discordapp.com/api/webhooks"); webhook != "" {
		AddFindingDetailed(result, "High", "Exfiltration", "Discord webhook exfiltration endpoint", webhook, 28, 0, "Exfiltration", "Exfiltration Over Web Service (T1567)", "Revoke the webhook, preserve it as an IOC, and search proxy/EDR telemetry for POST traffic to the endpoint.")
	}
	if hasAny(corpus, "discordapp.com/api/v8/users/@me", "discord.com/api/v", "cdn.discordapp.com/avatars") && hasAny(corpus, "token", "authorization", "webhook", "avatar") {
		AddFindingDetailed(result, "High", "Credential Access", "Discord account/API access indicators", "Discord user API/avatar/webhook strings are embedded", 18, 0, "Credential Access", "Credentials from Web Browsers (T1555.003)", "Reset exposed Discord tokens and hunt for unauthorized API calls from affected hosts.")
	}
	if !isAndroidPackage(*result) && result.FileType != "ELF binary" && result.FileType != "Mach-O binary" && hasAny(corpus, "hkey_current_user\\software\\microsoft\\windows\\currentversion\\run", "hklm\\software\\microsoft\\windows\\currentversion\\run", "software\\microsoft\\windows\\currentversion\\run", "createservice", "schtasks", "\\startup\\") {
		AddFindingDetailed(result, "High", "Persistence", "Windows persistence indicator", "Run keys, service creation, scheduled task, or startup folder strings are present", 20, 0, "Persistence", "Registry Run Keys / Startup Folder (T1547.001)", "Inspect Run keys, services, scheduled tasks, and startup directories on systems where this file executed.")
	}
	if !isAndroidPackage(*result) && result.FileType != "PE executable" && hasAny(corpus, "/etc/cron", "crontab", "/etc/systemd/system", "authorized_keys", "ld_preload", "/etc/ld.so.preload", ".bashrc", "/.profile") {
		AddFinding(result, "Medium", "Persistence", "Linux persistence indicator", "cron, systemd, SSH, preload, or shell profile paths are present", 12, 0)
	}
	// "-enc" is matched with its base64 argument: on its own it is a substring
	// of "--encoding" and "content-encoding".
	if hasAny(corpus, "powershell") && (hasAny(corpus, "-encodedcommand", "frombase64string", "downloadstring", "invoke-expression", " iex ") ||
		encodedCommandRe.MatchString(corpus)) {
		AddFinding(result, "High", "Script", "Suspicious PowerShell execution", "PowerShell appears with encoded command or download/execution terms", 22, 0)
	}
	if hasAny(corpus, "wscript.shell", "activexobject", "mshta", "rundll32", "regsvr32", "javascript:eval", "fromcharcode", "unescape(") {
		AddFinding(result, "Medium", "Script", "Suspicious script execution or obfuscation", "script host, LOLBin, eval, or character-code obfuscation strings are present", 13, 0)
	}
	// A currency or onion-service name next to the word "encrypt" describes most
	// wallets, browsers and crypto libraries. Without a ransom-note phrase it
	// needs an actual ransom marker beside it.
	if hasAny(corpus, "your files have been encrypted", "decrypt your files", "recover your files") && hasAny(corpus, "encrypt", "decrypt", "ransom", ".locked", ".encrypted") ||
		// Payment infrastructure next to the Windows encryption API. WannaCry's
		// main binary carries only this: the note itself is in an encrypted archive.
		(strings.Contains(corpus, ".onion") && onionServiceRe.MatchString(corpus) || slices.ContainsFunc(result.IOCs.CryptoWallets, isBitcoinAddress)) && hasAny(corpus, "cryptencrypt", "cryptgenkey", "cryptimportkey", "bcryptencrypt") ||
		hasAny(corpus, "bitcoin", "monero", ".onion") && (hasAnyWord(corpus, "ransom", "ransomware") || hasAny(corpus, "your files", "decryption key", "decryptor")) {
		AddFinding(result, "High", "Ransomware", "Ransomware-style strings", "encryption, payment, recovery, or onion-service terms are present", 24, 0)
	}
	// Cryptocurrency wallet-file targeting is a distinct, specific signal (kept
	// as a single indicator). General OS-credential-dumping and browser-credential
	// theft are now handled by the multi-evidence correlation engine
	// (correlation.go / RunCorrelationClusters) so a lone "lsass"/"sam" string no
	// longer yields a high-confidence Credential Access finding.
	if hasAny(corpus, "wallet.dat", "\\wallet\\", "electrum", "exodus\\", "metamask", "ledgerlive", "atomic\\wallet") {
		AddFinding(result, "Medium", "Credential Access", "Cryptocurrency wallet file targeting", "references to wallet files or wallet applications are present", 14, 0)
	}
	// Both halves must be specific: "unable to decrypt" used to satisfy each
	// side by itself, and "encrypted_key" is also an OpenSSL/XML-Enc field name.
	if hasAny(corpus, "encrypted_key", "decryptwithkey", "os_crypt") && hasAny(corpus, "bcryptdecrypt", "cryptunprotectdata", "dpapi") {
		AddFindingDetailed(result, "High", "Credential Access", "Chromium credential decryption workflow", "encrypted_key and Windows crypto/decrypt routines are referenced", 26, 0, "Credential Access", "Credentials from Web Browsers (T1555.003)", "Assume browser secrets may be targeted; rotate passwords/tokens and inspect browser Login Data, Cookies, and Local State access telemetry.")
	}
	// MPRESS is matched by its real section names (.mpress1/.mpress2, as in
	// packerSignatures) rather than the bare token "mpress", which is a
	// substring of "compress"/"decompress" and so matched most binaries.
	if isNativeExecutableLike(*result) && hasAny(corpus, "upx0", "upx1", "upx!", ".aspack", "themida", "vmprotect", "enigma protector", ".mpress1", ".mpress2") {
		AddFinding(result, "Medium", "Packing", "Known packer or protector marker", "UPX, ASPack, Themida, VMProtect, Enigma, or MPRESS marker present", 13, 0)
	}
	if !isArchiveLike(*result) && !isKnownCompressedFormat(result.FileType) && result.Entropy >= 7.70 {
		AddFinding(result, "High", "Packing", "Very high file entropy", fmt.Sprintf("overall entropy %.2f/8.00", result.Entropy), 18, 0)
	} else if !isArchiveLike(*result) && !isKnownCompressedFormat(result.FileType) && result.Entropy >= 7.20 {
		AddFinding(result, "Medium", "Packing", "High file entropy", fmt.Sprintf("overall entropy %.2f/8.00", result.Entropy), 10, 0)
	}

	// Wiper / destructive behavior
	if hasAny(corpus, "vssadmin delete", "wmic shadowcopy delete", "bcdedit /set", "recoveryenabled no", "ignoreallfailures") {
		AddFindingDetailed(result, "High", "Wiper", "Shadow copy / recovery deletion", "shadow copy deletion or boot recovery tampering strings are present", 28, 0, "Impact", "Inhibit System Recovery (T1490)", "Investigate for backup store tampering and snapshot deletions on affected hosts.")
	}
	// DeviceIoControl and SetEndOfFile are in the Go runtime, SQLite and most
	// file utilities. Writing to a raw disk needs a handle to one.
	// Raw-disk access with plain writes is also what disk and VM tools do, so on
	// its own it is reported at a lower weight.
	rawDisk := hasAny(corpus, "ioctl_disk", "\\\\.\\physicaldrive", "\\device\\harddisk")
	deviceControl := hasAny(corpus, "deviceiocontrol", "ioctl_disk")
	if rawDisk && deviceControl && hasAny(corpus, "setendoffile", "ntsetinformationfile", "delete_on_close") {
		AddFindingDetailed(result, "High", "Wiper", "Low-level disk write / file deletion API chain", "raw disk access and file-deletion APIs are combined", 26, 0, "Impact", "Data Destruction (T1485)", "Check for disk sector writes or mass file deletions on affected hosts.")
	} else if rawDisk && (deviceControl || hasAny(corpus, "writefile")) {
		AddFindingDetailed(result, "Medium", "Impact", "Raw disk access capability", "a physical-drive path or disk control code appears with file-write or device-control APIs", 10, 0, "Impact", "Disk Wipe (T1561)", "Confirm whether the program is a disk, backup, or virtualization tool; otherwise check for boot-sector modification.")
	}

	// Cryptominer indicators
	//
	// Pool hosts are named explicitly. The previous bare "pool." matched
	// sync/pool.go in every Go binary and mempool/threadpool source paths.
	if hasAny(corpus, "stratum+tcp", "stratum+ssl", "stratum2+tcp", "xmrig", "nicehash", "minexmr", "supportxmr", "moneroocean", "nanopool.org", "hashvault.pro", "2miners.com", "f2pool.com") {
		AddFindingDetailed(result, "High", "Cryptominer", "Mining pool connection strings", "stratum protocol, pool, or miner strings are present", 26, 0, "Impact", "Resource Hijacking (T1496)", "Block outbound stratum protocol connections and scan for miner process artifacts.")
	}
	if hasAny(corpus, "cuda.dll", "opencl.dll", "nvml.dll", "libcuda", "hashrate", "cryptonight", "randomx") {
		AddFinding(result, "Medium", "Cryptominer", "GPU / mining library references", "CUDA, OpenCL, hashrate, or known mining algorithm strings are present", 14, 0)
	}
	if hasAny(corpus, "monero", "xmr wallet", "wallet address") && hasAny(corpus, "mining", "miner", "hashrate", "stratum") {
		AddFinding(result, "High", "Cryptominer", "Monero mining artifact", "Monero wallet and mining strings co-occur", 20, 0)
	}
	if !isArchiveLike(*result) && !isKnownCompressedFormat(result.FileType) && len(result.HighEntropyRegions) >= 3 {
		AddFinding(result, "Medium", "Packing", "Multiple high-entropy regions", fmt.Sprintf("%d high-entropy regions found", len(result.HighEntropyRegions)), 10, 0)
	}
	if len(result.DecodedArtifacts) > 0 {
		AddFinding(result, "Low", "Obfuscation", "Encoded data decoded successfully", fmt.Sprintf("%d base64/hex/URL encoded artifacts decoded", len(result.DecodedArtifacts)), 4, 0)
	}
	if len(result.IOCs.SHA256)+len(result.IOCs.SHA1)+len(result.IOCs.MD5) >= 5 {
		AddFinding(result, "Low", "IOC", "Embedded hash-like indicators", "multiple MD5/SHA1/SHA256-looking values were extracted", 3, 0)
	}
	if IOCCount(result.IOCs) >= 10 {
		AddFinding(result, "Low", "IOC", "High IOC density", fmt.Sprintf("%d total IOCs extracted", IOCCount(result.IOCs)), 4, 0)
	}

	result.SuspiciousStrings = suspiciousStringSamples(stringsFound, 60)
}

func firstMatchingURL(urls []string, needles ...string) string {
	for _, value := range urls {
		lower := strings.ToLower(value)
		for _, needle := range needles {
			if strings.Contains(lower, strings.ToLower(needle)) {
				return value
			}
		}
	}
	return ""
}

func buildCorpus(stringsFound []ExtractedString, decoded []DecodedArtifact, maxBytes int) string {
	var builder strings.Builder
	for _, item := range stringsFound {
		if builder.Len()+len(item.Value)+1 > maxBytes {
			break
		}
		builder.WriteString(strings.ToLower(item.Value))
		builder.WriteByte('\n')
	}
	for _, item := range decoded {
		if builder.Len()+len(item.Preview)+1 > maxBytes {
			break
		}
		builder.WriteString(strings.ToLower(item.Preview))
		builder.WriteByte('\n')
	}
	return builder.String()
}

func suspiciousStringSamples(stringsFound []ExtractedString, limit int) []string {
	keywords := []string{
		"powershell", "cmd.exe", "rundll32", "regsvr32", "mshta", "wscript",
		"virtualalloc", "writeprocessmemory", "createremotethread", "isdebuggerpresent",
		"downloadstring", "urldownloadtofile", "winhttp", "internetopen",
		"hkey_current_user", "hkey_local_machine", "\\currentversion\\run",
		"bitcoin", "monero", ".onion", "decrypt", "encrypt", "ransom",
		"lsass", "sekurlsa", "mimikatz", "wallet.dat", "discord.com/api/webhooks",
		"amsi", "etweventwrite", "defender", "vbox", "vmware", "x64dbg", "ollydbg",
	}
	var out []string
	seen := make(map[string]struct{})
	for _, item := range stringsFound {
		lower := strings.ToLower(item.Value)
		if !hasAny(lower, keywords...) {
			continue
		}
		preview := previewString(item.Value, 180)
		if _, ok := seen[preview]; ok {
			continue
		}
		seen[preview] = struct{}{}
		out = append(out, preview)
		if len(out) >= limit {
			break
		}
	}
	return out
}

func isKnownCompressedFormat(fileType string) bool {
	ft := strings.ToLower(fileType)
	// "pdf" belongs here: a PDF stores its page content, fonts and images in
	// FlateDecode streams, so essentially every real PDF measures 7.7+ overall
	// entropy. Scoring that as packing flagged 30 of 40 ordinary system PDFs as
	// suspicious. Entropy simply carries no signal for this format.
	for _, marker := range []string{"zip", "7z", "rar", "gz", "gzip", "bz2", "bzip2", "xz", "zst", "zstd", "lz4", "br", "lzma", "cab", "pdf"} {
		if strings.Contains(ft, marker) {
			return true
		}
	}
	return false
}

func hasAll(text string, needles ...string) bool {
	for _, needle := range needles {
		if !strings.Contains(text, strings.ToLower(needle)) {
			return false
		}
	}
	return true
}

func hasAny(text string, needles ...string) bool {
	for _, needle := range needles {
		if strings.Contains(text, strings.ToLower(needle)) {
			return true
		}
	}
	return false
}

// hasAnyWord is hasAny restricted to whole-word matches: a needle only counts
// when the characters flanking it are not letters, digits, or underscores.
//
// Plain substring matching is wrong for short generic tokens. "bot" occurs
// inside "both", "bottom" and "about"; "mpress" occurs inside "compress" and
// "decompress" — words present in most ordinary binaries. Those accidental
// matches fired real, scored findings on clean system utilities (tar, ssh,
// bash, sort, ls all scored "Suspicious"). Use this for any needle that is a
// short generic word; keep hasAny for distinctive multi-character markers such
// as "gate.php" or "discord.com/api/webhooks", where a substring match is
// exactly what is wanted.
func hasAnyWord(text string, needles ...string) bool {
	for _, needle := range needles {
		needle = strings.ToLower(needle)
		if needle == "" {
			continue
		}
		for offset := 0; ; {
			index := strings.Index(text[offset:], needle)
			if index < 0 {
				break
			}
			start := offset + index
			end := start + len(needle)
			if !isWordByte(text, start-1) && !isWordByte(text, end) {
				return true
			}
			offset = start + 1
		}
	}
	return false
}

// isWordByte reports whether text[i] is a word character (letter, digit, or
// underscore). Out-of-range indexes count as non-word, so a needle at either
// end of the corpus is treated as bounded.
func isWordByte(text string, i int) bool {
	if i < 0 || i >= len(text) {
		return false
	}
	c := text[i]
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}
