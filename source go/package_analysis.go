package main

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
)

// npm and Python package analysis.
//
// A malicious package rarely contains anything a string scan recognizes: it is
// ordinary-looking JavaScript or Python. What gives it away is where code runs.
// Install hooks run before the developer has looked at anything, so FlatScan
// separates code reachable from an install hook from the rest, and asks what
// the reachable part does. Nothing is executed or resolved from the network.

const (
	maxPackageEntries   = 20000
	maxPackageFileBytes = 4 << 20
	maxPackageTextBytes = 32 << 20
	maxPackageUnpacked  = 512 << 20
	maxHookFiles        = 30
)

type packageFiles map[string]string

func packageTextFile(name string) bool {
	base := path.Base(name)
	switch strings.ToLower(path.Ext(base)) {
	case ".js", ".cjs", ".mjs", ".py", ".pth", ".sh":
		return true
	}
	return base == "package.json"
}

// readTarPackage unpacks a gzip-compressed tar in memory. isTar is false when
// the gzip stream holds something else.
func readTarPackage(input io.Reader) (files packageFiles, entries []ArchiveEntry, isTar bool, err error) {
	gz, err := gzip.NewReader(input)
	if err != nil {
		return nil, nil, false, err
	}
	defer gz.Close() //nolint:errcheck // read-only
	limited := &io.LimitedReader{R: gz, N: maxPackageUnpacked}
	reader := tar.NewReader(limited)
	files = packageFiles{}
	var text int64
	for count := 0; ; count++ {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			return files, entries, isTar, nil
		}
		if err != nil {
			if !isTar {
				return nil, nil, false, nil
			}
			return files, entries, true, fmt.Errorf("tar: %w", err)
		}
		isTar = true
		if count >= maxPackageEntries || limited.N <= 0 {
			return files, entries, true, errors.New("tar entry or size limit reached")
		}
		if header.Typeflag != tar.TypeReg {
			continue
		}
		name := path.Clean(strings.ReplaceAll(header.Name, `\`, "/"))
		if len(entries) < 1000 {
			entries = append(entries, ArchiveEntry{Name: name, Size: uint64(max(header.Size, 0))})
		}
		if !packageTextFile(name) || header.Size > maxPackageFileBytes || text+header.Size > maxPackageTextBytes {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(reader, maxPackageFileBytes))
		if err != nil {
			return files, entries, true, fmt.Errorf("tar: %w", err)
		}
		text += int64(len(data))
		files[name] = string(data)
	}
}

func analyzeGzipPackage(result *ScanResult, input io.Reader) (bool, error) {
	files, entries, isTar, err := readTarPackage(input)
	if !isTar {
		return false, nil
	}
	result.ArchiveEntries = append(result.ArchiveEntries, entries...)
	analyzePackage(result, files)
	return true, err
}

// analyzeZIPPackage covers wheels, zipped sdists and zipped npm packages.
func analyzeZIPPackage(result *ScanResult, entries []*zip.File, budget *formatBudget) {
	files := packageFiles{}
	manifest := false
	for _, entry := range entries {
		base := path.Base(entry.Name)
		if base == "package.json" || base == "setup.py" || strings.HasSuffix(base, ".pth") || strings.HasSuffix(entry.Name, ".dist-info/METADATA") {
			manifest = true
			break
		}
	}
	if !manifest {
		return
	}
	for _, entry := range entries {
		if !packageTextFile(entry.Name) || entry.UncompressedSize64 == 0 {
			continue
		}
		data, err := budget.readEntry(entry, maxPackageFileBytes)
		if err != nil {
			addFormatCoverage(result, "package file "+entry.Name+": "+err.Error())
			continue
		}
		files[path.Clean(strings.ReplaceAll(entry.Name, `\`, "/"))] = string(data)
	}
	analyzePackage(result, files)
}

var (
	pkgNetRe = codePattern{regexp.MustCompile(`https?\.(?:request|get)\(|\bfetch\(|\baxios\b|dns\.(?:lookup|resolve\w*)\(|\.resolve4?\(|xmlhttprequest|net\.(?:connect|socket|createconnection)|urlopen\(|requests\.(?:get|post|put)\(|urlretrieve|http\.client|httpx\.|socket\.(?:socket|gethostbyname|create_connection)|\b(?:curl|wget|nslookup)\s|invoke-webrequest|\biwr\s`), []string{"http", "fetch(", "axios", "dns.", ".resolve", "net.", "urlopen(", "requests.", "urlretrieve", "socket.", "curl", "wget", "nslookup", "invoke-webrequest", "iwr"}}
	// Host identity. A home directory lookup is not listed: installers use it to find their cache.
	pkgReconRe   = codePattern{regexp.MustCompile(`os\.(?:hostname|userinfo|networkinterfaces)\(|\.(?:hostname|userinfo|networkinterfaces)\(\)|gethostname\(|getpass\.getuser|os\.getlogin|platform\.(?:node|uname)\(|getfqdn\(|\bwhoami\b|\$\(hostname|/etc/passwd|api\.ipify\.org|ifconfig\.me|ipinfo\.io`), []string{"hostname", "userinfo", "networkinterfaces", "getpass", "getlogin", "platform.", "getfqdn", "whoami", "/etc/passwd", "ipify", "ifconfig.me", "ipinfo.io"}}
	pkgEnvDumpRe = codePattern{regexp.MustCompile(`json\.stringify\(\s*process\.env\s*[,)]|object\.(?:keys|entries)\([^)]{0,20}process\.env\s*\)|(?:dict|str|json\.dumps)\(\s*(?:dict\()?os\.environ|os\.environ\.items\(\)|\benv\s*\|\s*(?:curl|base64)`), []string{"process.env", "os.environ", "env | ", "env|"}}
	pkgSecretRe  = codePattern{regexp.MustCompile(`\.git-credentials|\.aws/credentials|\.ssh['"/]|id_rsa|id_ed25519|\.pypirc|\.docker/config\.json|\.kube/config|login data|local extension settings|wallet\.dat|npm_token|aws_secret_access_key|169\.254\.169\.254|trufflehog|cookies\.sqlite|leveldb`), []string{".git-credentials", ".aws/", ".ssh", "id_rsa", "id_ed25519", ".pypirc", ".docker/", ".kube/", "login data", "local extension settings", "wallet.dat", "npm_token", "aws_secret", "169.254.169.254", "trufflehog", "cookies.sqlite", "leveldb"}}
	pkgExfilRe   = codePattern{regexp.MustCompile(`[a-z0-9.-]*\.(?:oastify\.com|burpcollaborator\.net|interact\.sh|oast\.(?:pro|live|site|online|fun|me)|canarytokens\.(?:com|org)|requestbin\.(?:com|net)|pipedream\.net|webhook\.site|requestcatcher\.com|beeceptor\.com|dnslog\.cn|ceye\.io|ngrok(?:-free)?\.(?:io|app|dev)|trycloudflare\.com|loca\.lt|serveo\.net)\b|webhook\.site|discord(?:app)?\.com/api/webhooks/|api\.telegram\.org/bot`), []string{"oastify", "burpcollaborator", "interact.sh", "oast.", "canarytokens", "requestbin", "pipedream", "webhook", "requestcatcher", "beeceptor", "dnslog", "ceye.io", "ngrok", "trycloudflare", "loca.lt", "serveo", "api.telegram.org"}}
	pkgRawIPRe   = codePattern{regexp.MustCompile(`(?:https?|wss?|tcp)://(\d{1,3}(?:\.\d{1,3}){3})\b|(?:connect|connection|host|hostname|server_ip)\W{1,6}(\d{1,3}(?:\.\d{1,3}){3})\b`), []string{"://", "connect", "host", "server_ip"}}
	pkgExecRe    = codePattern{regexp.MustCompile(`child_process|execsync\(|spawnsync?\(|subprocess\.|os\.(?:system|popen|startfile|exec[lv]\w*)\(|shell_exec|\bexec\(`), []string{"child_process", "execsync", "spawn", "subprocess", "os.system", "os.popen", "os.startfile", "os.exec", "shell_exec", "exec("}}
	pkgShellRe   = codePattern{regexp.MustCompile(`spawn\(\s*['"](?:/bin/(?:ba|z)?sh|cmd(?:\.exe)?|powershell(?:\.exe)?)['"]|os\.dup2\(|pty\.spawn|/dev/tcp/|subprocess\.(?:call|popen|run)\(\s*\[\s*['"]/bin/(?:ba)?sh['"]\s*,\s*['"]-i`), []string{"spawn", "os.dup2", "/dev/tcp/", "subprocess."}}
	pkgPipeRe    = codePattern{regexp.MustCompile(`\.pipe\(\s*\w+\.stdin|dup2\(\s*\w+\.fileno\(\)\s*,\s*[012]|/dev/tcp/\S+/\d`), []string{".pipe(", "dup2(", "/dev/tcp/"}}
	// Running text that was decoded, decrypted or downloaded a moment earlier.
	pkgEvalPyRe  = codePattern{regexp.MustCompile(`(?:\bexec|\beval)\s*\(\s*(?:\(?__import__\(|\(?(?:base64|zlib|marshal|codecs|bytes|lzma|binascii|gzip)\b|_\(|[^\n]{0,80}(?:b64decode|decompress|fernet|decrypt|\.loads\(|urlopen|requests\.get|\.fromhex))`), []string{"exec(", "eval(", "exec ("}}
	pkgEvalJSRe  = codePattern{regexp.MustCompile(`(?:\beval|new function|\bfunction)\s*\(\s*(?:atob\(|buffer\.from\(|[^\n]{0,60}(?:\.tostring\(['"]?utf|fromcharcode|decrypt|\.data\b|responsetext))|vm\.runin\w*context\(\s*(?:atob|buffer)`), []string{"eval(", "vm.runin", "atob(", "buffer.from(", "fromcharcode", "decrypt", "responsetext"}}
	pkgHiddenRe  = codePattern{regexp.MustCompile(`windowshide\s*:\s*(?:true|!0)|detached\s*:\s*(?:true|!0)|creationflags\s*=|create_no_window|start_new_session\s*=\s*true|-w(?:indowstyle)?\s+hidden`), []string{"windowshide", "detached", "creationflags", "create_no_window", "start_new_session", "hidden"}}
	pkgDropRe    = codePattern{regexp.MustCompile(`writefile(?:sync)?\(|createwritestream\(|open\([^)\n]{0,120}['"]wb['"]|urlretrieve\(`), []string{"writefile", "createwritestream", "open(", "urlretrieve("}}
	pkgTempRe    = codePattern{regexp.MustCompile(`tmpdir\(\)|gettempdir\(\)|mkdtemp|%temp%|appdata|/tmp/`), []string{"tmpdir", "tempdir", "mkdtemp", "%temp%", "appdata", "/tmp/"}}
	nodeScriptRe = regexp.MustCompile(`(?:^|[\s"'=;&|(])((?:\.{0,2}/)?[\w@.-]+(?:/[\w@.-]+)*\.(?:c|m)?(?:js|sh|py))\b`)
	nodeBareRe   = regexp.MustCompile(`\bnode\s+(\.{0,2}/?[\w@/-]+)(?:\s|$)`)
	requireRe    = regexp.MustCompile(`(?:require\(|import\(|from\s+|import\s+)\s*['"](\.{1,2}/[^'"]+)['"]`)
	pyImportRe   = regexp.MustCompile(`(?m)^\s*(?:from\s+\.?([\w.]+)\s+import|import\s+([\w.]+))`)
	pyInstallRe  = regexp.MustCompile(`cmdclass|class\s+\w+\(\s*(?:install|develop|egg_info|build_py|_install|bdist_egg|sdist)\s*\)|atexit\.register`)
)

// codePattern is an expression with the literals at least one of which every
// match contains. Packages hold tens of megabytes of text and the standard
// regexp engine is slow on that, so the expression only sees the surroundings
// of each literal.
type codePattern struct {
	re     *regexp.Regexp
	tokens []string
}

const (
	patternBefore  = 160
	patternAfter   = 320
	maxPatternHits = 400
)

// each calls fn for every match until fn returns false.
func (p codePattern) each(text string, fn func(match []string) bool) {
	for _, token := range p.tokens {
		from := 0
		for hits := 0; hits < maxPatternHits; hits++ {
			i := strings.Index(text[from:], token)
			if i < 0 {
				break
			}
			i += from
			window := text[max(0, i-patternBefore):min(len(text), i+patternAfter)]
			if m := p.re.FindStringSubmatch(window); m != nil && !fn(m) {
				return
			}
			from = i + len(token)
		}
	}
}

func (p codePattern) find(text string) string {
	found := ""
	p.each(text, func(m []string) bool { found = strings.TrimSpace(m[0]); return found == "" })
	return found
}

func (p codePattern) match(text string) bool { return p.find(text) != "" }

// packageStage is the code that runs at one point of a package's life. Files
// stay separate: in a large project one file opens sockets and another starts
// processes, and only code that does both in one place is suspicious.
type packageStage struct {
	where string
	files []packageFile
}

type packageFile struct{ name, text string }

func (s *packageStage) add(name, text string) {
	if strings.TrimSpace(text) != "" {
		s.files = append(s.files, packageFile{name, text})
	}
}

// analyzePackage dispatches on the outermost manifest. Vendored manifests in
// node_modules belong to dependencies and are ignored.
func analyzePackage(result *ScanResult, files packageFiles) {
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	slices.SortFunc(names, func(a, b string) int {
		if d := strings.Count(a, "/") - strings.Count(b, "/"); d != 0 {
			return d
		}
		return strings.Compare(a, b)
	})
	npm, setup := "", ""
	python := false
	for _, name := range names {
		if strings.Contains(name, "node_modules/") {
			continue
		}
		switch base := path.Base(name); {
		case base == "package.json" && npm == "":
			npm = name
		case base == "setup.py" && setup == "":
			setup = name
		case strings.HasSuffix(name, ".py"):
			python = true
		}
	}
	// A Python project may ship a front end with its own package.json, and an
	// npm package may ship a binding.gyp helper: the shallower manifest decides.
	if npm != "" && (setup == "" || strings.Count(npm, "/") <= strings.Count(setup, "/")) {
		analyzeNPMPackage(result, files, names, npm)
	} else if setup != "" || python {
		analyzePythonPackage(result, files, names, setup)
	}
}

func analyzeNPMPackage(result *ScanResult, files packageFiles, names []string, manifestPath string) {
	var manifest struct {
		Name    string                     `json:"name"`
		Version string                     `json:"version"`
		Main    json.RawMessage            `json:"main"`
		Scripts map[string]json.RawMessage `json:"scripts"`
	}
	if err := json.Unmarshal([]byte(files[manifestPath]), &manifest); err != nil {
		addFormatCoverage(result, "package.json: "+err.Error())
		return
	}
	root := path.Dir(manifestPath)
	var mainFile string
	_ = json.Unmarshal(manifest.Main, &mainFile) //nolint:errcheck // a non-string main is treated as absent
	if mainFile == "" {
		mainFile = "index.js"
	}

	var hook packageStage
	var hookNames, queue []string
	for _, name := range []string{"preinstall", "install", "postinstall"} {
		var command string
		if json.Unmarshal(manifest.Scripts[name], &command) != nil || strings.TrimSpace(command) == "" {
			continue
		}
		hookNames = append(hookNames, name+": "+previewString(command, 120))
		hook.add("package.json", command)
		for _, m := range nodeScriptRe.FindAllStringSubmatch(command, 8) {
			queue = append(queue, path.Join(root, m[1]))
		}
		for _, m := range nodeBareRe.FindAllStringSubmatch(command, 4) {
			target := path.Join(root, m[1])
			if m[1] == "." {
				target = path.Join(root, mainFile)
			}
			queue = append(queue, target)
		}
	}
	reached := reachableJS(files, queue)
	for _, name := range reached {
		hook.add(name, files[name])
	}
	hook.where = "install hook (" + strings.Join(hookNames, "; ") + ")"

	rest := packageStage{where: "package code"}
	for _, name := range names {
		if !slices.Contains(reached, name) && path.Ext(name) != ".json" && path.Ext(name) != ".py" && !supportFile(name) {
			rest.add(name, files[name])
		}
	}
	appendPlugin(result, PluginResult{Name: "package-analyzer", Version: version, Status: "complete",
		Summary: fmt.Sprintf("npm package %s@%s, %d install hook(s), %d file(s) reachable from them", manifest.Name, manifest.Version, len(hookNames), len(reached))})
	scorePackage(result, "npm", manifest.Name, manifest.Version, hook, packageStage{}, rest, len(hookNames) > 0)
}

// supportFile reports files that neither installing nor importing the package runs.
func supportFile(name string) bool {
	return hasAny("/"+strings.ToLower(name), "/node_modules/", "/test/", "/tests/", "/__tests__/", "/testing/", "/docs/", "/doc/", "/examples/", "/example/", "/benchmark", "/fixtures/")
}

func reachableJS(files packageFiles, queue []string) []string {
	var reached []string
	for len(queue) > 0 && len(reached) < maxHookFiles {
		target := queue[0]
		queue = queue[1:]
		for _, candidate := range []string{target, target + ".js", target + ".cjs", target + ".mjs", target + "/index.js"} {
			text, ok := files[candidate]
			if !ok || slices.Contains(reached, candidate) {
				continue
			}
			reached = append(reached, candidate)
			for _, m := range requireRe.FindAllStringSubmatch(text, 40) {
				queue = append(queue, path.Join(path.Dir(candidate), m[1]))
			}
			break
		}
	}
	return reached
}

func analyzePythonPackage(result *ScanResult, files packageFiles, names []string, setupPath string) {
	hook := packageStage{where: "setup.py"}
	onImport := packageStage{where: "code that runs on import"}
	var reached []string
	customInstall := false
	if setupPath != "" {
		setup := files[setupPath]
		hook.add(setupPath, setup)
		reached = append(reached, setupPath)
		customInstall = pyInstallRe.MatchString(setup)
		if customInstall {
			// Follow imports of modules that ship in the package itself.
			root := path.Dir(setupPath)
			for _, m := range pyImportRe.FindAllStringSubmatch(setup, 40) {
				module := strings.ReplaceAll(m[1]+m[2], ".", "/")
				for _, candidate := range []string{path.Join(root, module+".py"), path.Join(root, module, "__init__.py"), path.Join(root, "src", module+".py"), path.Join(root, "src", module, "__init__.py")} {
					if text, ok := files[candidate]; ok && !slices.Contains(reached, candidate) {
						reached = append(reached, candidate)
						hook.add(candidate, text)
					}
				}
			}
			hook.where = "setup.py install command"
		}
	}
	rest := packageStage{where: "package code"}
	pkgName := ""
	for _, name := range names {
		if strings.HasSuffix(name, ".pth") {
			detectExecutablePTH(result, name, files[name])
			continue
		}
		if path.Ext(name) == ".py" && !slices.Contains(reached, name) && !supportFile(name) {
			if path.Base(name) == "__init__.py" {
				onImport.add(name, files[name])
			} else {
				rest.add(name, files[name])
			}
		}
		if pkgName == "" && path.Base(name) == "__init__.py" {
			pkgName = path.Base(path.Dir(name))
		}
	}
	var pkgVersion string
	if m := regexp.MustCompile(`version\s*=\s*['"]([\w.]+)['"]`).FindStringSubmatch(files[setupPath]); m != nil {
		pkgVersion = m[1]
	}
	if m := regexp.MustCompile(`\bname\s*=\s*['"]([\w.-]+)['"]`).FindStringSubmatch(files[setupPath]); m != nil {
		pkgName = m[1]
	}
	appendPlugin(result, PluginResult{Name: "package-analyzer", Version: version, Status: "complete",
		Summary: fmt.Sprintf("Python package %s %s, %d file(s) run at install time", pkgName, pkgVersion, len(reached))})
	scorePackage(result, "Python", pkgName, pkgVersion, hook, onImport, rest, customInstall)
}

// detectExecutablePTH reports .pth files that do more than extend sys.path.
// Python runs every line starting with "import" at interpreter start, for all
// programs, whether or not the package is ever imported.
func detectExecutablePTH(result *ScanResult, name, text string) {
	lower := strings.ToLower(text)
	if !hasAny(lower, "exec(", "eval(", "subprocess", "base64", "urlopen", "os.system", "socket") {
		return
	}
	AddFindingDetailed(result, "High", "Supply chain", "Python startup hook runs hidden code",
		name+": "+previewString(strings.TrimSpace(text), 160), 46, 0,
		"Persistence", "Event Triggered Execution: Python Startup Hooks (T1546.018)",
		"Remove the .pth file from site-packages and rotate every credential reachable from that environment.")
}

const (
	packageCompromise = "Supply Chain Compromise: Software Dependencies (T1195.001)"
	packageObfuscated = "Obfuscated Files or Information (T1027)"
	packageAdvice     = "Do not install the package. If it was installed, treat that machine or CI runner as compromised and rotate its credentials."
)

type packageVerdict struct {
	severity, title, evidence, technique string
	score                                int
}

// judgePackageFile decides what one automatically executed file does. moment
// completes the finding titles: "during installation" or "on import".
func judgePackageFile(b packageBehavior, moment string) []packageVerdict {
	var out []packageVerdict
	add := func(severity, title, evidence, technique string, score int) {
		out = append(out, packageVerdict{severity, title + " " + moment, evidence, technique, score})
	}
	collected := joinNonEmpty(b.recon, b.env, b.secrets)
	switch {
	case b.reverseShell:
		add("Critical", "Package opens a reverse shell", "connects a shell to a network socket", packageCompromise, 70)
	case b.net != "" && b.exfil != "":
		evidence := "contacts " + b.exfil
		if collected != "" {
			evidence += " and collects " + collected
		}
		add("Critical", "Package sends data to a collection service", evidence, packageCompromise, 62)
	case b.net != "" && (b.env != "" || b.secrets != ""):
		add("High", "Package sends host data out", "collects "+collected+" and uses "+b.net, packageCompromise, 46)
	case b.net != "" && b.recon != "":
		add("High", "Package sends host data out", "collects "+collected+" and uses "+b.net, packageCompromise, 36)
	}
	switch {
	case b.decodedExec != "":
		add("High", "Package runs decoded or downloaded code", b.decodedExec, packageObfuscated, 44)
	case b.rawIP != "" && (b.exec || b.drop):
		add("High", "Package runs a payload from a bare IP address", b.rawIP, packageCompromise, 44)
	case b.net != "" && b.drop && b.exec && b.hidden:
		add("Medium", "Package downloads and starts a background program", "writes a file to a temporary directory and starts it detached or hidden", packageCompromise, 14)
	}
	if b.obfuscated != "" {
		add("High", "Obfuscated code runs", b.obfuscated, packageObfuscated, 36)
	}
	return out
}

func scorePackage(result *ScanResult, ecosystem, name, pkgVersion string, hook, onImport, rest packageStage, hasHook bool) {
	add := func(v packageVerdict) {
		AddFindingDetailed(result, v.severity, "Supply chain", v.title, v.evidence, v.score, 0, "Initial Access", v.technique, packageAdvice)
	}
	// Report each kind of behavior once, for the file where it is strongest.
	report := func(stage packageStage, moment string) {
		best := map[string]packageVerdict{}
		for _, file := range stage.files {
			MergeIOCSet(&result.IOCs, ExtractIOCs(file.text))
			for _, v := range judgePackageFile(describePackageCode(resolveImportAliases(file.text)), moment) {
				v.evidence = file.name + ": " + v.evidence + " [" + stage.where + "]"
				if v.score > best[v.title].score {
					best[v.title] = v
				}
			}
		}
		for _, title := range slices.Sorted(maps.Keys(best)) {
			add(best[title])
		}
	}
	report(hook, "during installation")
	report(onImport, "on import")

	var best, hidden packageVerdict
	for _, file := range rest.files {
		b := describePackageCode(resolveImportAliases(file.text))
		collected := joinNonEmpty(b.recon, b.env, b.secrets)
		var v packageVerdict
		switch {
		case b.exfil != "" && b.net != "" && collected != "":
			v = packageVerdict{"High", "Package code can send host data to a collection service", file.name + ": " + b.exfil + "; reads " + collected, packageCompromise, 34}
		case b.decodedExec != "" && ecosystem == "Python":
			v = packageVerdict{"High", "Package executes decoded or decrypted code", file.name + ": " + b.decodedExec, packageObfuscated, 28}
		case b.reverseShell:
			v = packageVerdict{"Medium", "Package contains a remote shell", file.name, packageCompromise, 16}
		}
		if v.score > best.score {
			best = v
		}
		if b.obfuscated != "" && hidden.score == 0 {
			hidden = packageVerdict{"Medium", "Package ships obfuscated code", file.name + ": " + b.obfuscated, packageObfuscated, 24}
		}
	}
	for _, v := range []packageVerdict{best, hidden} {
		if v.score > 0 {
			add(v)
		}
	}

	// Dependency confusion relies on a version higher than any internal one.
	if major, _, _ := strings.Cut(strings.TrimPrefix(pkgVersion, "v"), "."); len(major) >= 2 && len(major) <= 5 && strings.Trim(major, "9") == "" || slices.Contains([]string{"100", "999", "1000"}, major) {
		score := 14
		if hasHook {
			score = 32
		}
		AddFindingDetailed(result, "Medium", "Supply chain", "Dependency-confusion version number",
			fmt.Sprintf("%s package %s has version %s, which outranks any internal package of the same name", ecosystem, name, pkgVersion), score, 0, "Initial Access", packageCompromise,
			"Check whether the name matches an internal package, and pin the registry for internal names.")
	}
}

type packageBehavior struct {
	net, recon, env, secrets, exfil, rawIP, decodedExec, obfuscated string
	exec, drop, hidden, reverseShell                                bool
}

var importAliasRe = regexp.MustCompile(`(?m)^\s*import\s+([a-z][\w.]*)\s+as\s+(\w+)`)

// resolveImportAliases lowercases source code and undoes "import getpass as g",
// which malicious packages use to keep module names away from the calls.
func resolveImportAliases(text string) string {
	lower := strings.ToLower(text)
	for _, m := range importAliasRe.FindAllStringSubmatch(lower, 20) {
		switch m[1] {
		case "platform", "getpass", "socket", "os", "subprocess", "base64", "requests", "urllib.request", "marshal", "zlib":
			if len(m[2]) > 1 {
				lower = strings.ReplaceAll(lower, m[2]+".", m[1]+".")
			}
		}
	}
	return lower
}

func describePackageCode(lower string) packageBehavior {
	find := func(p codePattern) string { return previewString(p.find(lower), 80) }
	b := packageBehavior{
		net: find(pkgNetRe), recon: find(pkgReconRe), env: find(pkgEnvDumpRe), secrets: find(pkgSecretRe), exfil: find(pkgExfilRe),
		exec: pkgExecRe.match(lower), hidden: pkgHiddenRe.match(lower),
		drop:         pkgDropRe.match(lower) && pkgTempRe.match(lower),
		reverseShell: pkgShellRe.match(lower) && pkgPipeRe.match(lower) && hasAny(lower, "socket", "/dev/tcp/", "net.connect"),
	}
	pkgRawIPRe.each(lower, func(m []string) bool {
		if ip := normalizeIPv4(m[1] + m[2]); ip != "" && actionableIOCCategory(classifyIOCValue("ipv4", ip).Category) {
			b.rawIP = ip
		}
		return b.rawIP == ""
	})
	if b.decodedExec = find(pkgEvalPyRe); b.decodedExec == "" {
		b.decodedExec = find(pkgEvalJSRe)
	}
	if strings.Count(lower, "_0x") >= 40 {
		b.obfuscated = "javascript-obfuscator style _0x identifiers"
	}
	return b
}

func joinNonEmpty(values ...string) string {
	return strings.Join(slices.DeleteFunc(values, func(v string) bool { return v == "" }), ", ")
}
