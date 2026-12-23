# Contributing

Repository: https://github.com/Masriyan/FlatScan

Thanks for improving FlatScan. This project is a malware-analysis engine, so contributions should prioritize **correctness, safety, and clear reporting** over flashy output.

---

## Table of Contents

- [Contribution Priorities](#contribution-priorities)
- [Development Setup](#development-setup)
- [Architecture Guide](#architecture-guide)
- [Code Style](#code-style)
- [Testing](#testing)
- [Adding New Detections](#adding-new-detections)
- [Adding Report Features](#adding-report-features)
- [Plugin Development](#plugin-development)
- [IOC & Rule Quality](#ioc--rule-quality)
- [Handling Malware Samples](#handling-malware-samples)
- [Commit & PR Guidelines](#commit--pr-guidelines)

---

## Contribution Priorities

```mermaid
graph TD
    subgraph "High Value"
        A[Better Static Signatures]
        B[IOC Triage Logic]
        C[Parser Coverage]
        D[Plugin Contributions]
    end
    
    subgraph "Medium Value"
        E[MITRE TTP Mapping]
        F[Report Improvements]
        G[Performance Optimization]
        H[Test Coverage]
    end
    
    subgraph "Always Welcome"
        I[Documentation]
        J[Bug Fixes]
        K[False-Positive Fixes]
    end
```

| Priority | Contribution Type |
|----------|------------------|
| 🔴 High | Better static signatures with clear evidence and low FP risk |
| 🔴 High | Better IOC triage logic that reduces false positives |
| 🔴 High | Better parser coverage for PE, ELF, Mach-O, APK, MSIX |
| 🟡 Medium | Plugin contributions (built-in or JSON manifest) |
| 🟡 Medium | Improved malware profile enrichment and MITRE mapping |
| 🟡 Medium | Better PDF/HTML report sections |
| 🟡 Medium | YARA/Sigma export improvements |
| 🟢 Always | Tests for scanner behavior and report output |
| 🟢 Always | Documentation that helps analysts |
| 🟢 Always | Bug fixes and false-positive corrections |

---

## Development Setup

> **Source layout:** all Go sources and `go.mod` live in the **`source go/`** directory (note the space). Run every `go`/`gofmt` command from inside it. The binary is emitted to the repo root (`-o ../flatscan`) so it sits next to `rules/` and `plugins/`.

```bash
git clone https://github.com/Masriyan/FlatScan
cd "FlatScan/source go"
go test ./...
go build -o ../flatscan .
```

### Verification

```bash
# from inside source go/
go vet ./...
go test -race -count=1 ./...
gofmt -w *.go
```

---

## Architecture Guide

Understanding the pipeline helps you know where to add code:

```mermaid
graph TB
    subgraph "Where to Add Code"
        A["New Detection?"] --> B[signatures.go]
        A2["New Attack Chain?"] --> B2[chains.go]
        A3["New Packer?"] --> B3[packer.go]
        A4["PE Header Intel?"] --> B4[pe_intel.go]
        A5["DGA Detection?"] --> B5[dga.go]
        A6[".NET Detection?"] --> B6[dotnet.go]
        A7["False-Positive Fix?"] --> B7[falsepositive.go]
        C["New File Format?"] --> D[formats.go / apk.go]
        A8["Linux / IoT / Implant?"] --> B8[native_threats.go]
        A9["Shell Dropper?"] --> B9[shell_threats.go]
        A10["npm / PyPI Package?"] --> B10[package_analysis.go]
        E["New IOC Type?"] --> F[ioc.go]
        G["New Output Format?"] --> H[report.go / new file]
        I["New Plugin?"] --> J[plugin.go]
        K["New Rule Key?"] --> L[rules.go]
        M["Performance Fix?"] --> N[scanner.go / batch.go]
        O["New CLI Flag?"] --> P[main.go]
        Q["New Data Field?"] --> R[types.go]
    end
```

### Key Files

| File | Responsibility | When to Edit |
|------|---------------|-------------|
| `types.go` | All data structures | Adding new fields to ScanResult |
| `scanner.go` | Analysis pipeline orchestration | Changing pipeline order or adding stages |
| `signatures.go` | Behavioral detection | Adding new signature patterns, families |
| `chains.go` | API behavioral chain detection | Adding multi-stage attack sequence detectors |
| `packer.go` | Packer/protector fingerprinting | Adding new packer signatures |
| `pe_intel.go` | PE Header Intelligence | Adding PE mitigation checks, Rich header, TLS, Authenticode, entry-point analysis |
| `dga.go` | DGA domain scorer | Tuning lexical features, entropy thresholds, n-gram tables |
| `dotnet.go` | .NET managed-code detection | Adding .NET-specific behavioral detections, obfuscator fingerprints |
| `falsepositive.go` | Detection-artifact false-positive guard | Tuning archetype thresholds, adding new tool/catalog markers |
| `package_analysis.go` | npm and Python package analysis | Adding behavior patterns; all conditions of a pattern must hold in one file |
| `native_threats.go` | Linux, IoT, macOS and implant detections | Adding bot, exploit or implant indicators |
| `shell_threats.go` | Shell dropper detection | Adding signs of download-and-run scripts |
| `pe_structure.go` | Signs of packing, misnamed PE sections | Tuning PE structure evidence |
| `score_groups.go` | Evidence groups | Adding a finding that repeats evidence another finding already scores |
| `plugin.go` | Plugin interface and registry | Adding built-in plugins |
| `rules.go` | Rule pack engine | Adding new rule matching keys |
| `ioc.go` | IOC extraction | Adding new IOC types (wallets, mutexes, pipes) |
| `ioc_triage.go` | IOC suppression | Updating allowlists |
| `formats.go` | File type detection + PE/ELF/Mach-O parsing | Adding new magic bytes, extending format parsers |
| `main.go` | CLI flags and dispatch | Adding new flags |
| `batch.go` | Parallel batch directory scan | Batch output, worker pool tuning |
| `web.go` | `--web` HTTP server, scan jobs, API handlers | Adding endpoints or changing the web scan/job flow |
| `web_worker.go`, `web_limits.go` | Worker process and limits for web scans | Changing timeouts, quotas or job retention |
| `web_ui.go` | Embedded single-page web GUI (`webUIHTML` constant) | Changing the browser UI / result tabs |

### Data Flow

```mermaid
graph LR
    A[types.go] -->|defines| B[ScanResult]
    C[scanner.go] -->|populates| B
    D[signatures.go] -->|calls| E[AddFinding]
    F[plugin.go] -->|calls| E
    G[rules.go] -->|calls| E
    E -->|appends to| B
    B -->|consumed by| H[report.go]
    B -->|consumed by| I[pdf.go]
    B -->|consumed by| J[json encoder]
```

---

## Code Style

| Rule | Rationale |
|------|-----------|
| Prefer the Go standard library; keep the build cgo-free | Zero dependencies is a core design principle — `go.mod` requires nothing and there is no `go.sum`, so the build works offline. The only third-party code is the vendored, unmodified `internal/x86asm` (disassembly); do not edit it, and see `internal/x86asm/README.md` before re-syncing it. Any new third-party or cgo dependency needs maintainer sign-off |
| Run `gofmt` on modified files | Consistent formatting |
| Prefer clear data structures | Over ad hoc string-only logic |
| Add comments only where non-obvious | Don't over-comment |
| Never execute target samples | Static analysis only |
| No default network calls | Any enrichment must be explicit and optional |
| Thread-safe finding writes | Use `AddFinding`/`AddFindingDetailed` — they hold `findingsMu` |
| Thread-safe web job access | All reads/writes of `webServer.jobs` must hold `webServer.mu` (RLock for reads) |
| No backticks in `web_ui.go` | `webUIHTML` is a Go raw string literal — the embedded JavaScript uses string concatenation, **not** template literals |

---

## Testing

### Before Submitting

```bash
# from inside source go/ (where go.mod lives)
gofmt -w *.go
go test -v ./...
go vet ./...
go test -race -count=1 ./...
go build -o ../flatscan .
```

CI also runs `golangci-lint`, `govulncheck`, cross-compilation, short fuzz runs (`go test -list '^Fuzz' ./...`) and the
[browser tests](browser-tests/README.md). If a rule or detector changes, see [RULE_REGRESSION.md](RULE_REGRESSION.md) for the
baselines to review.

### Smoke Tests

```bash
# Quick smoke test
./flatscan -m quick -f README.md --report-mode minimal --no-progress --no-color

# Full output smoke test
./flatscan -m deep -f README.md \
  --report-mode Full \
  --report reports/readme.full.txt \
  --json reports/readme.json \
  --pdf reports/readme.pdf \
  --yara reports/readme.yar \
  --sigma reports/readme.sigma.yml \
  --stix reports/readme.stix.json \
  --extract-ioc reports/readme.iocs.txt \
  --no-progress --no-color
```

### Test Coverage Flow

```mermaid
graph TD
    A[Write Code] --> B[Unit Test]
    B --> C[go test -v]
    C --> D{Pass?}
    D -->|No| A
    D -->|Yes| E[go vet]
    E --> F[go test -race]
    F --> G{Clean?}
    G -->|No| A
    G -->|Yes| H[Smoke Test]
    H --> I[Ready for PR]
```

---

## Adding New Detections

### Finding Quality Guidelines

```mermaid
graph LR
    subgraph "Good Evidence ✅"
        A[Specific API Names]
        B[Specific URLs/Domains]
        C[Specific Registry Keys]
        D[Specific PE Section Names]
        E[Decoded String Content]
        F[Embedded Payload Hashes]
    end
    
    subgraph "Weak Evidence ❌"
        G["Generic word 'encrypt'"]
        H[Benign API without context]
        I[Single telemetry domain]
        J[PKI/OCSP/CRL strings]
        K[High entropy in compressed doc]
    end
```

### Steps

1. **Add clear evidence** — specific strings, APIs, or structural indicators
2. **Choose severity conservatively** — prefer `Medium` over `High` when uncertain
3. **Match existing categories** — check `signatures.go` for patterns
4. **Add MITRE tactic/technique** only when evidence supports it
5. **Add a practical recommendation** — what should the analyst do?
6. **Avoid duplicates** — `AddFinding` auto-deduplicates by title+evidence. If another finding already scores the same evidence, add both titles to one group in `score_groups.go`
7. **Add or update tests**, including a benign case that must not match

### Example

```go
func checkMyNewDetection(result *ScanResult, corpus string) {
    if strings.Contains(corpus, "suspicious_api_call") &&
       strings.Contains(corpus, "another_indicator") {
        AddFindingDetailed(result,
            "High",            // severity
            "Injection",       // category
            "Suspicious API combination detected", // title
            "Found suspicious_api_call + another_indicator", // evidence
            22,                // score
            0,                 // offset
            "Defense Evasion", // tactic
            "Process Injection", // technique
            "Review process injection capability and correlate with endpoint logs.", // recommendation
        )
    }
}
```

---

## Adding Report Features

When adding fields to the output:

```mermaid
graph LR
    A[Add field to types.go] --> B[Populate in scanner.go]
    B --> C[Render in report.go]
    B --> D[Render in pdf.go]
    B --> E[Include in json encoding]
    C --> F[Test output]
```

| Rule | Reason |
|------|--------|
| Add fields to `types.go` | Central data model |
| Populate during scan/enrichment | Keep pipeline clean |
| Render in relevant output formats | Consistent across all outputs |
| Keep JSON stable and explicit | Automation consumers depend on field names |
| Keep PDF readable for executives | Two audiences: analysts + management |

---

## Plugin Development

### Built-in Plugin

```go
func init() {
    RegisterPlugin(&myPlugin{})
}

type myPlugin struct{}

func (p *myPlugin) Name() string    { return "My Detection Plugin" }
func (p *myPlugin) Version() string { return "1.0" }

func (p *myPlugin) ShouldRun(result ScanResult, cfg Config) bool {
    return result.FileType == "PE executable"
}

func (p *myPlugin) Run(result *ScanResult, data []byte, strings []string, corpus string, cfg Config, debugf debugLogger) []PluginResult {
    // Your analysis logic here
    return nil
}
```

### JSON Plugin

Drop a `.json` file in the plugins directory:

```json
{
  "name": "Custom Detector",
  "version": "1.0",
  "checks": [
    {
      "title": "My detection",
      "severity": "Medium",
      "category": "Custom",
      "score": 10,
      "strings_any": ["indicator1", "indicator2"]
    }
  ]
}
```

---

## IOC & Rule Quality

| Guideline | Reason |
|-----------|--------|
| Run IOC triage before emitting indicators | Prevent benign infrastructure in reports |
| Keep suppression reasons auditable in JSON | Analyst transparency |
| Don't use FlatScan report text as YARA strings | Self-referential false positives |
| Don't generate Sigma selections from schema strings | Noisy and non-firing |
| Prefer payload hashes for container samples | Higher hunting value |
| Test against benign-format samples | Catch false positives |

---

## Handling Malware Samples

> ⚠️ **Do not commit live malware samples** to normal source-control history.

| Recommendation | Reason |
|----------------|--------|
| Password-protected archives | Prevent accidental execution |
| Store outside source tree | Keep repo clean |
| Clear warning labels | Prevent confusion |
| No live credentials in reports | Avoid data exposure |

---

## Commit & PR Guidelines

### Commit Scopes

```text
scanner: add Discord webhook exfiltration detection
pdf: improve MITRE matrix wrapping
yara: add generated rule export
plugin: add JSON manifest loader
web: add report-pack zip download endpoint
docs: expand usage guide
tests: cover IOC extraction
perf: parallelize format analysis
```

### Pull Request Checklist

- [ ] What changed
- [ ] Why it matters
- [ ] How it was tested
- [ ] False-positive or safety tradeoffs
- [ ] Screenshots if changing PDF/HTML layout
- [ ] `go test ./...` passes
- [ ] `go vet ./...` clean
- [ ] `go test -race ./...` clean

Open issues and pull requests at: https://github.com/Masriyan/FlatScan
