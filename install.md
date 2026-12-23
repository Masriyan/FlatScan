# Installation

Repository: https://github.com/Masriyan/FlatScan

This guide covers building, verifying, cross-compiling, and setting up a safe analysis environment for FlatScan.

---

## Table of Contents

- [Requirements](#requirements)
- [Build](#build)
- [Verify](#verify)
- [Cross-Compilation](#cross-compilation)
- [Project Structure](#project-structure)
- [Safe Lab Setup](#safe-lab-setup)
- [Troubleshooting](#troubleshooting)

---

## Requirements

| Requirement | Version | Required? |
|------------|---------|-----------|
| **Go** | 1.25+ | ✅ Yes (the module's Go directive is `go 1.25.0`). Tested on Go 1.27.5 |
| **OS** | Linux, macOS, or Windows | ✅ Yes — see the tested-platform note below |
| **Network** | none | ❌ No — `go.mod` requires nothing and there is no `go.sum`, so the build works offline and air-gapped (`GOPROXY=off go build`) |
| **Terminal** | Any shell | ✅ Yes |
| `file` | any | Optional — `--external-tools` |
| `exiftool` | any | Optional — `--external-tools` |
| `rabin2` | any | Optional — `--external-tools` |
| `jadx` | any | Optional — `--external-tools` |
| `apktool` | any | Optional — `--external-tools` |
| `yara` | any | Optional — validate generated `.yar` |
| `sigmac` | any | Optional — validate generated `.sigma.yml` |

> **FlatScan builds offline with an installed Go toolchain.** The pure-Go disassembler from `golang.org/x/arch` is checked into `source go/internal/x86asm`; `go build` does not download it and does not require cgo or native libraries.

> **Use a current Go release for binaries you share.** Go 1.25 is the oldest version that compiles FlatScan, but its first release has known standard-library vulnerabilities.

---

## Build

> **Source layout:** FlatScan's Go sources and `go.mod` live in the **`source go/`** directory (note the space in the folder name). Run every `go` command — build, test, vet — from inside that directory. The examples below emit the binary to the repository root (`-o ../flatscan`) so it sits alongside `rules/` and `plugins/`.

### Clone and Build

```bash
git clone https://github.com/Masriyan/FlatScan
cd "FlatScan/source go"
go build -o ../flatscan .
```

### Build With Version Tag

```bash
go build -ldflags "-X main.version=0.10.2" -o ../flatscan .
```

### Restricted Build Cache

If the default Go build cache is restricted:

```bash
GOCACHE=/tmp/flatscan-go-build go build -o ../flatscan .
```

### Build Flow

```mermaid
graph LR
    A[Clone Repository] --> B["cd source go/"]
    B --> C[go build]
    C --> D[flatscan binary]
    D --> E[go test]
    E --> F{All Pass?}
    F -->|Yes| G[Ready to Use]
    F -->|No| H[Check Errors]
```

---

## Verify

### Run Tests

```bash
go test -v ./...
```

Expected output:

```text
=== RUN   TestExtractIOCs
--- PASS: TestExtractIOCs (0.00s)
=== RUN   TestDetectFileType
--- PASS: TestDetectFileType (0.00s)
    --- PASS: TestDetectFileType/pe (0.00s)
    --- PASS: TestDetectFileType/elf (0.00s)
    --- PASS: TestDetectFileType/pdf (0.00s)
    --- PASS: TestDetectFileType/zip (0.00s)
    --- PASS: TestDetectFileType/java-class (0.00s)
...
PASS
ok      flatscan        0.007s
```

Expected result: all tests pass. Two optional corpus tests are skipped unless you configure them.

### Run Race Detector

```bash
go test -race -count=1 ./...
```

### Run Vet

```bash
go vet ./...
```

### Check Binary

```bash
./flatscan --version
./flatscan --help
```

Expected version:

```text
FlatScan 0.10.2
```

### Launch the Web GUI (optional smoke test)

```bash
./flatscan --web          # then open http://localhost:5000
```

The server binds to `127.0.0.1` only and prints a no-authentication warning on startup. Press `Ctrl+C` to stop it.

### Verification Checklist

All commands below run from inside `source go/` (the binary lands at the repo root via `-o ../flatscan`).

| Check | Command | Expected |
|-------|---------|----------|
| Build | `go build -o ../flatscan .` | No errors |
| Tests | `go test ./...` | Pass (see note below) |
| Vet | `go vet ./...` | No warnings |
| Version | `../flatscan --version` | `FlatScan 0.10.2` |
| Help | `./flatscan --help` | Usage text incl. `WEB` section |
| Web GUI | `./flatscan --web` | Prints listening URL; serves UI on `127.0.0.1:5000` |

> **Note:** The full suite (**243 test functions**, 479 passing cases including subtests, across 42 `*_test.go` files — covering IOC categorization, correlation, family fingerprints, similarity matching, capability rules, package analysis, Linux and shell detections, scoring groups, web limits, and the false-positive regression corpora) passes and the race detector is clean. The pre-existing data race in `parallelRun` (tracked in 0.6.0) and the `TestRenderHTMLReport` drift were both fixed in 0.7.0. See [QC_REPORT.md](QC_REPORT.md) for the full audit history.

---

## Cross-Compilation

FlatScan cross-compiles to any Go-supported platform. Run these from inside `source go/`:

```bash
# Linux AMD64
GOOS=linux GOARCH=amd64 go build -o ../flatscan-linux-amd64 .

# Linux ARM64
GOOS=linux GOARCH=arm64 go build -o ../flatscan-linux-arm64 .

# Windows AMD64
GOOS=windows GOARCH=amd64 go build -o ../flatscan.exe .

# macOS Apple Silicon
GOOS=darwin GOARCH=arm64 go build -o ../flatscan-darwin-arm64 .

# macOS Intel
GOOS=darwin GOARCH=amd64 go build -o ../flatscan-darwin-amd64 .
```

### Platform Feature Matrix

| Feature | Linux | macOS | Windows |
|---------|-------|-------|---------|
| Core scanning | ✅ | ✅ | ✅ |
| Colorized output | ✅ | ✅ | ✅ (ANSI terminals) |
| Watch mode | ✅ | ✅ | ✅ |
| External tools | ✅ | ✅ | Partial |

> **Note:** On every platform FlatScan first copies the input to a private read-only snapshot in the temporary directory, then hashes and parses that copy. Allow free temporary space equal to the file size, up to the 1 GiB input limit.

### Tested platforms

Being precise about what is *measured* versus what is *supported*:

| Platform | Status |
|----------|--------|
| **Fedora Linux 45** (x86_64, kernel 7.3.9, Go 1.27.5) | Verified 2026-12-23: build, `go vet`, `gofmt`, full test suite, race detector and browser tests pass. `golangci-lint` 2.16.0 (0 issues), `govulncheck` (no findings) |
| **Ubuntu** (`ubuntu-latest`) | Build and test matrix entry |
| **macOS** (`macos-latest`) | Build and test matrix entry |
| **Windows** (`windows-latest`) | Build and test matrix entry; has partial `--external-tools` support |

The hosted matrix describes configured CI jobs. Check the latest Actions run for the actual result on each platform. The Fedora row documents a local verification run.

### Install Globally (Optional)

Linux/macOS:

```bash
sudo install -m 0755 flatscan /usr/local/bin/flatscan
flatscan --help
```

Or run from the project directory:

```bash
./flatscan --help
```

---

## Project Structure

All `.go` files and `go.mod` live under `source go/`; the diagram groups them by role.

```mermaid
graph TD
    subgraph "source go/ — Core"
        main.go
        scanner.go
        types.go
    end
    
    subgraph "Analysis Engine"
        signatures.go
        ioc.go
        ioc_triage.go
        entropy.go
        strings_extract.go
        decode.go
        formats.go
        pe_intel.go
        dga.go
        dotnet.go
        falsepositive.go
        apk.go
        package_analysis.go
        native_threats.go
        shell_threats.go
        pe_structure.go
        score_groups.go
    end
    
    subgraph "Architecture"
        plugin.go
        rules.go
        parallel.go
        cache.go
        logger.go
        scan_snapshot.go
    end
    
    subgraph "Output"
        report.go
        pdf.go
        html.go
        yara.go
        sigma.go
        stix.go
    end
    
    subgraph "Modes"
        interactive.go
        batch.go
        watch.go
        web.go
    end
```

### Full Directory Layout

```text
.
├── source go/                  # Go module — ALL source + go.mod (build from here)
│   ├── go.mod                  # module flatscan
│   ├── main.go                 # CLI entry point, flag parsing
│   ├── scanner.go              # Core analysis pipeline
│   ├── types.go                # Data structures (ScanResult, Finding, etc.)
│   ├── interactive.go          # Interactive wizard and shell modes
│   ├── batch.go                # --dir batch scanning
│   ├── watch.go                # --dir --watch monitoring
│   ├── parallel.go             # Concurrent pipeline executor
│   ├── plugin.go               # Plugin interface and registry
│   ├── cache.go                # SHA256-based scan result cache
│   ├── logger.go               # Structured leveled logging
│   ├── scan_snapshot.go        # Private read-only copy of the input, hashed once
│   ├── format_budget.go        # Shared work limits for format parsers
│   ├── color.go                # ANSI terminal colorization
│   ├── progress.go             # Progress bar renderer
│   ├── splash.go               # Startup banner
│   ├── platform.go             # Platform detection helpers
│   │
│   ├── signatures.go           # Behavioral signature detection
│   ├── ioc.go                  # IOC extraction engine
│   ├── ioc_triage.go           # IOC deduplication and suppression
│   ├── entropy.go              # Shannon entropy analysis
│   ├── strings_extract.go      # String extraction (ASCII + UTF-16LE)
│   ├── decode.go               # Base64/hex/URL decoder
│   ├── formats.go              # File type detection + PE/ELF/Mach-O parsers
│   ├── pe_intel.go             # PE Header Intelligence (mitigations, Rich hash, TLS, Authenticode)
│   ├── dga.go                  # DGA domain scorer (lexical model)
│   ├── dotnet.go               # .NET managed-code detection
│   ├── falsepositive.go        # Detection-artifact false-positive guard
│   ├── apk.go                  # Android APK/DEX analysis
│   ├── package_analysis.go     # npm and Python package analysis
│   ├── native_threats.go       # Linux, IoT and implant detections
│   ├── shell_threats.go        # Shell dropper detection
│   ├── pe_structure.go         # Signs of packing, misnamed PE sections
│   ├── imphash.go              # Standard PE imphash
│   ├── xor_strings.go          # Strings hidden under a single-byte XOR key
│   ├── score_groups.go         # Findings that share one score contribution
│   ├── carve.go                # Safe embedded file carving
│   ├── config_extract.go       # Crypto/config artifact extraction
│   ├── family.go               # Malware family classifier
│   ├── similarity.go           # Similarity hash generation
│   ├── expert.go               # Malware profile enrichment
│   ├── rules.go                # Custom rule pack engine
│   ├── external_tools.go       # Optional external tool integration
│   │
│   ├── report.go               # Text report renderer
│   ├── pdf.go                  # PDF report generator
│   ├── html.go                 # HTML report generator
│   ├── yara.go                 # YARA rule generator
│   ├── sigma.go                # Sigma rule generator
│   ├── stix.go                 # STIX 2.1 bundle generator
│   ├── case_report_pack.go     # Report pack + case database
│   │
│   ├── web.go                  # --web HTTP server, scan jobs, API handlers
│   ├── web_ui.go               # Embedded single-page web GUI (HTML+CSS+JS)
│   ├── web_worker.go           # Separate worker process per web scan
│   ├── web_limits.go           # Job, response and download limits
│   │
│   ├── *_test.go               # Test suite (42 files)
│   └── internal/x86asm/        # Vendored disassembler
│
├── flatscan                    # built binary (gitignored; emit here via -o ../flatscan)
├── plugins/                    # Example plugin packs
│   └── android-risk.rule
├── rules/                      # Example rule packs
│   ├── credential-theft.rule
│   ├── network-c2.rule
│   ├── persistence-evasion.rule
│   ├── reconnaissance.rule
│   └── starter.rule
├── reports/                    # Report output dir (gitignored) + published reference pack
│   └── vidar.exe.pack/         # One full deep-scan pack: 10 output formats + README
├── browser-tests/              # Playwright tests for the web GUI
├── wiki/                       # Documentation set
├── Docs/                       # Audit report, research notes, slides
├── Images/                     # Banner / screenshots
├── tools/                      # Optional external tools (jadx, sigmac); not in the repository
│
├── README.md
├── install.md
├── usage.md
├── contributing.md
├── security.md
├── roadmap.md
├── USECASE.md
├── RULE_REGRESSION.md          # Rule and scoring regression tests
├── QC_REPORT.md
├── flatscan_qa_report.md
└── changelog.md
```

---

## Safe Lab Setup

```mermaid
graph TD
    subgraph "Recommended Lab Architecture"
        VM[Isolated VM] --> SNAP[Snapshot Before Analysis]
        SNAP --> SCAN[Run FlatScan]
        SCAN --> REPORT[Reports Directory]
        SCAN --> SAMPLES[Sample Storage]
        
        REPORT -.->|separate| SAMPLES
        VM -.->|no shared folders| HOST[Host Machine]
        VM -.->|no internet| PROD[Production Network]
    end
```

| Recommendation | Reason |
|----------------|--------|
| Isolated VM with snapshots | Revert after analysis sessions |
| No shared clipboard/folders | Prevent accidental sample escape |
| No direct production network access | Contain potential C2 callbacks |
| Dedicated sample storage directory | Organized and isolated |
| Password-protected archives | Safe sample transfer |
| Separate output directory for reports | Keep reports away from malware |

FlatScan does not execute the target file, but sample handling still requires care.

---

## Troubleshooting

| Issue | Solution |
|-------|----------|
| `go: cannot find main module` | Ensure you're in the FlatScan directory |
| Build cache errors | Use `GOCACHE=/tmp/flatscan-go-build` |
| `permission denied` | Check file permissions on the binary |
| `input exceeds ... scan limit` | Files larger than 1 GiB are rejected |
| No space left while scanning | The input is copied to the temporary directory first; set `TMPDIR` to a larger disk |
| `--watch` without `--dir` | Watch mode requires `--dir` flag |
| Color codes in pipe output | Use `--no-color` when piping output |
