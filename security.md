# Security Policy

Repository: https://github.com/Masriyan/FlatScan

FlatScan is a malware-analysis utility. Security handling matters both for the tool itself and for the samples analyzed with it.

---

## Table of Contents

- [Security Scope](#security-scope)
- [Threat Model](#threat-model)
- [Reporting Security Issues](#reporting-security-issues)
- [Safe Malware Handling](#safe-malware-handling)
- [Static Analysis Disclaimer](#static-analysis-disclaimer)
- [Output Security](#output-security)
- [IOC Safety](#ioc-safety)
- [Web GUI Security](#web-gui-security)
- [Network Behavior](#network-behavior)
- [Dependency Policy](#dependency-policy)
- [Responsible Use](#responsible-use)

---

## Security Scope

Security reports may include:

| Category | Examples |
|----------|---------|
| **Unsafe Sample Handling** | Any behavior that could execute a target sample |
| **Parser Crashes** | Panics or crashes on malformed files |
| **Resource Exhaustion** | Crafted samples causing excessive memory or CPU |
| **Unsafe File Writes** | Incorrect output paths or unsafe file operations |
| **Data Exposure** | Report generation exposing unintended data |
| **IOC Triage Errors** | Benign infrastructure emitted as blocking indicators |
| **Future Dependency Issues** | Vulnerabilities in any added dependencies |

> **FlatScan is intended to perform static analysis only.** Any behavior that executes a target sample is considered a **critical security issue**.

---

## Threat Model

```mermaid
graph TD
    subgraph "Attack Surface"
        A[Malformed PE Files] -->|Parser bugs| B[Scanner Crash]
        C[Archive Bombs] -->|Memory exhaustion| D[OOM Kill]
        E[Crafted Strings] -->|Regex DoS| F[CPU Spin]
        G[Path Traversal] -->|File carving| H[Unexpected Writes]
    end
    
    subgraph "Mitigations"
        B --> I[Panic Recovery]
        D --> J["--max-analyze-bytes Cap"]
        F --> K[String Length Limits]
        H --> L[No Disk Extraction]
    end
    
    subgraph "Out of Scope"
        M[Sample Execution]
        N[Network Enrichment]
        O[Sandbox Escapes]
    end
    
    style M fill:#e94560,color:#fff
    style N fill:#e94560,color:#fff
```

### Mitigations

| Threat | Mitigation |
|--------|-----------|
| **Input changes during a scan** | The file is copied once to a private read-only snapshot; hashes and parsers use that copy, and a file that changes while being copied is rejected |
| **Malformed input crashes** | `recover()` in scan pipeline, graceful error reporting |
| **Memory exhaustion** | 1 GiB input limit, `--max-analyze-bytes` cap (default 256MB), `--max-archive-files` (500), `--max-carves` (80) |
| **Regex DoS** | String extraction limits (30K–250K by mode), min-string-length filter |
| **Archive bombs** | Entry count and unpacked-size limits (npm and Python packages: 20,000 entries, 512 MB unpacked), no recursive extraction to disk |
| **Path traversal** | Safe carving reports offsets only — no file extraction; web upload filenames sanitized to stay inside a per-job temp dir |
| **Sensitive data leakage** | Reports contain extracted strings — treated as incident artifacts |
| **Web upload abuse** | `--web` binds `127.0.0.1` only, caps uploads at 256 MB, runs each scan in a separate worker process with a 5-minute limit, isolates each job in a temp dir, and reaps it after 30 minutes (see [Web GUI Security](#web-gui-security)) |

---

## Reporting Security Issues

Report issues through: https://github.com/Masriyan/FlatScan

> ⚠️ **If the issue includes sensitive details**, do not post live malware, private tokens, credentials, victim data, or exploit payloads publicly. Provide a minimal reproducer when possible.

### Response Process

```mermaid
graph LR
    A[Report Filed] --> B[Triage]
    B --> C{Severity?}
    C -->|Critical| D[Immediate Fix]
    C -->|High| E[Next Release]
    C -->|Medium/Low| F[Tracked Issue]
    D --> G[Advisory Published]
    E --> G
```

---

## Safe Malware Handling

### Recommended Analyst Workflow

```mermaid
graph TD
    subgraph "Safe Analysis Workflow"
        A[Receive Sample] --> B[Transfer via Password Archive]
        B --> C[Import to Isolated VM]
        C --> D[Snapshot VM State]
        D --> E[Run FlatScan]
        E --> F[Review Reports]
        F --> G{Verdict?}
        G -->|Malicious| H[Escalate + Contain]
        G -->|Suspicious| I[Sandbox Analysis]
        G -->|Clean| J[Document + Archive]
        H --> K[Revert VM Snapshot]
        I --> K
        J --> K
    end
```

| Recommendation | Reason |
|----------------|--------|
| Use an isolated VM | Prevent host compromise |
| Keep VM snapshotted | Revert after analysis |
| Disable shared clipboard/folders | Prevent sample escape |
| Don't run samples on production hosts | Contain risk |
| Dedicated sample storage directory | Organization |
| Don't open samples with GUI tools | Prevent active content execution |
| Password-protect shared samples | Prevent accidental execution |
| Separate reports from raw samples | Prevent confusion |

---

## Static Analysis Disclaimer

FlatScan does **not** execute target samples. It reads bytes and parses metadata. However:

| Limitation | Impact |
|-----------|--------|
| **File parsers can have bugs** | Malformed inputs might trigger unexpected behavior |
| **Malformed inputs can consume resources** | High memory or CPU usage possible |
| **Static analysis can miss behavior** | Environment-gated, packed, or staged malware won't be detected |
| **Clean report ≠ clean file** | A low-score report is NOT proof the file is benign |

> **Use FlatScan as one component** in a broader workflow that includes sandboxing, reverse engineering, endpoint telemetry, network monitoring, and threat intelligence.

### Analysis Confidence Hierarchy

```mermaid
graph BT
    A["Static Analysis<br/>(FlatScan)"] -->|complements| B["Dynamic Sandbox<br/>(ANY.RUN, Joe Sandbox)"]
    B -->|complements| C["Reverse Engineering<br/>(IDA, Ghidra)"]
    C -->|complements| D["Endpoint Telemetry<br/>(EDR Logs)"]
    D -->|complements| E["Network Analysis<br/>(PCAP, DNS)"]
    E -->|complements| F["Threat Intelligence<br/>(STIX, YARA)"]
```

---

## Output Security

### Sensitive Content in Reports

Generated reports may contain:

```mermaid
mindmap
  root((Report<br/>Contents))
    Network IOCs
      C2 URLs
      Webhook Tokens
      API Endpoints
    File Artifacts
      Registry Keys
      Internal Paths
      Embedded Strings
    Identity
      MSIX Publisher
      Certificate Metadata
      Package Names
    Technical
      Payload Hashes
      Carved Offsets
      Decoded Secrets
```

> ⚠️ **Handle reports as sensitive incident artifacts.** Do not publish reports without reviewing them for exposed tokens or victim-specific data.

### Output Format Security

| Format | Risk | Mitigation |
|--------|------|-----------|
| **PDF** | May contain clickable malicious URLs | Don't click links from malware reports on production systems |
| **HTML** | May contain URLs in IOC cards | Static HTML — no JavaScript execution of URLs |
| **STIX** | Contains IOC indicators | Review before feeding to automated blocklists |
| **YARA** | May contain sensitive strings | Review before deploying to production |
| **Sigma** | May contain detection logic | Review field names against your SIEM schema |
| **JSON** | Complete scan data | Contains all extracted strings and IOCs |

---

## IOC Safety

### IOC Suppression Pipeline

```mermaid
graph TD
    A[Extracted IOCs] --> B{Built-in Triage}
    B -->|PKI/OCSP/CRL| C[Suppressed]
    B -->|XML Schema/OID| C
    B -->|Loopback/Broadcast| C
    B -->|Clean| D[Active IOCs]
    
    E["--ioc-allowlist"] --> F{User Triage}
    D --> F
    F -->|Match| C
    F -->|Clean| G[Report IOCs]
    
    C --> H["suppression_log<br/>(auditable in JSON)"]
```

### Before Using IOC Exports for Blocking

| Step | Action |
|------|--------|
| 1 | Review `iocs.pe_hashes` first — embedded payload hashes are highest value |
| 2 | Review suppressed values if you need certificate or publisher pivoting |
| 3 | Extend suppression with `--ioc-allowlist` for your environment |
| 4 | **Never** block schema, OCSP, CRL, or cert-provider domains without independent malicious context |

---

## Web GUI Security

The `--web` mode (0.6.0+) runs a small local HTTP server. It is designed as a **single-user, localhost-only** tool and deliberately ships **without authentication**. Understand the model before using it.

### Design and controls

| Control | Behavior |
|---------|----------|
| **Loopback bind** | The server listens on `127.0.0.1:<port>` only — it is not reachable from other hosts by default. |
| **No authentication** | There is no login. A warning is printed on every startup. Anyone able to reach the port can scan and download. |
| **Host and Origin checks** | Requests must be addressed to a loopback name, and cross-origin POSTs are refused. This blocks DNS rebinding. |
| **No CORS** | No `Access-Control-Allow-*` headers are emitted; browsers block cross-origin script access. |
| **Response headers** | Every response sets `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store` and a Content-Security-Policy that blocks external resources. Inline script is allowed because the UI is a single file. |
| **Per-job isolation** | Each upload and all its generated artifacts are written into a dedicated `os.MkdirTemp` directory. Generated files stay inside it, and case-database writes are disabled in web mode. |
| **Filename sanitization** | `safeFileName` strips path separators, `..` traversal, control characters, and quotes — preventing directory escape and `Content-Disposition` header injection. |
| **Upload cap** | Uploads are limited to 256 MB via `http.MaxBytesReader`; multipart spill files are removed once the upload is copied out. |
| **Automatic cleanup** | A background reaper deletes finished jobs and their temp directories ~30 minutes after completion. At most 12 jobs are kept; the oldest finished job is removed first. |
| **Work limits** | Two scans run at a time and four wait. Results are limited to 8 MB and artifacts to 64 MB per job. |
| **Crash containment** | Each scan runs in its own worker process; a crash or timeout fails that one job, not the server. The worker is not an OS sandbox. |

### Operator guidance

| ✅ Do | ❌ Don't |
|-------|---------|
| Run it on your own analysis workstation/VM | Bind or port-forward it to a shared or public network |
| Keep the default `127.0.0.1` bind | Place it behind a reverse proxy without adding authentication |
| Treat downloaded reports as incident artifacts | Assume uploads are private to you on a multi-user host |

> The web GUI does not add network *enrichment* — it does not contact any external service. It only serves the local analysis engine over loopback HTTP.

---

## Network Behavior

| Version | Network Activity |
|---------|-----------------|
| **Current (0.10.2)** | **No external network activity at runtime.** All analysis is local and static. The optional `--web` mode serves a UI over **loopback HTTP only** (`127.0.0.1`) and makes no outbound connections. The vendored `internal/x86asm` disassembler is pure Go and in-tree — it adds no runtime network or native-library behavior, and nothing is fetched at build time. |
| **Future** | Any enrichment features will be explicitly opt-in, clearly documented, safe for sensitive data, and easy to disable in offline environments. |

---

## Dependency Policy

```mermaid
graph LR
    A["Current: stdlib + 1 vendored package"] --> B{Adding New?}
    B -->|Must| C[Well-maintained library]
    B -->|Must| D[Pinned versions]
    B -->|Must| E[Documented rationale]
    B -->|Must| F[Parser/archive libraries reviewed carefully]
```

The project uses **the Go standard library and nothing else that is fetched**: `go.mod`
requires no modules and there is no `go.sum`, so no code is downloaded at build time and the
supply chain is exactly what is checked into this repository. The one piece of third-party
code is `internal/x86asm`, an unmodified vendored copy of `golang.org/x/arch/x86/x86asm`
(BSD-3-Clause, the Go team's own architecture package, used by the 0.8.0 disassembly engine),
reviewable in-tree and attributed in `internal/x86asm/LICENSE`. The build stays **cgo-free**.
If further dependencies are added:

| Requirement | Reason |
|-------------|--------|
| Well-maintained libraries | Ongoing security patches |
| Pinned versions | Reproducible builds |
| Documented rationale | Clear need for the dependency |
| Careful review of parser libraries | Parser bugs are the primary attack surface |

---

## Responsible Use

FlatScan is intended for:

| ✅ Approved Use | ❌ Prohibited Use |
|----------------|-----------------|
| Defensive malware analysis | Improving malware deployment |
| Incident response | Evasion development |
| Threat hunting | Unauthorized system access |
| Security education | Offensive operations without authorization |
| Blue team operations | Data exfiltration |

> **Do not use FlatScan to improve malware deployment, evasion, or unauthorized activity.**
