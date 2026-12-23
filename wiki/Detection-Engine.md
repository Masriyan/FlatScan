# Detection Engine

FlatScan's verdict is the output of a weighted, evidence-correlated scoring model fed by many independent static-analysis layers. This page explains how the score is built and what each layer contributes.

## How Scoring Works

1. **Per-category contributions.** Each analysis layer emits findings with a severity and a numeric weight. Contributions are aggregated per category into `score_breakdown` (a `map[string]int`), then combined into a single 0–100 `risk_score`.
2. **Multi-evidence correlation.** Independent signals that point at the same behavior are correlated. A finding backed by several distinct pieces of evidence carries a higher `confidence` and a larger `evidence_count`, and correlated clusters weigh more than isolated hits — this reduces both false negatives (one weak hit) and false positives (coincidental single strings).
3. **Evidence groups.** Findings that rest on the same evidence share one contribution: the strongest carries the points, and the others are marked `score_superseded`.
4. **Confidence & evidence count.** Findings expose `confidence` and `evidence_count` so analysts (and downstream automation) can distinguish a high-confidence, multiply-corroborated detection from a speculative one.
5. **YARA-quality false-positive guard.** A benign-context guard recognizes when a file is itself a *detection artifact* — an AV signature set, a YARA/Sigma rule pack, a sandbox, a malware-analysis tool, or a threat report — rather than live malware. When triggered it treats indicator matches as *references, not behavior*, and caps the score: at 20 for text, HTML and PDF files, and at 79 with a request for manual review for files that can run, because the same strings can be added to malware on purpose (`benign_context` records the reason, cap, and original score).

### Verdict Thresholds

| Score | Verdict | Exit code |
|-------|---------|-----------|
| `>= 80` | Malicious | 20 |
| `>= 30` (single-file) / `>= --ci-threshold` (CI) | Suspicious | 10 |
| below threshold | Clean | 0 |

## Analysis Layers

Each layer runs statically over the file's bytes — nothing is executed.

- **Format parsing** — identifies and structurally parses PE, ELF, Mach-O, APK/DEX, PDF, Office Open XML and MSIX containers, ZIP archives, npm and Python packages, scripts, and `.lnk`. VBA macros are not parsed. RAR, 7z, bzip2, xz and other gzip files are identified but not opened.
- **Package analysis** — for npm and Python packages, judges code that runs during installation, on import or from a `.pth` startup file separately from the rest, and reports data theft, reverse shells, decoded or downloaded payloads and dependency-confusion versions.
- **Linux, IoT and shell threats** — DDoS bots, router exploits, tiny static ELF stubs, fileless loaders, processes disguised as kernel threads, multi-architecture shell droppers and scripts hidden in octal escapes.
- **String extraction** — pulls ASCII/UTF-16 strings (min length via `--min-string`, default 5), surfacing suspicious tokens. Standard and deep modes also recover strings hidden under a single-byte XOR key.
- **Entropy analysis** — whole-file and regional (incremental) entropy to flag packed/encrypted regions; `entropy_assessment` and `high_entropy_regions` capture the result.
- **PE header intelligence** — ASLR/DEP/CFG posture, Rich hash, TLS callbacks, Authenticode signature state, standard imphash, section names that contradict their contents, and combined signs of packing.
- **Disassembly** — x86/x64 decoding (via the vendored in-tree `internal/x86asm`) to spot API-hashing loops, PEB walks, GetPC stubs, and anti-VM checks.
- **hashdb import resolution** — resolves API-hashed imports using ROR13/DJB2/SDBM to recover the real Windows API names an obfuscated loader calls.
- **IOC extraction, triage & categorization** — extracts URLs, domains, IPv4/IPv6, emails, hashes, CVEs, registry keys, file paths, mutexes, named pipes, and crypto wallets; triages and classifies them with per-IOC `confidence`; an allowlist (`--ioc-allowlist`) suppresses known-good values with a logged reason.
- **DGA scoring** — scores domains for algorithmic (domain-generation-algorithm) characteristics.
- **Named-family fingerprints** — matches distinctive markers of known families: RedLine, LummaC2, StealC, Vidar, Raccoon, Agent Tesla, FormBook, XLoader, AsyncRAT, Quasar, Remcos, XWorm, njRAT, and more. A named attribution requires **both** a family-name marker *and* at least one corroborating evidence group (C2 pattern, loot paths, operator strings), so neither a bare family name in an AV report nor generic stealer behavior alone will name a family. The practical consequence: a **packed or obfuscated** sample whose family name is not recoverable from strings falls back to the generic buckets ("Information stealer", "Remote access trojan") rather than being named — the attribution is withheld rather than guessed. When the false-positive guard identifies the file as a signature set or analysis tool, named attribution is withdrawn entirely and listed under `benign_context.suppressed_families`.
- **Similarity matching** — compares the sample against a JSONL corpus (`--similarity-db`) to find near-duplicates and clustered variants.
- **CAPA-style capability rules** — maps observed primitives to higher-level capabilities (persistence, injection, credential access, etc.).
- **Malware-config extraction** — recovers embedded configuration (C2 endpoints, keys, mutexes) from recognized families.
- **Recursive payload resolution** — peels layered obfuscation (base64/hex/gzip/zlib/XOR and carving) up to `--resolve-depth` (default 3, max 6), building a `payload_tree` of decoded stages. **The sample is never executed to do this — decoding is pure byte transformation.**
- **Carving** — locates embedded files by signature and reports each by offset and hash only (`--max-carves`, default 80). Nothing from the sample is written to disk.
- **Offline threat-intel enrichment** — cross-references IOCs against a local JSONL intel store (`--intel-db`); no network calls.

## Measured Detection

Detection differs a lot by format: strongest for ELF and shell scripts, weaker for encrypted PE files, JScript and npm packages, and close to zero for Office documents. The figures, false-positive rates and method are in the repository README under "Verification status" and in `Docs/audit-2026-12.md`.

## MITRE ATT&CK Mapping

Findings and capability matches are annotated with MITRE ATT&CK **tactic** and **technique** identifiers (e.g. `T1059.001` for PowerShell, `T1071.001` for web-protocol C2, `T1573.002` for asymmetric encrypted channels). These annotations flow into the terminal report, the JSON `findings[]`, the generated Sigma rule, and the STIX bundle, giving every detection a standard framework reference for triage and reporting.

Related: [Output Formats](Output-Formats) · [Rules and Plugins](Rules-and-Plugins) · [Architecture](Architecture).
