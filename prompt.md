# FlatScan — Comprehensive Audit & Remediation Prompt

> **Target:** FlatScan static malware-analysis engine (Go 1.25, module `flatscan`, currently v0.10.2)
> **Repo:** https://github.com/Masriyan/FlatScan
> **Audience for this prompt:** an autonomous coding agent (e.g. Opencode) with a shell, the Go 1.25 toolchain, and write access to a working copy of the source tree.
> **Deadline context:** this tool ships at Black Hat Arsenal India 2026 (29 Oct 2026). Prioritize the two release-blocking items first; everything else strengthens credibility but does not gate the demo.

---

## 0. Ground rules (read before touching code)

1. **Never execute analysed samples.** FlatScan is static-only by design. No stage may run, load, or `exec` a target file. Preserve this invariant in every change.
2. **Do not add runtime/system/cgo dependencies.** Exactly one external Go module is permitted (`golang.org/x/arch`, already present). If you believe a new dependency is warranted, stop and flag it in your report instead of adding it.
3. **No true-positive regression.** The whole point of the recent work is precision. Every change must keep the known-good verdicts intact. Treat the sample corpus (see Task B4) as the regression gate: real malware must stay malicious, catalog/tool artifacts must stay capped.
4. **Work in small, reviewable commits**, one logical fix per commit, each with a message that states *what* and *why*. Never squash a behavior change into a "cleanup" commit.
5. **After every task, run the verification block (Section 4) and paste the output into your progress log.** A task is not done until `go build`, `go vet`, `gofmt -l`, `go test -race`, and `golangci-lint run` all pass at or above the baseline.
6. **When a finding is a judgment call** (e.g. changing the scoring curve), implement it behind a flag or make it opt-in, and document the rationale — do not silently change analyst-facing verdicts.

---

## 1. Baseline — reproduce the current state first

Before changing anything, establish the baseline so you can prove you didn't regress. Run and record:

```bash
go build -o /tmp/flatscan .
go vet ./...
gofmt -l .
go test -race ./...
go test -cover ./...            # record the % (baseline ≈ 44.6%)
golangci-lint run ./... | tee /tmp/lint-baseline.txt
grep -oE '\([a-z]+\)$' /tmp/lint-baseline.txt | sort | uniq -c | sort -rn
```

**Known baseline (verified 2026-08-12, v0.10.2):**
- `go build`, `go vet`, `gofmt -l`, `go test -race` — all clean.
- Coverage ≈ **44.6%**.
- `golangci-lint` — **184 issues**: errcheck 129, gosec 30, staticcheck 15, unused 7, errorlint 2, ineffassign 1.

Your job is to drive the lint count toward zero *without* suppressing real signal, raise coverage on the new modules, and close the structural gaps below. Record the delta after each task.

---

## 2. PRIORITY A — Release blockers (do these first)

### A1. Panic isolation in the batch worker  ★ highest impact

**Problem.** `batch.go` runs `RunConfiguredScan` inside a per-file worker goroutine with **no `recover()`**. FlatScan's entire job is parsing untrusted files, and it now has byte-level parsers (`disasm.go`, `pe_intel.go`, `lnk.go`, `pdf_document.go`, `apk.go`) that index into attacker-controlled data. A single crafted sample that triggers an out-of-range index panics the whole process and **destroys every result in the batch** — an analyst running `--dir ./10000-samples` overnight can wake up to nothing because of one malformed file at minute 30.

**Fix.**
- Wrap the body of each batch worker goroutine in a `defer func(){ recover() }()` that converts a panic into a `batchResult{FileName: name, Error: "panic: <v>"}` for **that file only**, so the remaining files still scan and still report.
- Capture a short stack (`runtime/debug.Stack()`) into the debug log when a panic is recovered, so crashes are diagnosable.
- Apply the same guard to **any** goroutine that calls a parser: watch mode (`watch.go`), interactive mode, and the internal `parallelRun` stages in `scanner.go`. Web mode already recovers (`web.go:340`) — bring batch/watch/CLI to parity.
- Add a regression test: feed a fixture that deterministically panics one parser and assert the batch completes with that one file marked `Error` and the others `ok`.

**Acceptance:** a batch containing one panic-inducing fixture returns N-1 successful results + 1 error row, exit code reflects "completed with errors", and `go test -race` stays clean.

---

### A2. Fix the "zero-dependency" claim across code, docs, and Arsenal materials

**Problem.** `go.mod` now requires `golang.org/x/arch v0.28.0` (used by `disasm.go` for x86 decoding). Adding it was the *right* engineering call — a pure-Go, no-cgo disassembler beats hand-rolling an x86 decoder. But the README badge, the Arsenal talk title, and in-code comments (e.g. `watch.go:87` "the zero-dependency constraint") still say **zero-dependency**. A reviewer will `cat go.mod` and the mismatch reads as a credibility gap.

**Fix — pick ONE and apply it consistently everywhere:**
- **Option 1 (recommended): reframe honestly.** Replace "zero-dependency" with an accurate, still-strong claim: *"no cgo, no runtime/system dependencies, a single pure-Go module (`golang.org/x/arch`), statically linked."* Update: README badge + prose, `changelog.md`, the Arsenal title/abstract if it uses the phrase, and every in-code comment that asserts zero deps.
- **Option 2: restore the invariant.** Gate the disassembly pass behind a build tag (e.g. `//go:build disasm`) so the default build is pure stdlib and the x/arch dependency is opt-in. Only choose this if keeping the literal claim is worth losing disasm from default builds.

**Acceptance:** `grep -rin "zero.depend" .` returns only accurate statements (or nothing), and the dependency posture stated in README/talk matches `go.mod` exactly.

---

## 3. PRIORITY B — Correctness, robustness, precision

### B1. Integer-overflow hardening in the parsers (gosec G115)

**Problem.** 30 `G115` findings flag `uint64→uint32` / `int→uint` truncations in code that reads **attacker-controlled file fields**: `formats.go` (ELF/Mach-O section `Addr`/`Offset`/`Size`), `pe_intel.go:206`, `carve.go:86-87`, `disasm.go`, `apk.go:729`, `web.go:639`. A malformed section header whose 64-bit size truncates to a small uint32 can drive wrong offsets and, combined with slice indexing, feed A1's panic surface.

**Fix.** For each conversion in a parser path, add an explicit bounds/sanity check *before* the conversion (reject or clamp values that exceed the buffer length or the field's valid range), then convert. Do **not** blanket-suppress G115 in `.golangci.yml` — these live in exactly the code that must be defensive. Where a conversion is provably safe (bounded loop index, known-small constant), annotate with a narrow `//nolint:gosec // G115: bounded by len(data) checked above` and a one-line reason.

**Acceptance:** every remaining G115 is either eliminated by a real check or carries a specific, justified nolint; no parser converts an unvalidated attacker field.

---

### B2. Scoring — replace additive+hard-cap with diminishing returns

**Problem.** `FinalizeRisk` (`scanner.go`) sums all finding scores and hard-caps at 100. Three Critical findings (105→100) score identically to ten. In the top band — exactly where analysts need "clearly ransomware" vs "maybe ransomware" separation — the score saturates and loses discriminative power. The FP guard (`BenignContext` cap) is currently the *only* non-additive mechanism; the core curve is naive.

**Fix.**
- Introduce **per-category diminishing returns**: within a category, the n-th finding contributes `score * decay^(n-1)` (tune `decay`, e.g. 0.6). This keeps a single strong signal meaningful while preventing ten medium strings in one category from pinning the score.
- Keep the existing severity weights (Critical 35 / High 22 / Medium 10 / Low 3) and the `BenignContext` cap.
- Preserve the verdict bands (≥80 / ≥55 / ≥30 / ≥10) but re-tune thresholds against the corpus (B4) so the known-good verdicts are unchanged.
- Emit both the raw additive sum and the curved score in JSON (`score_raw`, `risk_score`) for transparency.

**Acceptance:** every corpus sample keeps its expected verdict band; two same-band samples with different evidence depth now produce distinguishable scores; the change is documented in `changelog.md`.

---

### B3. Finding dedup: O(n²) under the mutex → O(1)

**Problem.** `addFindingStruct` (`scanner.go`) linear-scans all existing findings on every insert, *inside* `findingsMu.Lock()`. For samples with hundreds–thousands of findings (catalogs, many-section packers) this is O(n²) and holds the mutex during the scan, throttling the very parallelism FlatScan advertises.

**Fix.** Maintain a `map[string]struct{}` keyed on a cheap composite of `Title+"\x00"+Evidence` (or a hash of it) for O(1) dedup. Update it under the same lock. Keep insertion order stable (the map is only for the seen-check; the slice remains the ordered store).

**Acceptance:** dedup behavior is identical (same findings kept/dropped), a benchmark on a synthetic 5,000-finding result shows the mutex hold time drop from quadratic to linear, `go test -race` clean.

---

### B4. Test the untested modules — and lock the FP guard with a corpus regression

**Problem.** These modules ship logic but have **no `_test.go`**: `deobfuscate.go`, `script.go`, `lnk.go`, `hashdb.go`, `intel.go`, `dotnet.go`, `falsepositive.go`. These are the highest-drift, highest-risk files: `hashdb` (API-hash tables — easy to get wrong), `lnk` (binary struct parsing — panic-prone, feeds A1), and `falsepositive` (the FP guard — a silent change here breaks the precision that headlines the Arsenal talk).

**Fix.**
- Add table-driven unit tests for each listed module. Minimum bar: one positive fixture, one negative fixture, one malformed/truncated fixture per module (the malformed case also exercises A1's guarantee that parsers don't panic).
- **Build a corpus regression harness** for the FP guard specifically: a checked-in table of `{fixture, expected_verdict_band, expected_benign_context bool}` covering the documented cases — real malware (APK loader, two stealers, packed .NET, banker) must stay malicious; catalog/tool artifacts (including FlatScan's own binary) must cap to the low band. Run it in CI. This is the automated proof behind the "False-Positive Guard" claim.
- Do **not** commit live malware. Use synthetic fixtures, defanged byte-pattern stubs, or hashes-plus-expected-scores where the bytes can't be shared. Document how a maintainer regenerates fixtures.

**Acceptance:** coverage rises meaningfully above the 44.6% baseline (target the new modules specifically); the FP-guard corpus test runs green in CI and fails loudly if a future change flips a known verdict.

---

### B5. errcheck triage (129 findings) — separate real bugs from noise

**Problem.** 129 unchecked errors. Most are `fmt.Fprintf`/`Fprintln` to stdout/stderr (benign) — but some are `Close()` on **files being written**, where a dropped error means a silently truncated report or rule pack.

**Fix.**
- **Real bugs first:** audit every `Close()` / `Sync()` / `Write()` on an *output* file (report writers, cache in `cache.go`, `case_report_pack.go`, `html.go`, `sigma.go`, `stix.go`, `yara.go`, `pdf.go`). A failed close on a written file must surface as an error to the caller, not vanish. (`cache.go` already does this correctly at line ~102 — use it as the pattern.)
- **Benign console writes:** wrap in an explicit ignore helper or add a scoped `//nolint:errcheck // console output` so intent is visible and the real cases don't drown. Do not globally disable errcheck.

**Acceptance:** no unchecked error remains on a write-path to a persisted artifact; remaining errcheck exemptions are explicit and justified.

---

### B6. staticcheck + unused cleanup (22 findings — quick wins)

Your own `.golangci.yml` comments say these should be caught. Clear them:
- **unused (7):** remove dead `bg*` color constants (`color.go:25-30`) and the unused `findingTechniques` (`pdf.go:1091`). Confirm nothing references them first.
- **staticcheck (15):** apply De Morgan simplifications (`pdf.go:1176`, `rules.go:119`, `sigma.go:167`), drop `fmt.Sprintf` calls with no format verbs (`main.go:705-707`), replace the manual append loop with variadic append (`payload_resolve.go:162`), lift the loop-invariant condition (`pe_intel.go:212`), fix the empty branch (`scanner_test.go:868`), and escape the U+202E literal as `\u202e` in the test (`masquerade_test.go:24`) — note the RTL-override char is deliberate test data, so escape it rather than delete it.

**Acceptance:** staticcheck and unused are at zero; `errorlint` (2) and `ineffassign` (1) also cleared.

---

## 4. PRIORITY C — Repo hygiene & release engineering

### C1. Remove build artifacts from the tree
`flatscan` (13 MB) and `flatscan.test` (11 MB) are compiled binaries committed alongside source (they inflate the archive from ~500 KB of source to 13 MB). Remove them, add a `.gitignore` covering `flatscan`, `*.test`, `/reports/`, `*.out`, coverage files, and OS cruft. Ship binaries as GitHub Releases with `SHA256SUMS`, not in the tree — doubly important for a malware tool where users must verify what they run.

### C2. Add CI (currently none)
Add `.github/workflows/ci.yml` running on push/PR: `go vet`, `gofmt -l` (fail on non-empty), `go test -race ./...`, `golangci-lint run`, and the B4 FP-guard corpus test, across a linux/macOS/windows build matrix. The tool *claims* "race-verified" and "tests green" — CI is what makes that claim checkable by anyone.

### C3. Tag releases + reproducible builds
There are 7 changelog versions but "No releases published." Cut a versioned tag, cross-compile for linux/darwin/windows (amd64+arm64), attach binaries + `SHA256SUMS`, and document the exact `go build -ldflags "-X main.version=<v>"` invocation so a build is reproducible. An Arsenal booth visitor should download-and-run in 30 seconds, not `go build` from main.

### C4. Documentation sync
Once A–C land, reconcile README + `changelog.md` with reality: version (0.10.2+), module map (add `disasm`, `masquerade`, `deobfuscate`, `script`, `lnk`, `hashdb`, `correlation`, `capability`, `intel`, `dotnet`, `pe_intel`, `falsepositive`), pipeline stage count, source statistics (~25.6k LOC now, not ~11.9k), the dependency posture (A2), and the scoring change (B2).

---

## 5. Verification block (run after every task)

```bash
set -e
go build -o /tmp/flatscan .
go vet ./...
test -z "$(gofmt -l .)" || { echo "gofmt dirty:"; gofmt -l .; exit 1; }
go test -race ./...
go test -cover ./... | tee /tmp/cover.txt
golangci-lint run ./... | tee /tmp/lint.txt
echo "lint issue count:"; grep -oE '\([a-z]+\)$' /tmp/lint.txt | sort | uniq -c | sort -rn
```

A task is complete only when: build/vet/gofmt/race all pass, coverage is ≥ baseline (ideally higher), and the lint count is strictly lower than before the task (or unchanged with a documented reason).

---

## 6. Execution order (suggested)

1. **A1** (panic isolation) — biggest risk reduction, protects the live demo.
2. **A2** (dependency claim) — cheap, protects credibility.
3. **B1** (integer overflow) — pairs with A1 to harden the parser attack surface.
4. **B4** (tests + FP-guard corpus) — locks precision before you refactor scoring.
5. **B2** (scoring curve) — now safe to change, guarded by B4.
6. **B3, B5, B6** (dedup, errcheck, staticcheck) — correctness + hygiene.
7. **C1–C4** (repo, CI, releases, docs) — release engineering.

---

## 7. Deliverable — final report

When finished, produce a short report containing:
- Before/after table: lint counts by linter, coverage %, `go test -race` status.
- One line per task: what changed, which files, and the acceptance evidence.
- The corpus regression result (which samples, which expected verdicts, all green).
- Any judgment call you made (especially in B2) with the reasoning.
- Anything you deliberately did **not** do and why (e.g. a suppression you judged legitimate).

Do not claim a fix landed unless the verification block proves it. If a change regresses a known-good verdict, revert it and report the conflict rather than papering over it.
