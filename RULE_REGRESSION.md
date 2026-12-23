# Rule regression and scoring audit

From `source go/`, run:

```sh
go test -v -run 'TestBundledRuleFalsePositives|TestRuleCorpusEndToEndVerdicts|TestDuplicateEvidenceRiskAccounting' .
```

The test loads the bundled declarative rules and plugins. It reports the number of distinct benign fixtures matched per rule ID, divided by the total number of fixtures (including those rejected by file-type gates). Exact per-fixture baselines catch added matches even if another match disappears. When a rule is intentionally refined, review the change and update the affected baseline; existing matches are not a desired detection outcome.

The false-positive fixtures supply inert synthetic inputs directly to the rule stage. Their counts are regression measurements, not field false-positive rates or estimates of detection recall.

## End-to-end corpus

`TestRuleCorpusEndToEndVerdicts` writes paired benign and detector-positive synthetic text, PDF, DEX, ZIP, and PE fixtures to temporary files and calls `ScanFile` in standard mode. The test checks detected type, available parser output, exact rule IDs and scored findings, final risk score, and verdict. Detector-positive means an expected static signal, not malicious behavior: the PDF has an empty action body, the DEX has only a string table, and the PE has no code or entry point. No fixture is executed. Other formats, scan modes, and malware recall are outside this corpus.

The baselines retain incidental findings, not just the intended signal. For example, the DEX class-loader descriptor also fires `recon.credential.dump` because it includes `system`; that 30-point match is recorded but not grouped with the class-loader signal. Review baseline changes against the fixture before accepting them.

## Duplicate evidence

`addFindingStruct` keeps the first finding for an exact `(Title, Evidence)` pair, irrespective of score or category. Rule match records are separate: `ApplyRulePacksWithCorpus` records each rule firing even when the finding is deduplicated. `FinalizeRisk` sums the retained findings, except that findings in the same score group (`score_groups.go`) contribute only their highest score. Outside those groups, the same evidence text under two different titles can still contribute twice, as can two different evidence strings that describe the same underlying signal. The verdict score is capped at 100 and can be further capped by benign context; the category breakdown is not capped.

The detector pairs below are not in a score group. The test-only audit assigns explicit stable signal IDs to reviewed detector pairs and asserts the number of retained findings and their summed raw points per signal. `ransomware-note-language` contributes two findings and 42 points in each note-marker fixture; `android-class-loader-reference` contributes two findings and 18 points in the DEX positive. These are overlaps in these fixtures, not a recommendation to subtract those points. Unmapped findings and singletons are excluded. The audit uses an explicit finding-title lookup, not evidence text or shared technique names; a detector rename requires updating the lookup without renaming the signal ID. The labels do not affect scan reports, deduplication, score aggregation, or verdict thresholds.
