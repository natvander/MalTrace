# Comparison methodology: components and contribution (V60)

This document describes what MalTrace's comparison is made of, what each part is for, where it falls short, and which parts are MalTrace's own work. The exact formulas, evidence classes and code-highlighting rules are in [METHODOLOGY.md](METHODOLOGY.md); the measured results are in [BENCHMARK.md](BENCHMARK.md). Nothing here changes scoring: V60 introduces no new algorithm.

## 1. Components

| Component | Purpose | Implementation | Limitations |
|---|---|---|---|
| Finding model | A report is a set of findings keyed by evidence type (`static`, `dynamic`) and ID. | `report-schema.js` (import, bounds), `compare-engine.js` (`key`) | IDs must agree between reports; free-text evidence is not compared. |
| Comparable types | Only evidence types present in both reports are scored, so missing telemetry does not count as dissimilarity. | `compare()` | A report with only static findings cannot be compared with one that has only behavioral findings ("Not comparable"). |
| Rarity weighting | Findings shared by many reports in the pool count less (`w = 1 + ln((N+1)/(n+1))`). | `compare()` | Weights depend on the local library; adding reports changes scores. |
| **Engine 1.0.0** (baseline) | Weighted overlap of exact keys over comparable keys. | `compareBaseline()`, kept unchanged | Exact ID match only. |
| **Engine 1.1.0** (current) | As 1.0.0, plus parent/sub-technique ATT&CK pairs (T1059 ↔ T1059.001) at half credit. | `compare()`, `granularityPairs()` | Credit 0.5 chosen on synthetic data; not validated on real reports. |
| Overlap of the smaller report | Shows how much of the less complete report appears in the other. Never ranks. | `compare()` (`containment`) | Can be high for a tiny report that overlaps by chance. |
| ATT&CK technique overlap | Context category (Jaccard on technique IDs). Public-profile comparison is documented-technique overlap. | `similarityBreakdown()`, public-profile mode in `index.html` | ATT&CK profiles describe documented use, not observed execution. |
| Network, process, metadata categories | Context only (Jaccard / matching fields). Never scored. | `similarityBreakdown()` | Indicator reuse and shared system processes are weak evidence. |
| Evidence coverage and confidence | How much comparable evidence supports the score; a stated rule, not a statistic. | `evidenceCoverage()`, `comparisonConfidence()` | Rule thresholds are judgement calls. |
| Explanation | Reasons, Match summary, supported vs cannot-establish statements, evidence inspector. | `similarityReasons()`, `comparisonConclusions()`, `compare-explain.js`, `evidence-inspector.js` | Statements are deterministic templates; they cannot judge evidence quality. |
| Reference ranking | Sort by score, then name; ties are deterministic. | `compare()` | No calibration across libraries. |
| Code evidence comparison | Indexed-assembly similarity of saved Ghidra function indexes (instruction-shape trigrams, one-to-one pairs); line-level highlighting of supplied excerpts. Never added to similarity. | `auto-match.mjs`, `code-highlight.js` | 72 functions per index; optimized vs debug builds barely align; stripped binaries align through runtime code (flagged as unnamed pairs). |
| Benchmark | Precision, recall, F1, FPR, top-k, timing, ranking fingerprint on synthetic datasets for both engines. | `runBenchmark()`, `tools/run-benchmark.mjs`, Benchmark page | Synthetic data designed alongside the engine. |

## 2. Missing evidence

- An evidence type present on one side only is excluded from the score and listed as "Not scored".
- Context categories that neither report records are "Evidence unavailable"; one-sided ones are "Not comparable".
- The Match summary states which evidence types are one-sided and that missing evidence is not evidence of absence.
- No finding, code excerpt, process tree or indicator is ever generated to fill a gap.

## 3. Interpreting a score

Similarity is a descriptive overlap of recorded findings. It is not a probability, not a family or author attribution, and not a measure of severity. Read it together with evidence coverage, comparison confidence, the overlap of the smaller report and the Match summary's two lists.

## 4. Original work and third-party functionality

| MalTrace's own work | Third-party tools and data (used, not developed here) |
|---|---|
| Finding model, import validation and provenance records | **CAPE** sandbox: produces the behavioral reports MalTrace imports or retrieves |
| Comparison engines 1.0.0 and 1.1.0, weighting, comparable-type rule, granularity pairing, containment | **MITRE ATT&CK** (Enterprise and ICS 20.1 STIX data): technique catalog, public software profiles, detections, mitigations |
| Evidence coverage and confidence rules, reasons, Match summary, conclusions | **Ghidra** (headless): function indexes and decompilation, through MalTrace's post-scripts in `ghidra/` |
| Evidence inspector associations (documented vs text match) | **GNU objdump**: disassembly of byte windows |
| Function-index similarity (`auto-match.mjs`), runtime-name filter, unnamed-pair flag, code highlighting rules | **CAPA**: capability results imported from its JSON output |
| Synthetic benchmark datasets, benchmark metrics and fingerprints | **YARA / YARA-X**: rule matching on a chosen file; CAPE's YARA results are imported |
| Source-quality validator for the bundled ATT&CK library | **Java JDK**: runtime for Ghidra |

MalTrace does not re-implement disassembly, decompilation, sandboxing, capability detection or rule matching; it organizes, compares and explains their output.

## 5. Reproducible baselines

Both engines stay in `compare-engine.js`. `node tools/run-benchmark.mjs` evaluates both on both synthetic datasets every time; the expected fingerprints are `d0228744` (synthetic-v41-1, both engines), `a77621d3` (synthetic-v57-drift-1, 1.1.0) and `5233ab05` (drift, 1.0.0). `tests/compare-engine-v57.cjs` fails if either baseline changes.
