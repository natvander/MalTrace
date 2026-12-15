# Research foundation (V60)

## Background

Malware analysts compare samples constantly: is this new report related to one we have seen, and how? The evidence they compare comes from different tools (sandboxes such as CAPE, static analysis with Ghidra, objdump, CAPA and YARA, public intelligence such as MITRE ATT&CK) and is routinely incomplete: a sandbox run may not trigger a behavior, a static tool may not reach packed code, and different tools name the same behavior at different levels of detail. Similarity tools that output one number without showing why, or that treat missing evidence as a difference, make these comparisons hard to trust. Approaches based on language models add a further problem for evidence work: their output is not deterministic and is hard to trace back to recorded data.

## Problem statement

Analysts need a way to compare malware analysis reports whose result can be reproduced exactly, traced back to the recorded evidence, and interpreted correctly when evidence is missing or inconsistent, without claiming more than the evidence supports (for example family attribution).

## Research question

> How can a deterministic, evidence-driven comparison engine help security analysts identify meaningful similarities between malware analysis reports while handling incomplete and inconsistent evidence?

A revised question, centered on the analyst's true or false positive decision and on known normal software as a second kind of reference, is proposed in [POSITIONING.md](POSITIONING.md). It is pending supervisor approval; until then the question above stands.

## Objectives, hypotheses and current status

Status labels: **Established** = measured and reproducible in this repository; **Partly** = measured only on synthetic or benign data; **Open** = not yet evaluated.

| Objective | Hypothesis | What exists today | Status |
|---|---|---|---|
| 1. Accuracy: results reflect independently established relationships | Weighted overlap of findings, restricted to comparable evidence types, ranks same-family reports above others. | Synthetic benchmark: top-1 100% (36/36), precision 95.7%, recall 50.0% at threshold 0.5, best F1 81.7% at 0.4 (both engines, synthetic-v41-1). The dataset was designed with the engine and its families are separable by construction. | **Partly** (synthetic only) |
| 2. Robustness: behavior under incomplete or inconsistent evidence | Excluding one-sided evidence types avoids penalizing missing telemetry; granularity pairing reduces the effect of inconsistent ATT&CK naming. | Static-only vs behavioral-only variants are "Not comparable" rather than 0%. On the drift dataset (40% of sub-techniques renamed to the parent) engine 1.0.0 F1 at 0.5 falls to 45.4%; engine 1.1.0 keeps 60.6% with the same false positive rate. | **Partly** (synthetic only) |
| 3. Explainability: analysts understand and can inspect a score | Reasons, a Match summary with supported and cannot-establish statements, and an evidence inspector with provenance let an analyst verify a result. | Implemented and covered by browser tests (V41, V57, V58). No analyst study has been run. | **Open** (no user evaluation) |
| 4. Efficiency: latency, and faster investigations | Comparison is fast enough to be interactive on an ordinary laptop, and the workspace shortens investigation tasks. | All-pairs benchmark of 990 pairs: about 40–60 ms (1.1.0) and 20–25 ms (1.0.0) in Node.js; ranking one report against 199: 1.8–3.3 ms in the browser; 10,000-event session stays responsive (V56). Task-time effect not measured. | Latency **Established** on this machine; task efficiency **Open** |
| 5. Reproducibility: identical inputs give identical results | Deterministic weights and tie-breaking, versioned engines and datasets, fingerprints. | Ranking fingerprints identical across every run since V41 (`d0228744`), and for the drift dataset since V57 (`a77621d3`, `5233ab05`). Report originals and their SHA-256 are kept. | **Established** for the synthetic datasets |

Nothing in the **Partly** or **Open** rows should be described as a proven finding.

## Target users

SOC analysts triaging alerts and incident responders who already read sandbox and static analysis output and have to decide, with evidence, whether an alert on a Windows executable is a true or a false positive. Newcomers learning malware analysis are not the target audience. See [POSITIONING.md](POSITIONING.md).

## Proposed contribution

1. A deterministic comparison engine for heterogeneous malware analysis reports that scores only evidence types both reports contain, weights rare findings, and reconciles ATT&CK naming at different granularity, with every engine version kept as a reproducible baseline.
2. An explanation layer that separates what the evidence supports from what it cannot establish, keeps similarity, coverage, confidence, severity and CVSS apart, and links every statement to recorded evidence with provenance.
3. An evaluation harness (datasets, metrics, fingerprints) that measures each scoring change against its predecessors.

MalTrace's own work and the third-party tools it builds on are separated in [COMPARISON_METHODOLOGY.md](COMPARISON_METHODOLOGY.md).

## Scope

In scope: comparison of imported or locally produced analysis reports (CAPE JSON, MalTrace reports, CAPA/YARA results, Ghidra function indexes) and of reports against public ATT&CK profiles; explanation; reproducible benchmarking. Out of scope: detection or classification of files, malware family attribution, executing samples outside the analyst's own CAPE lab, and any LLM-based analysis.

## Limitations

- Benchmarks are synthetic and were designed alongside the engine; there is no independent real-world validation.
- CAPE, CAPA and remote servers have been verified only with mocks and fixtures; YARA-X was checked on benign files only.
- Scoring assumptions (rarity weighting, the comparable-type rule, granularity credit 0.5, confidence thresholds) are not validated on real reports.
- Code analysis covers at most 72 functions per file; optimized versus debug builds barely align; stripped binaries align through compiler runtime code.
- Evidence is often incomplete; the engine can only compare what reports record.
- Similarity does not establish family attribution or authorship.
- Public ATT&CK profiles record documented technique use, not observed execution; profile comparisons are documented-technique overlap.

## Evaluation strategy

See [VALIDATION_ROADMAP.md](VALIDATION_ROADMAP.md): dataset preparation with independently established labels, controlled experiments against the kept baselines, integration validation with real tools, analyst usability testing, and documentation for the Black Hat Arsenal demonstration.
