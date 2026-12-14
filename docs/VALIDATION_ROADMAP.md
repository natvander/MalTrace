# Validation roadmap (after V60)

These phases are planned, not performed. Each produces data or documents that later phases depend on. Every experiment runs against the kept engine baselines (1.0.0 and 1.1.0) and records the engine version, dataset version and ranking fingerprint.

## Phase 1: dataset preparation

- Collect analysis **reports** (not samples) with independently established relationships: published family labels from at least two independent vendors, or reports of the same sample from different sandboxes or configurations.
- Prefer reports that can be shared (public sandbox reports, vendor appendices); record the source, licence and date of each.
- Define ground truth before running MalTrace; keep labelling separate from engine development.
- Include hard cases on purpose: missing evidence types, packed samples, different ATT&CK granularity, shared commodity components, benign software that behaves like malware.
- Do not download or distribute executable malware for this purpose; where a sample is unavoidable, analyse it only in an isolated lab and keep it out of the repository.

## Phase 2: independent evaluation

- Freeze the engine and dataset versions before evaluation.
- Have someone not involved in tuning run the benchmark and record precision, recall, F1, false positive rate, top-k retrieval, calibration of scores, and the effect of each evidence type.
- Report results per category of hard case, and report failures in the same detail as successes.

## Phase 3: controlled benchmark experiments

- One hypothesis per experiment (for example "granularity credit 0.5 improves recall on cross-sandbox pairs without increasing false positives").
- Ablations: comparable-type rule, rarity weighting, granularity pairing, reference pool size.
- Robustness: remove evidence types or findings at controlled rates and measure the change.
- Reproducibility: repeat runs on different machines and browsers; fingerprints must match.

## Phase 4: integration validation

- A live CAPE lab (isolated network) with benign test programs; then reports produced there for Phase 1.
- Real CAPA and YARA/YARA-X runs on benign files; record tool versions and output contract changes.
- Ghidra code-index comparison on MSVC and MinGW builds, optimized and debug, stripped and unstripped.
- Browsers other than Chromium/Edge.

## Phase 5: analyst usability testing

- Tasks such as "decide whether report B is related to report A and justify it" with and without MalTrace's explanation layer.
- Measure correctness, time, confidence and the evidence analysts cite; collect where explanations were misread.
- Feed only validated findings back into the feature freeze priorities (FEATURE_FREEZE.md).

## Phase 6: research documentation

- Update RESEARCH_FOUNDATION.md status labels only with measured results.
- Publish the datasets' descriptions, the benchmark harness and the exact versions used.

## Phase 7: Black Hat Arsenal preparation

- A demonstration script built on reproducible data: synthetic and benign fixtures, plus shareable real reports from Phase 1.
- Show the limits as well as the results: missing evidence, granularity, stripped binaries, what similarity cannot establish.
- Rehearse offline; the demo must not depend on network access.
