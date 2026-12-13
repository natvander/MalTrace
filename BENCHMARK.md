# Benchmark and validation lab

The benchmark measures how the comparison engine (`compare-engine.js`) separates labeled **synthetic** reports. It does not measure accuracy on real malware. No real sample, hash, indicator or malware family is in the dataset.

## Running it

```sh
node tools/build-benchmark-dataset.mjs     # regenerate benchmark-dataset.js (deterministic, seed 4041)
node tools/run-benchmark.mjs               # 3 runs; --runs N, --threshold T, --json
node --test tests/compare-engine.cjs       # metric unit tests and reproducibility checks
```

In the app, open **Compare → Benchmark results** (`#benchmark`). The page loads the dataset only when opened and passes every report through the normal import validator. It then runs the engine three times in the browser and shows only what it measured: the date, the engine version, the timings and a fingerprint of the rankings. **Export JSON** and **Export CSV** save the results.

## Dataset `synthetic-v41-1`

| Part | Count | Notes |
|---|---:|---|
| Synthetic families A–F | 6 × 6 variants | Variants 1–4 have static and behavioral findings, variant 5 is static-only and variant 6 is behavioral-only. |
| Benign tools | 8 | Built from a separate set of common findings, such as HTTP client, registry reads and file enumeration. |
| Empty report | 1 | No findings. |
| **Total** | **45** | 990 unordered pairs, 90 of them same-family. |

How a variant is built:

- each core finding of its family is kept with probability 0.75, keeping at least two per evidence type;
- one to three findings common to all families are added;
- with probability 0.35, one finding from another family's core set is added.

Family F deliberately shares most of family E's core findings as a hard case. Findings use real ATT&CK technique IDs as vocabulary only. Names, domains (`*.example`) and capability IDs are invented, and every report is marked `synthetic: true`.

**Ground truth.** Two reports are a positive pair when they share a family label. Benign and empty reports have no positive partner.

## Evaluation method

- **Pair decisions:** a pair is predicted "same" when its similarity is at or above a threshold; a "Not comparable" pair is predicted "different". Precision, recall, F1-score and false positive rate are computed from this 2×2 confusion matrix. The threshold, 0.5 by default, is an evaluation parameter only, because Compare ranks and does not apply a threshold. The page also shows a sweep from 0.1 to 0.9, so no single threshold is presented as the right one.
- **Retrieval:** each report is ranked against the other 44. Top-k accuracy is the share of queries with a same-family report among the k best-ranked comparable results. Only the 36 family reports are queries.
- **Reproducibility:** an FNV-1a fingerprint of every ranking, which must be identical across runs. Timing is one full all-pairs run, reported as the median, minimum and maximum of three runs.
- **Missing data:** static-only and behavioral-only variants are "Not comparable" with each other, counted as predicted different and shown in their own column of the distribution.

## Measured results

The results below are from 2026-12-14 on Windows 11 with Node.js 24.19.0 (`node tools/run-benchmark.mjs`). The browser page produced the same values and the same fingerprint in headless Edge 159 (`tests/benchmark.cjs`).

| Metric (threshold 0.5) | Value |
|---|---:|
| Precision | 95.7% (45 of 47) |
| Recall | 50.0% (45 of 90) |
| F1-score | 65.7% |
| False positive rate | 0.2% (2 of 900) |
| Top-1 retrieval | 100% (36 of 36) |
| Top-5 retrieval | 100% (36 of 36) |
| Confusion matrix | TP 45 · FP 2 · FN 45 · TN 898 |
| Reproducibility | identical fingerprint `d0228744` across all runs |
| Time per all-pairs run | 22.7–40.7 ms in Node.js (median 24.0 ms) and 13.6–19.4 ms in the browser (median 14.5 ms) on an idle machine; up to about 60 ms while other tests were running |

Threshold sweep: at 0.3, precision 69.7%, recall 84.4% and F1 76.4%. At 0.4, precision 87.3%, recall 76.7% and F1 81.7%. At 0.6, precision 100%, recall 32.2% and F1 48.7%.

What the errors are:

- Both false positives are expected hard cases: family E variant 5 against family F variant 2 (0.55), and benign tools 5 and 7 (0.52), which share generic findings.
- All six same-family "Not comparable" pairs are a static-only variant against a behavioral-only variant of the same family.
- Many same-family pairs score between 0.3 and 0.5, because variants drop about a quarter of their core findings and add noise. That is why recall at 0.5 is low.

## Limitations

- The dataset was designed alongside the engine, and its families are separable by construction. Top-1 = 100% here says nothing about real families, packers, or reports from different sandboxes.
- The results describe only engine 1.0.0 with the weighted method and all evidence. Network, process and metadata context is not scored and not evaluated.
- Rarity weights depend on the pool, so a different dataset size changes the scores.
- Timing depends on the hardware and on other load.
