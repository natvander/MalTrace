# Comparison methodology (engine 1.0.0)

This document describes how MalTrace Compare scores two reports and how V41 explains that score. The engine lives in `compare-engine.js`. V41 moved it out of `index.html` without changing the calculation, so scores match V40. Any change to `compare()` scoring must bump `compareEngineVersion`.

## What is scored

A report is a list of findings. Each finding has an evidence type (`static` or `dynamic`, shown as "imported behavioral") and an ID, for example `attack-t1112` or `cap-xor`. The key is `type:id`. A duplicate key in one report counts once; the importer rejects duplicates with an error.

For a sample report Q, a reference report R and a reference pool of N reports:

1. **Comparable types.** Only evidence types present in both Q and R count toward the score. A type present on one side only is reported as "Not scored" and does not lower the result.
2. **Rarity weight.** Each key k has weight `w(k) = 1 + ln((N + 1) / (n(k) + 1))`, where `n(k)` is the number of pool reports that contain k. Rare findings count more than common ones.
3. **Similarity** = sum of `w` over shared keys / sum of `w` over all comparable keys on either side. When every comparable key matches, the result is exactly 100%.
4. **Not comparable.** If either report has no findings under the current filter, or no evidence type is present on both sides, the result is "Not comparable" instead of 0%. A 0% result means both reports have comparable evidence and none of it matches.
5. **Count method.** The "Shared finding count" ranking method ranks by the number of shared keys instead.

The **Evidence filter** (all, static only, behavioral only) restricts the findings before any of these steps.

## What is shown but not scored

The category breakdown also lists:

- **MITRE ATT&CK techniques:** technique IDs drawn from findings.
- **Network observations:** DNS names, and hosts with their ports.
- **Process names.**
- **File metadata:** SHA-256, type, size and architecture, counting only the fields both reports record.

These use plain set overlap (Jaccard), or the share of matching fields for metadata. They never change the score or the ranking. A category is "Evidence unavailable" when neither report records it, and "Not comparable · sample only / reference only" when only one does.

The scored categories (static and imported behavioral findings) are computed separately per evidence type, using the same pool and therefore the same rarity weights as the overall score.

## Reasons

`similarityReasons()` lists:

- up to three shared findings that **raise** the score (highest weight first);
- up to three comparable findings that appear on one side only and **lower** it;
- a count of findings that are **not scored** because their evidence type is on one side only.

## Measures kept separate

| Measure | Meaning | Source |
|---|---|---|
| Similarity | Weighted overlap of findings, defined above. It is not a probability and not a family attribution. | `compare()` |
| Evidence coverage | Evidence types present on both reports, out of those present on either. | `evidenceCoverage()` |
| Comparison confidence | A stated rule over coverage and the number of comparable findings: High, Medium, Low or Not comparable. | `comparisonConfidence()` |
| Severity | Impact rules or an analyst rating, per report. | `assess()` |
| CVSS | Only for documented vulnerabilities supplied with a report. | report data |
| Code similarity (V45) | Indexed-assembly similarity between saved Ghidra function indexes of the two samples (instruction-shape trigrams, one-to-one function pairs). It is shown only when both samples have a saved index, and is "Code index unavailable" otherwise. | `rankFunctions()` in `auto-match.mjs` |

Severity, CVSS, analyst ratings and code similarity are never fed into similarity.

## Evidence classes in the inspector

| Class | When |
|---|---|
| Observed | `evidenceState: observed` in a report MalTrace produced itself: a verified CAPE run it submitted, or local static inspection. |
| Documented | Recorded by an imported or retrieved report. MalTrace did not observe it. |
| Inferred | `evidenceState: inferred`: the finding was mapped from other findings. |
| Synthetic | Demo data or reports marked `synthetic`. |
| Unavailable | The report has no such finding or field. Shown as "Evidence unavailable", never filled in. |

The inspector shows the report excerpt, the report source and timestamp, and the report file hash. It also shows process records and timed events that name the finding, code addresses found in the excerpt, screenshots documented at the finding's event, and references. Code excerpts are never generated. When either report supplies code for the finding, both sides appear in one side-by-side code viewer (V48, see "Code highlighting" below). When a report has no code, the inspector says so and links to Expert, where the same file can be disassembled or decompiled.

## Comparison export

**Export comparison (JSON)** writes `maltrace/comparison-v1` with:

- the methodology and engine version, and the reference database (ATT&CK) version;
- the filter, the ranking method and the pool size;
- both reports' sources and integrity records;
- the score with its stated meaning, the breakdown and the reasons;
- evidence coverage and comparison confidence;
- every shared and one-sided finding with its evidence class, excerpt and references;
- missing evidence types and the limitations.

## Integrity records

Each file import records these fields in `analysis.integrity`:

- `reportSha256`: SHA-256 of the file exactly as received;
- `fileName`;
- `engineVersion`;
- `referenceVersion`: the bundled ATT&CK release;
- `originalPreserved`.

The original bytes are kept in this browser's IndexedDB (`maltrace-originals`), up to 128 MiB and 400 files; the oldest copies are evicted first. **History → Download original** re-hashes the stored copy before downloading it. The import time is `analysis.importedAt`, and the source is `analysis.source`.

Reports created before V41, by CAPE runs, or by remote retrieval have no report file hash.

V52 computes the hash before decoding, so an imported UTF-8 BOM and original line endings are covered. Merged same-sample entries in the local library keep the primary integrity record and a bounded list of other originals. The retained flag records whether the copy was saved at import; it does not guarantee the browser still has it.

Saved screenshots keep their image SHA-256, capture time and source fields when documented, and whether the image was supplied by the analyst or retrieved from the verified CAPE task. Hash verification checks against the saved bytes; it does not establish when an analyst-supplied image was taken or certify its origin. Restored evidence and its hashes do not change any similarity calculations.

## Limitations

- Weights depend on the reference pool, so adding or removing reports changes scores.
- Findings that were not observed are not the same as absent behavior, so low overlap can reflect missing telemetry.
- Finding IDs must match exactly. Two reports that describe the same behavior under different IDs do not match.

## YARA rule matches (V50)

YARA matches are listed in their own Compare panel, **YARA rule matches (separate evidence)**, and in the report builder. They never enter the similarity score, the ranking, coverage or confidence, and the compare engine is unchanged (1.0.0).

- Rules are grouped by rule name: **Shared by both**, **Only in** one report. Each side names where the match came from (CAPE report, local scan with the rule file's SHA-256 prefix, scope such as dropped file or payload) and up to three matched strings, defanged.
- Rule sets differ between CAPE installations and local rule files. "Only in" one report can simply mean the other report was scanned with different rules, so the panel says when a report has no YARA results at all.
- A rule that did not match is not evidence that a behavior is absent, and a match is not attribution.

## Code highlighting (V48)

The side-by-side code viewer colors each line from an association that already exists. It never scores, and visual resemblance alone never colors a line.

| Color | Meaning | Source of the association |
|---|---|---|
| Green `=` | Exact match | Aligned lines with identical text. Report excerpts ignore spacing and `;` / `//` comments. |
| Yellow `≈` | Partial match | Aligned lines that are identical after replacing numeric constants. Ghidra assembly also normalizes register names and nearby branch targets, as `compareCode()` already did. The differing part is marked. |
| Blue `↔` | Related documented evidence | A line of a finding both reports document (or that the public profile documents as an ATT&CK technique) without a line-level counterpart, a line aligned only by mnemonic, or a Ghidra line whose documented pseudocode-to-instruction mapping reaches a matched line. |
| Purple `◆` | Unique evidence | A line of a finding only one report documents. |
| Gray `·` | Unmatched or unavailable | Ghidra lines with no aligned counterpart and no mapping to a match, or aligned only by mnemonic in a function pair that no finding links. |

Report excerpts are aligned with the same bounded, order-preserving alignment as Compare's sequence alignment (`alignEvidence`). A side without code says so ("Reference code unavailable: …"), and an unavailable excerpt is not evidence that the code differs. The Code Evidence similarity count (`n / m aligned instruction slots`) is unchanged.
