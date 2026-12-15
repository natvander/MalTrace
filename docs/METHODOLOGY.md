# Comparison methodology (engine 1.1.0)

This document describes how MalTrace Compare scores two reports and how it explains that score. The engine lives in `compare-engine.js`. Any change to `compare()` scoring must bump `compareEngineVersion`.

V57 introduced engine **1.1.0**. The previous engine, **1.0.0** (V35–V56), is kept unchanged as `compareBaseline()` so that every benchmark run measures the current engine against a reproducible baseline (see BENCHMARK.md). On any pair of reports in which no finding names a parent ATT&CK technique on one side and one of its sub-techniques on the other, 1.1.0 and 1.0.0 give identical scores.

## What is scored

A report is a list of findings. Each finding has an evidence type (`static` or `dynamic`, shown as "imported behavioral") and an ID, for example `attack-t1112` or `cap-xor`. The key is `type:id`. A duplicate key in one report counts once; the importer rejects duplicates with an error.

For a sample report Q, a reference report R and a reference pool of N reports:

1. **Comparable types.** Only evidence types present in both Q and R count toward the score. A type present on one side only is reported as "Not scored" and does not lower the result.
2. **Rarity weight.** Each key k has weight `w(k) = 1 + ln((N + 1) / (n(k) + 1))`, where `n(k)` is the number of pool reports that contain k. Rare findings count more than common ones.
3. **Exact matches.** The same key in both reports.
4. **Granularity matches (1.1.0).** Different sandboxes and report writers name the same ATT&CK technique at different levels of detail: one writes T1059, another T1059.001. When a comparable finding in Q and one in R have no exact match, are in the same evidence type, and one is the parent technique of the other, they are paired one to one (deterministically, in key order). A pair counts as **one** comparable item with weight `m = (w(a) + w(b)) / 2` and earns **half** credit (`granularityCredit = 0.5`). Two different sub-techniques of the same parent (T1059.001 and T1059.003) are **not** paired: they are different techniques.
5. **Similarity** = (Σ w over exact matches + 0.5 · Σ m over granularity pairs) / (Σ w over every comparable unpaired key on either side + Σ m over pairs). When every comparable key matches exactly, the result is exactly 100%. Without granularity pairs this is the 1.0.0 formula.
6. **Not comparable.** If either report has no findings under the current filter, or no evidence type is present on both sides, the result is "Not comparable" instead of 0%. A 0% result means both reports have comparable evidence and none of it matches.
7. **Count method.** The "Shared finding count" ranking method ranks by the number of exact shared keys.

**Why half credit, and why 0.5.** A granularity pair is evidence that both reports name related ATT&CK entries, not that they recorded the same behavior, so it must count for less than an exact match. On the synthetic drift dataset a credit of 0.75 scored slightly higher than 0.5 (best F1 80.4% vs 79.6% at 30% drift), but both datasets were built by us alongside the engine; 0.5 was kept as the more conservative choice rather than tuned to synthetic data. Per-evidence-type balancing (averaging static and behavioral scores) was also evaluated and rejected: it moved F1 by less than one point in either direction and made the score harder to explain.

**Overlap of the smaller report** (shown beside similarity, never used for ranking): the matched weight divided by the smaller side's comparable weight. It answers "how much of the less complete report appears in the other?" When one report recorded far fewer findings (for example missing telemetry), similarity drops because of one-sided findings while this overlap can stay high; the Match summary says so explicitly.

The **Evidence filter** (all, static only, behavioral only) restricts the findings before any of these steps. **ATT&CK techniques only** (V61, a separate option beside it) does the same for finding IDs: the sample and every reference are compared through a view that keeps only `attack-…` findings. It exists for comparisons across sandboxes, whose own signature names (for example `anyrun-…`) can never match another product's report and would otherwise count as one-sided differences. `compare()` and `compareBaseline()` are unchanged, rarity weights are computed over the filtered pool, severity is still rated on the whole report, and the exported comparison records the option (`settings.attackTechniquesOnly`).

## Explaining a result (V57)

Every report comparison shows, before the detailed explanation, a **Match summary**:

- **Shared findings**: exact matches, then granularity pairs labelled "Related level".
- **Significant differences**: the heaviest comparable findings recorded on one side only (they lower the score most), with their weights.
- **Related MITRE ATT&CK techniques**: technique IDs of exact and granularity matches, linked to MITRE and labelled as textual matches.
- **Defensive recommendations**: for those techniques, the bundled ATT&CK detection strategies and mitigations (and MalTrace response notes where they exist), loaded on demand from `attack-library.js`; nothing is fetched. They describe the technique, not a confirmed incident.
- **What the evidence supports** and **What it cannot establish**: deterministic statements from `comparisonConclusions()` (shared findings, granularity pairs, a high overlap of the smaller report, shared context categories; versus family or author attribution, identical behavior, evidence types available on one side only, categories neither report records, a low-confidence score and synthetic data).

The evidence coverage, comparison confidence and overlap metrics stay in the assessment tiles above the summary and are not repeated in it. The ranking list shows, for each reference, the shared and related counts and the evidence coverage (`coverage both/either`). Rankings are deterministic: equal scores are ordered by report name.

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
- up to three granularity pairs that earn **half credit** (engine 1.1.0), labelled as related identifiers, not verified identical behavior;
- up to three comparable findings that appear on one side only and **lower** it (findings in a granularity pair are not listed here);
- a count of findings that are **not scored** because their evidence type is on one side only.

## Measures kept separate

| Measure | Meaning | Source |
|---|---|---|
| Similarity | Weighted overlap of findings, defined above. It is not a probability and not a family attribution. | `compare()` |
| Overlap of the smaller report (V57) | Matched weight over the smaller side's comparable weight. Never ranks. | `compare()` (`containment`) |
| Evidence coverage | Evidence types present on both reports, out of those present on either. | `evidenceCoverage()` |
| Comparison confidence | A stated rule over coverage and the number of comparable findings: High, Medium, Low or Not comparable. | `comparisonConfidence()` |
| Severity | Impact rules or an analyst rating, per report. Its rule strength (High/Medium/Low, Analyst assessed, Not assessed) says how solid the rating is; it is not comparison confidence. In Compare it is a line below the tiles, not a tile (V61). | `assess()` |
| CVSS | Only for documented vulnerabilities supplied with a report. | report data |
| Code similarity (V45) | Indexed-assembly similarity between saved Ghidra function indexes of the two samples (instruction-shape trigrams, one-to-one function pairs). It is shown only when both samples have a saved index, and is "Code index unavailable" otherwise. Recognized compiler runtime and startup routines are excluded by name (MSVC CRT; MinGW-w64 since V53). | `rankFunctions()` in `auto-match.mjs` |

Severity, CVSS, analyst ratings and code similarity are never fed into similarity.

### Code similarity: runtime routines and stripped binaries (V53)

Compiler runtime is shared by unrelated programs built with the same toolchain, so matching it inflates code similarity. `rankFunctions()` skips functions Ghidra marks as thunks and functions whose names identify runtime or startup code: MSVC CRT names and, since V53, MinGW-w64 names such as `__tmainCRTStartup`, `__mingw_*`, `__gcc_register_frame`, `__do_global_ctors`, `__main`, `___chkstk_ms`, `_pei386_runtime_relocator`, `__pformat_*`, the gdtoa `*_D2A` helpers and `__getmainargs` (x86 adds one leading underscore). Program functions such as `main` are kept.

A stripped binary has no names for Ghidra to recover: its functions are called `FUN_<address>`, so runtime code cannot be recognized by name. MalTrace does not guess. `rankFunctions()` returns `unnamedPairs`, the number of matched pairs in which both functions are unnamed, and Compare and Automatic Code Compare say that those pairs may be compiler runtime rather than shared program code.

Benign fixtures, real Ghidra 12.1.3 (same-architecture pairs):

| Pair | Before V53 | V53 | Notes |
|---|---|---|---|
| x86 debug × x86 release (same source) | 0.613 · 30 pairs | 0.050 · 2 pairs | Runtime (`__mingw_*`, `__pformat_*`, `*_D2A`) had dominated; optimized program functions do not align with debug builds. |
| x64 debug × x64 release (same source) | 0.399 · 13 pairs | 0.237 · 5 pairs | Remaining pairs include `printf`/`vfprintf` wrappers and Ghidra `.text` stubs. |
| x64 debug × GUI x64 (different program) | 0.304 · 11 pairs | 0.187 · 4 pairs | |
| x64 release × GUI x64 (different program, both stripped) | 0.532 · 11 pairs | 0.532 · 11 pairs, 11 unnamed | Runtime only; now flagged as unnamed pairs. |

### Code similarity: instruction normalization review (V57)

V57 tested whether wider operand normalization would separate related from unrelated code better: all register sizes (8/16/32/64-bit and vector registers) mapped to size classes, and stack displacements and absolute addresses replaced by placeholders. Real Ghidra 12.1.3 indexes of 12 benign binaries (the five `fixtures/pe` builds and seven local `TESTCASE(TEMPORARY)` builds: one program in debug, release and a constant-changed variant, x64 and x86, a GUI and a loader) were compared in 5 related and 9 unrelated pairs.

| Pair | Relation | Score (all three variants) |
|---|---|---|
| toolkit x64 debug × toolkit v2 x64 debug | constants changed | 1.000 · 20 pairs |
| toolkit x64 debug × toolkit x64 release | same source, `-O2 -s` | 0.287 · 6 pairs |
| toolkit x86 debug × toolkit x86 release | same source, `-O2 -s` | 0.048 · 2 pairs |
| fixture x64 debug × release | same source | 0.237 · 5 pairs |
| fixture x86 debug × release | same source | 0.050 · 2 pairs |
| unrelated debug builds (5 pairs) | different programs, same toolchain | 0.118–0.237 |
| tc GUI × fixture GUI, toolkit release × fixture release / GUI | different programs, both stripped | 0.425–0.572, every pair unnamed |

Every pair scored the same under all three normalizations: the functions that align are already textually identical, and optimized builds differ in structure (inlining, register allocation, instruction selection), not in operand spelling. The normalization was therefore **not changed**. The measurements locate the real limits instead: optimized versus debug builds of the same source barely align, and stripped binaries align through unnamed runtime code (flagged as unnamed pairs, still the highest unrelated scores). The function index also stops at 72 functions per file, so larger programs are only partly covered. These remain on the roadmap.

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
- Finding IDs must match exactly, except for the ATT&CK parent and sub-technique pairs above. Two reports that describe the same behavior under different IDs do not match.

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

Report excerpts are aligned with the same bounded, order-preserving alignment as Compare's sequence alignment (`alignEvidence`). A side without code says so ("Code evidence unavailable: …"), and an unavailable excerpt is not evidence that the code differs. The function inspection similarity count (`n / m aligned instruction slots`) is unchanged.

### Matched findings in Compare (V53)

Every matched finding is shown once, in a **Where they match** card, for report × report and report × MITRE profile alike. The card states the basis of the match:

- **Textual match**: both reports name the same finding ID in the same evidence type. This is what `compare()` counts. It compares report text and does not verify that the behavior is the same.
- **Documented association**: the report maps to an ATT&CK technique that MITRE documents for the profile. It is an ID match, not verified behavior.

Line colors in the card's viewer are likewise textual alignment. Code comes only from the reports' own excerpts (or, in the Code evidence section, from saved Ghidra indexes of the two samples); a public profile never has code.
