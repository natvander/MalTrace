# Changelog

## V60 QA follow-up

- **Fix:** without CAPE configured, unknown routes and wrong methods answered 503 "CAPE is not configured"; they now answer 404, and only `/api/analyze` and `/api/analysis/*` report the missing CAPE.
- **QA scripts** in `tools/qa/` (not release suites): `run-browser.sh`, `fuzz-server.mjs`, `fuzz-import.cjs`, `explore-hostile.cjs`. Results in VERIFICATION.md.

## V60: security hardening, feature freeze and research foundation

- **Security audit** ([SECURITY_AUDIT_V60.md](SECURITY_AUDIT_V60.md)): threat model, review of XSS, command injection, path traversal, SSRF, CSRF, DNS rebinding, prototype pollution, resource exhaustion, local API access, information exposure, file handling, evidence integrity and dependencies against OWASP ASVS 4.0.3.
  - **F1 (Low, CVSS 3.1 3.3):** the YARA rule check missed an `include` placed after a comment on the same line. `server/yara.mjs` now uses a linear scanner (`hasYaraInclude`) that skips whitespace and comments and cannot be slowed by crafted input.
  - **F2 (informational hardening):** every response now carries `X-Frame-Options: DENY`, `Content-Security-Policy: frame-ancestors 'none'` and `Referrer-Policy: no-referrer` (the page CSP is a `<meta>` tag, which cannot set `frame-ancestors`).
  - New `tests/security-v60.cjs` (node:test): headers, five Host variants, cross-site and CSRF guards, eleven traversal paths, prototype-pollution keys, request bounds, fourteen SSRF URL variants (each rejected because of the URL), token non-disclosure, and the YARA include scanner including a worst-case timing.
- **Feature freeze** ([FEATURE_FREEZE.md](FEATURE_FREEZE.md)): approved priorities (fixes, security, performance, compatibility, methodology research, evidence quality, validation, feedback-driven usability, documentation) and postponed work (desktop, rewrites, new workspaces, performance modes, decorative features, LLMs). AGENTS.md carries the same rules.
- **Research documentation:** [RESEARCH_FOUNDATION.md](RESEARCH_FOUNDATION.md) (problem, research question, five objectives with hypotheses and an Established / Partly / Open status for each, target users, contribution, scope, limitations), [COMPARISON_METHODOLOGY.md](COMPARISON_METHODOLOGY.md) (components, purpose and limits, MalTrace's own work versus Ghidra, objdump, CAPA, YARA, CAPE and ATT&CK, the kept baselines) and [VALIDATION_ROADMAP.md](VALIDATION_ROADMAP.md) (future phases, not performed). No scoring change: engines 1.0.0 and 1.1.0 are unchanged.
- **Fixes from completing V59 validation:** the library quality file's freshness check now ignores line endings (it failed in a CRLF checkout), and the Match summary's source line names only the guidance actually shown (it credited ATT&CK detections before they had loaded; `match-summary` failed at 390 and 1920 px).
- The app reads **MalTrace V60**.

## V59: malware intelligence quality

- **Source-quality validator** (new `tools/validate-library.mjs`, `--check` for CI): for each of the 120 bundled profiles it checks ATT&CK IDs, technique IDs against the bundled catalog and technique library, duplicate mappings, the Enterprise list against the public profile, the coverage label, that every technique citation resolves to a listed reference, https reference URLs and titles, duplicate URLs, citation dates (ATT&CK also uses "2016" and "2019-10"), created/modified dates, platforms, category versus category source, aliases, group IDs and campaign dates, and that every derived claim (non-curated summary, discovery sentence, CVE, per-technique usage) appears in the ATT&CK text it was taken from. Duplicate profiles (same name, or an alias that is another profile's name) are errors. Result: 0 errors, 0 duplicates, 34 source notes (undated references, profiles without external references, 12 profiles whose sources state no category). The first run reported 139 "errors" that were the validator's own wrong assumptions (partial citation dates, URL-style citations, a spaced alias); they were corrected in the validator, not in the data.
- **New generated file** `web/library-quality.js` (9 KB, written by the validator, never hand-edited) records each profile's checks, passed count, notes and the check date.
- **Encyclopedia, Sources and review**: ATT&CK ID and object version, aliases, category and its source, platforms, the first-documented sentence, ATT&CK created/modified dates, the source release, reference counts with and without publication dates, and **Last reviewed** as the date of the automated source check with "n of n checks passed". It says plainly that the automated check is not an analyst review of the underlying reporting.
- **Related profiles**: up to six profiles that document three or more of the same Enterprise techniques, by Jaccard overlap, labelled as a reading aid and not a relationship or attribution.
- **Technique inspector:** "Why it is listed for <profile>" (the published usage text) and **Potential impact**, a general statement of each tactic's meaning, labelled as not a finding about the profile.
- **Technique filter** in the library (ID prefix such as `T1486` or `T1059`, or part of a technique name, with suggestions); Reset clears it.
- Aliases: ATT&CK lists aliases for 52 of the 120 profiles; they were already shown and are now also in Sources and review. Nothing was added to the ATT&CK data.
- **Tests:** new `tests/library-quality.cjs` (node:test: the bundled data passes, the quality file is current, and 18 mutations, from an invalid technique ID to a duplicate profile and an invented summary, are each caught) and `tests/library-v59.cjs` (browser); `reference-library.cjs` follows the new inspector labels.
- **Also fixed in this cycle:** V57's Match summary loaded the 0.8 MB `attack-library.js` with the Compare landing page (found by `reference-library.cjs` in the V57 verification). Guidance now loads when the analyst selects **Show ATT&CK detections and mitigations**, and Compare's MalTrace response notes show without it. Engine 1.1.0's granularity pairing was made about 30% faster.
- The app reads **MalTrace V59**.

## V58: unified evidence

- **Evidence inspector** (new `web/evidence-inspector.js`): selecting a finding opens one side panel with everything the reports already record for it, in a fixed order: **Provenance** (source report, evidence identifier, source record, timestamp, analysis or documentation source, evidence type, report file SHA-256, evidence class and the excerpt), **Assembly and decompiled C** (the report's own excerpt in the shared code viewer, or a pointer to Static analysis), **API call records**, **Process information**, **Network observations**, **Filesystem observations**, **Registry observations**, **Sandbox screenshots**, **MITRE ATT&CK reference** (name, tactics, first sentence of the description, public profiles that document the technique), **Defensive recommendations** (bundled detections, mitigations and response notes), references and **Related reports in your library**. Empty sections say "Evidence unavailable" and why.
- **No unsupported links.** A record is marked **Documented** only when the finding's source record names it (for screenshots: the documented event of such a record); a process, API, indicator or path that the finding's text merely names is marked **Text match** and explained as "not a causal relationship". Short names (under four characters) and partial words never match. Indicators are defanged; nothing is fetched.
- **Where it opens:** the shared and differing findings in the Match summary, one **Open evidence inspector** button in Compare's Evidence inspector (Supporting evidence), and one button in Dynamic analysis' side inspector once a finding is selected in Findings. No per-row buttons were added.
- **Cross-workspace navigation** from the inspector: Compare this report, Open in Dynamic analysis (opens the report's Findings), Open Static analysis, public profiles in the Encyclopedia, related library reports in Compare, and Add finding to case. The link back to the workspace it was opened from is left out. Escape or Close returns focus to the control that opened it.
- **Process graph:** a **Find by name or PID** box (Enter for the next match, matches outlined, status "1 of n") and **Fullscreen** (Fullscreen API, in-page overlay where unavailable, Escape to leave), next to the existing drag, wheel zoom, fit and reset controls.
- **Tests:** new `tests/evidence-inspector-core.cjs` (node:test: documented vs text-match rules, word boundaries, bounds, defanging, nothing invented without records) and `tests/evidence-inspector.cjs` (browser: all three entry points, provenance, links, defanged indicator, guidance, navigation, focus return, process graph find and full screen).
- The app reads **MalTrace V58**.

## V57: comparison engine 2.0

- **Engine 1.1.0** (`web/compare-engine.js`). The same ATT&CK technique reported at parent and sub-technique level (T1059 in one report, T1059.001 in the other, same evidence type, no exact match) now counts as one comparable item at half credit instead of two unrelated findings. Sibling sub-techniques are not paired. Everything else is the 1.0.0 formula; without such pairs the scores are identical.
- **Reproducible baseline.** Engine 1.0.0 is kept unchanged as `compareBaseline()`. `tools/run-benchmark.mjs` and the Benchmark page evaluate both engines on both datasets every time.
- **New synthetic dataset** `synthetic-v57-drift-1` (`web/benchmark-dataset-drift.js`, generated by `tools/build-benchmark-dataset.mjs`; the v41 dataset is byte-for-byte unchanged): 40% of behavioral sub-technique findings renamed to their parent. Baseline F1 at 0.5 drops from 65.7% to 45.4%; engine 1.1.0 keeps 60.6% with the same false positive rate. On the original dataset both engines give the same fingerprint `d0228744`.
- **Match summary** (Compare, before the detailed explanation): shared findings and granularity pairs, the heaviest one-sided differences, related ATT&CK techniques, defensive recommendations from the bundled ATT&CK detections and mitigations (loaded on demand, never fetched), and two lists, **What the evidence supports** and **What it cannot establish** (`comparisonConclusions()`), that state, for example, that similarity does not establish a shared family or author and that evidence available on one side only is not evidence of absence.
- **Overlap of the smaller report**: a new metric tile beside similarity (matched weight over the smaller side's comparable weight). It never ranks; it shows when a low similarity comes from one report recording much less.
- **Explanation:** "Why this similarity result" counts related findings, lists granularity pairs separately and has a **Half credit** reason; findings in a pair no longer appear as lowering the score. The methodology text lists the new step.
- **Ranking:** each reference shows its shared and related counts and its evidence coverage (`coverage 2/2`). Equal scores stay ordered by name.
- **Code similarity review:** register-size and displacement normalization in `auto-match.mjs` was evaluated on real Ghidra indexes of 12 benign binaries and changed no score, so it was not adopted (METHODOLOGY.md).
- **Fixed:** on phones the Benchmark page's new engine table widened the page; it now scrolls inside its own container (found by the V56 workspace audit at 390 px). The virtualized timeline kept its scroll position when the row-height estimate changed on narrow screens (rows that wrap are taller); before, scrolling to the end could jump back several hundred rows.
- **Tests:** new `tests/compare-engine-v57.cjs` (node:test) and `tests/match-summary.cjs` (browser); `compare-explain`, `compare-insights` and `benchmark` follow engine 1.1.0 and the new tile; `sandbox-workspace` searches the timeline for rows outside the rendered window.
- The app reads **MalTrace V57**; the About line names engine 1.1.0 and the kept 1.0.0 baseline.

## V56: reliability and performance

- **Long tables render as you scroll.** The API call timeline (Dynamic analysis and the run report) no longer pages 200 rows at a time behind **Show 200 more events**: every event is reachable by scrolling, and only the rows near the visible part are in the page (new `web/virtual-table.js`). The 10,000-event synthetic session keeps about 40 rows in the DOM, and scrolling through it never blocked the page for more than a few frames in the audit. Tables of 150 rows or fewer render whole, as before. Screen readers still get the row count and position (`aria-rowcount`, `aria-rowindex`).
- **Selection stays in view.** The workspace re-renders after every selection; the timeline now scrolls back to the selected event (or to where you were) instead of jumping to the top.
- **Bookmark selected** works on every matching event (not only the rendered ones) and refuses more than 200 at once rather than creating hundreds of case entries.
- **Less recomputation in `compare()`**: rarity weights and the query's evidence types are computed once per comparison instead of once per reference. Scores and rankings are identical (benchmark fingerprint `d0228744`, engine 1.0.0).
- **Audit and negative tests.** New `tests/workspace-audit.cjs` opens every room and Settings at the test width, clean and with every saved preference corrupted in six ways (invalid JSON, wrong types, a prototype-pollution payload), and loads the 10,000-event session and the 200-report library with timing. New `tests/reliability.cjs` (node:test) checks that missing Ghidra, objdump and YARA, malformed or cross-origin requests, undersized files and a remote server that refuses connections all return bounded errors without local paths or tokens, and that the server keeps serving. Both found no new defect in the server or the room routing; the audit's results are in VERIFICATION.md.
- **Test fix:** `tests/ui-redesign.cjs` waited for the Encyclopedia reference table to lay out before measuring a cell (it failed once at 390 px under load).
- The app reads **MalTrace V56**.

## V55 RC: professional investigation workspace

- **Visual identity:** neutral charcoal frosted glass with one blur level (12 px) on top-level panels only, much lower background and aura saturation (the blue, green and red breathing auras stay), white primary text and gray secondary text. Vivid color is kept for selections, severity, categories and evidence highlighting. Room hues and Phosphor icons are unchanged.
- **Consistent layout:** one table style across workspaces (full width, left-aligned, same padding and header weight), consistent section spacing, Encyclopedia identifier columns that never break mid-word, and fewer repeated descriptions.
- **File selection:** the visible native file inputs (Automatic Code Compare and Inspect functions) are replaced by accessible pickers: a labelled button, drag-and-drop, the selected file names and sizes, and a type error before a file reaches its handler. Report import in Compare, session import in Dynamic analysis and Open executable in Static analysis also accept dropped files. Existing size, format and PE validation is unchanged; nothing is uploaded.
- **Settings** opens from a gear icon in the header and has four groups: **General** (hardware recommendation, processing location), **Analysis Setup** (local tool paths and remote connections together, with one **Check setup** action that runs the tool version checks and summarizes tools, the CAPE sandbox and remote connections), **Storage & Data** (analysis cache and settings backup) and **About & Diagnostics** (version, resource monitor, analysis queue). Background processing, monitoring, caching and limits are automatic; the former threshold, queue and cache-limit forms are under **Advanced limits (optional)**.
- **Encyclopedia:** the 120 profiles keep their citations and ATT&CK mappings; reference tables read more easily, unavailable evidence stays labelled, and **Compare MITRE profile** / **Compare with selected report** lead to Compare.
- **Tests:** new `tests/ui-redesign.cjs`; suites that opened Settings from the navigation or used its old groups follow the new structure.

## V54 RC: one Analysis page

- **Navigation:** Compare, Analysis, Encyclopedia, Investigations and Settings. Compare stays the default page. The header button that opens the case board is now **Cases**, so it no longer shares a name with the Investigations page.
- **Analysis** has **Dynamic** and **Static** tabs. Dynamic merges the former Standard view and the Sandbox workspace; Static is the former Expert Workbench. Old routes (`#sandbox-title`, `#run-title`, `#expert-title`, `#history-title`, `#threat-intel`) still open the right place, and saved investigation tabs for the old Sandbox room open in Dynamic.
- **Dynamic analysis workspace:** session source (live CAPE run, demos, CAPE JSON import), a session overview with the file overview and hash-lookup links, a **Live session** / **Recorded session** label (live only for a CAPE task started from MalTrace in this browser session with its console available; reports, the benign recording, local videos and demos are recorded), the sandbox display and screenshots, the process tree, the evidence inspector, and sections for API timeline, Replay, Evidence graph, Network and indicators, Files and registry, Findings, Vulnerabilities, Compare and Investigation summary. The process tree, display and inspector are separated by resizable dividers (pointer or arrow keys; widths kept in this browser) and the side panels and tables scroll independently. The run report of the latest run or demo follows the workspace.
- **API call timeline:** the card list is replaced by a table with Timestamp, Process, PID, API call, Category and Result; search; sorting on every column (`aria-sort`); category and result filters; a sticky header; semantic category colors that keep the reported category text; 200 rows at a time. Repeated "Add timeline to case" buttons are replaced by compact bookmark icons, and **Bookmark selected** adds several recorded events at once. Bookmarks keep the source field, report, provenance and route. The run report uses the same table. The former API events counts are under **Calls per API**.
- **Threat intelligence** is no longer a separate panel: file reputation is in the file overview (Dynamic session overview and Static file hashes), related reports and malware family references in Compare, ATT&CK in Findings, observed indicators (now shown defanged; the CSV export keeps exact values) in Network and indicators, CVE and CVSS in Vulnerabilities, and defensive recommendations and sources in the Investigation summary. The cross-report Threat intelligence workspace opens from Investigations.
- **Investigations** (former History): cases summary with Open cases and Build investigation report, the saved report list (Open in Compare, Open in Analysis, Findings and intelligence), My library, and the link to the Threat intelligence workspace.
- **Tests:** new `tests/dynamic-analysis.cjs` (complete workflow with the benign recording, a benign PE fixture and synthetic reports). Suites that used the old rooms, tabs, labels or panel follow the new structure.

## V53 RC: Compare consolidation

- **One workspace.** The standalone Code Evidence section is gone. Manual function inspection opens from a compact **Inspect functions** action (setup panel and the comparison's Code evidence section) as a closable inspector inside the comparison workspace. The `#code-evidence` route still opens it. There is one manual function form and one Automatic Code Compare tool.
- **Where they match** is now one evidence card for every matched finding, used for report × report and report × MITRE profile. Each card names both owners, the finding or technique, the evidence text, its classification, source fields and provenance, and holds the shared Assembly + C viewer when either side supplies code. Otherwise it says "Code evidence unavailable: …" with the reason. Cards with code come first. The overview shows three cards and offers the rest; Detailed shows all. Report comparisons previously showed shared findings only in Detailed and without code.
- **No duplicate viewers.** "Why this match?" explains the score and links to the card. The Evidence inspector shows code only for one-sided findings and links shared findings to their card. The saved-index **Code similarity** panel moved into one **Code evidence** section, which lists for each side how many matched findings carry code and whether a sample hash allows a saved index. Matched function pairs from saved indexes open in the same viewer (assembly only; indexes store no C, and the C block says so).
- **Textual vs verified.** Cards are labeled **Textual match** (same finding ID and evidence type in both reports) or **Documented association** (report technique documented for the profile), neither of which is verified behavior. The viewer states that colors compare code text. Unavailable code reads "Code evidence unavailable: …" everywhere.
- **Code similarity false matches.** The runtime filter in `web/auto-match.mjs` now also recognizes MinGW-w64 runtime and startup names (x64 and x86 spellings). On the benign fixtures, the x86 debug/release pair fell from 0.613 to 0.050 and x64 debug/release from 0.399 to 0.237. Stripped binaries keep Ghidra's `FUN_…` names, so their runtime cannot be recognized by name: `rankFunctions` now reports `unnamedPairs`, and Compare and Automatic Code Compare warn when matched pairs are unnamed (the stripped GUI and console fixtures still score 0.532 through runtime code). The finding scorer `compare()` is unchanged (engine 1.0.0).
- **Layout.** References are a compact strip in the setup panel on wide screens and follow the comparison below 771 px, so the comparison uses the full width and its metrics stay in the first screen at 1280, 830 and 390 px. Comparison tables share one style: full width, left-aligned, fixed column widths with a consistent label column, captions above, horizontal scrolling for the wide findings table on phones. Hashes in the metadata table wrap instead of overlapping, and viewer tabs no longer break words.
- **Tests:** new `tests/compare-consolidation.cjs`; `auto-compare-core.cjs` covers the MinGW names and unnamed pairs. Existing suites follow the card and the inspector.

## V52 RC: evidence persistence

- Compare and Sandbox preserve accepted report files byte for byte and verify SHA-256 before opening or downloading them. Merged same-sample library entries retain links to each original.
- Saved Sandbox reports can retain analyst-attached PNG/JPEG screenshots and images retrieved for a verified CAPE task. Local hashes are checked before restored screenshots are shown; missing or damaged evidence remains unavailable.
- Investigation tabs restore Compare selections and filters, or the linked Sandbox report, evidence selection and Replay state. Case filters, bookmarks and notes stay in the local browser profile. V50 replay annotations with transient session IDs are available through an explicit export for manual matching.
- The investigation report builder can include restored screenshots in PDF and lists their hashes and provenance in JSON/CSV. Exports do not contain local image URLs. The comparison engine and semantic code highlighting are unchanged.

## V51 RC: repository consolidation

- The `v50` tag (`cca1353`, `claude-yara`) is the complete parent baseline. It already contains the V45 code-index/layout, V46 glass UI, V47 reference library, V48 semantic highlighting, the separate investigation sequence `investigation-v45`–`investigation-v49`, and V50 YARA / Assembly + C.
- `origin/main` (`82213a1`) held V44 + Demo Suite 2.0 and one additional, now-completed work claim. The candidate merged that ancestry while keeping the V50 implementation. The footer had still said V48; the local `v51-rc` checkpoint displays V51 RC.
- The two V45–V48 number sequences remain distinct: app versions above and investigation checkpoint tags below. The earlier tags were retained. `v50` and `v51-rc` can be checked out separately for rollback.

## V50: YARA evidence and Assembly + C code view

- **YARA rule matches** (`server/yara.mjs`, `web/yara-evidence.js`):
  - CAPE imports keep the YARA results CAPE already reports (`yara` and `cape_yara` on the target, dropped files, payloads and process dumps), with their source field.
  - Static Workbench → Layout → **YARA scan**: scan the opened file with your own rule file and a YARA or YARA-X tool installed on this computer (`yr`, `yara64` or `yara` on PATH, Settings → Dependencies, or `MALTRACE_YARA`). Rule files are UTF-8, at most 1 MiB, without `include`. Matches are saved with the PE inspection report.
  - Compare → Supporting evidence: **YARA rule matches (separate evidence)** lists rules shared by both reports or found in only one, with source, scope and defanged matched strings. Not part of the similarity score; scoring is unchanged (engine 1.0.0).
  - Exports carry an optional `yara` field; the report builder has a **YARA rule matches** section.
  - Rules are never downloaded and files never leave the computer.
- **Assembly + C**: code viewers show the Assembly block and the Decompiled C block together by default. **Assembly** and **Decompiled C** remain as single views. **Show mapped assembly** marks the Assembly block without leaving Assembly + C. A pre-V50 stored "Assembly" (which was also saved when it was only the default) opens as Assembly + C; an explicit Decompiled C choice is kept.
- **Tests:** new `tests/yara.cjs` (node:test: parsers, bounds, rule checks, runner clean-up, endpoint) and `tests/yara-browser.cjs`; `code-highlight.cjs` and `compare-insights.cjs` follow the new default view.

## Investigation milestones (on top of V48)

- V45: Added browser-local investigation cases and a provenance-aware evidence board.
- V46: Added local global/workspace search and resumable investigation tabs.
- V47: Added deterministic summaries, qualified evidence/analyst annotations, and synthetic comparison edge-case validation without changing similarity.
- V48: Added a configurable investigation report builder with preview, PDF via browser print, JSON, and tabular CSV.
- V49: Reliability and desktop readiness.
  - Settings backup and restore (`maltrace/settings-v1`, 32 KiB): browser preferences and bounded server values only. Credentials, tool paths, remote profiles, reports and cases are never included. The server rejects malformed settings shapes.
  - The report builder loads on demand. Global search reuses saved-index metadata until it changes. Detached code viewers no longer accumulate. Case autosave ignores cross-tab refreshes while an edit is pending.
  - Fixed: the Global search button showed no icon (its symbol was missing from the bundled sprite), and the new header buttons were taller than Setup Guide, which pushed Compare's metrics below the first screen at 390 px. Opening an Encyclopedia investigation tab no longer resets Compare's filters: each tab restores only its own room's controls.
  - New `docs/DESKTOP.md`: requirements, start/stop, where state is kept, what the settings backup covers, resource use and packaging status.

## V48: code comparison highlighting

- **Side-by-side code viewer** (`web/code-highlight.js`):
  - Assembly and Decompiled C tabs, with line numbers, instruction addresses when the source gives them, function names and the evidence source of each side.
  - The two sides scroll together line for line. Selecting a line selects its aligned counterpart and scrolls it into view.
  - The viewer can open full screen, using the Fullscreen API, or an in-page overlay where the API is unavailable.
- **Line-level evidence colors** (Wireshark-style coloring rules, like the V47 tactic colors):
  - green: exact match;
  - yellow: partial match;
  - blue: related documented evidence;
  - purple: unique evidence;
  - gray: unmatched or unavailable.
  - Each color is a translucent background with a left rule and a gutter glyph (`=` `≈` `↔` `◆` `·`), so syntax colors stay readable and color is never the only cue.
  - Colors come only from associations that already exist: the `compareCode()` alignment, the same alignment over two reports' excerpts of a shared finding, Ghidra's pseudocode-to-instruction mapping, and a shared finding or ATT&CK technique. Rules are listed in METHODOLOGY.md.
- **Controls:**
  - a persistent **Highlighting on/off** switch;
  - **Show all code / Show matched evidence only**;
  - **Previous match / Next match**;
  - a color legend;
  - search within the displayed code.
  - Settings are kept in `maltrace.code.highlight.v1` and apply to every viewer. Off keeps the new syntax colors and hides the evidence colors.
- **Where it appears:**
  - **Code Evidence** (Ghidra function pairs): replaces the Assembly diff / Pseudocode diff tables. **Show mapped assembly** now appears after selecting a C line.
  - **Evidence inspector:** one viewer for both reports' excerpts.
  - **Why this match?** proofs.
  - **Report vs. public profile** cards: the profile side says "Reference code unavailable: public ATT&CK profiles document techniques, not executable code."
- **Evidence integration:** each viewer lists the comparison finding, evidence references, the documented ATT&CK association, and report provenance. Missing code is stated per side ("Reference code unavailable: …").
- **Unchanged:** the scoring engine (1.0.0), the Code Evidence similarity count, CSP and server hardening. The server only registers the new static file.
- **Tests:** new `tests/code-highlight.cjs`; `tests/compare.cjs` follows the new Code Evidence layout.

## V47: Encyclopedia and ATT&CK reference library

- **ATT&CK data:**
  - The bundled Enterprise and ICS v20.1 (released 2026-11-05) is still the latest official release.
  - The downloaded STIX files match the bundled SHA-256 digests exactly, so the data was regenerated from the same release rather than upgraded.
  - The release date is now recorded, and the tactic order comes from the official matrices (v20 renamed Defense Evasion to Stealth and added Defense Impairment).
- **Profiles: 50 → 120.** `tools/build-attack-catalog.py` keeps the 50 curated profiles unchanged and adds the 70 best-documented malware families (at least 20 active Enterprise mappings).
  - Each profile records its classification source, coverage (limited below 10 Enterprise mappings), the discovery sentence when ATT&CK states one, CVEs named in the ATT&CK text, dated campaigns and reference publication dates.
  - Derived categories come only from what the first sentence says the software *is*.
  - Technique sources are stored as positions in the reference list (eager file: 694 KB for 120 profiles).
- **New `web/attack-library.js`** (about 0.8 MB, loaded on demand): background descriptions, per-technique usage text, technique descriptions, detection strategies and mitigations for the 432 techniques used.
- **Encyclopedia:**
  - evidence availability (published, observed, educational illustration, unavailable);
  - an ATT&CK matrix with semantic tactic colors and an Evidence inspector;
  - a campaign timeline, detection guidance, mitigations and relevant CVEs;
  - sortable tables with sticky headers, a platform filter, full-width articles, and dated references.
- **Compare:** category and platform filters for public references; limited-coverage labels; selecting a technique highlights it across the comparison. Scoring is unchanged (engine 1.0.0).
- **Tests:**
  - new `tests/reference-library.cjs` covers dataset consistency, the on-demand library, standardized sections, linked highlighting, sorting, Compare filters, bookmarks and render time;
  - Encyclopedia, public-compare and public-bookmarks tests now take the profile count from the catalog.

## V46: full-width glass workspace

- **Full width:** every room (Compare, Standard and Expert Analysis, Sandbox, Threat Intelligence, Encyclopedia, History, Demo Center, Benchmark) uses the viewport width with a 10–24 px gutter. Settings widens to 1280 px.
- **Glass design system** (`<style id="glass-workspace">` in `web/index.html`):
  - top-level panels are dark tinted frosted glass: translucent background, 16 px blur, a thin translucent border, an edge highlight and a soft sheen;
  - nested panels use a light tint without blur, so blur is never stacked;
  - where `backdrop-filter` is unsupported, panels fall back to near-opaque.
  - The animated aura and wireframe stay visible behind the panels. Compare stays blue, Standard green, Expert red, and the hue transitions smoothly between rooms (`@property --h`; off under reduced motion). Demo Center, Benchmark and History use the Compare aura.
- **Fewer accordions:** these now show immediately as sections with headings:
  - Automatic Code Compare, Code Evidence and My library;
  - Analyst review, Process branches and timeline, Report source and metadata, Recorded events, Aligned steps and the Shared/Only-in lists in Compare;
  - the Analysis expert details, evidence categories and API timeline;
  - Threat intelligence blocks and Intel correlations, Demo Center expected observations, and the Sandbox process graph (still behind a disclosure above 150 processes).
  - Disclosures remain for long or alternate views and advanced filters: Filters and demos, process list, full report explorer, imports, CAPA rules, methodology, graph options and Settings groups (which gate live hardware polling).
- **Denser layout:**
  - evidence rows sit in a full-width multi-column grid instead of one card each;
  - a single report side spans the row;
  - nested blocks become divided sections;
  - tables use tabular numbers and sticky headers;
  - code viewers and the evidence graph are taller;
  - the Compare reference list is sticky.
- **Fixed during testing:** `backdrop-filter` makes each panel a stacking context, so the reference search popup was hidden under the sticky reference list. The panel that holds focus or an open popup is now lifted above its neighbors. Headings that receive focus from navigation no longer show a focus box.

## V45: reusable code indexes

- **Saved code indexes** (`code-index-library.js`): every function index made with local Ghidra (Static Workbench → Index functions, or Automatic Code Compare) is kept in this browser's IndexedDB (`maltrace-code-index`), keyed by the executable's SHA-256.
  - It holds at most 40 indexes or 16 MiB; the oldest are removed first.
  - Records are checked against the same bounds as a fresh index when read. A damaged record is ignored and counted, never shown.
  - Nothing is sent anywhere, and no index is ever made up.
- **Automatic Code Compare:**
  - Choosing a file whose SHA-256 already has a saved index reuses it instead of running Ghidra again; the status says how many were reused.
  - A new **Saved code indexes** list adds a saved index as a reference or as the sample without choosing the file, or deletes it.
- **Static Workbench:** opening a file with a saved index shows its functions at once ("Saved index from …"). **Index functions** still runs Ghidra again to refresh it.
- **Compare:** a new **Code similarity (separate measure)** panel appears when both reports have a sample SHA-256 with a saved index. It shows the indexed-assembly score, matched function pairs and coverage.
  - It is never added to the similarity score, and `compare()` is unchanged (engine 1.0.0).
  - Without both indexes it says "Code index unavailable", which is not evidence that the code differs.
- **Connections:** the process graph no longer stops at 60 process records. **Show next N processes** pages through the rest, and the partial-view notice stays until every record is shown.
- `ROADMAP.md` refreshed: the V40 Function Explorer and Automatic Code Compare are marked done.
- **Repository layout:** files are grouped into folders. `start-maltrace.bat`, `README.md`, `CLAUDE.md` and `AGENTS.md` stay at the root.
  - `server/`: `server.mjs` and the server-only modules.
  - `web/`: `index.html`, every browser script and `web/demo/`. URLs are unchanged, so scripts are still served at `/<name>`.
  - `docs/`: all documentation, the changelog and the licenses.
  - `examples/`: now also holds `aurora-cape-demo.json`.
  - The launcher, tests, tools and the ATT&CK generator use the new paths. The empty `.dist/` folder was removed.
  - No file was deleted: every moved file is still used by the server, the page, a test, a tool or the docs.

## Demo & Validation Suite 2.0 (on V44)

- **Demo Center** (`demo-center.js`, `#demo-center`, linked from Compare): 21 demonstrations in seven groups (Getting Started, Static Analysis, Behavioral Investigation, Advanced Comparison, Evidence Visualization, Threat Intelligence, Benchmarking).
  - Each card shows its difficulty, dataset type, the features demonstrated and the expected observations.
  - **Open investigation** and **Open comparison** import the fixtures through the normal importers.
- **Fixtures:**
  - Benign PE executables (x64/x86, debug/release, and a GUI dialog) with C sources and a reproducible build: `fixtures/pe/`.
  - A deterministic synthetic generator, `demo-fixtures.js`, which writes `fixtures/demo/` through `tools/build-demo-fixtures.mjs`:
    - six category reports and 13 comparison scenarios, with expected relationships written independently of the engine;
    - small, medium and large evidence graphs and a synthetic replay;
    - 100, 1,000 and 10,000 events and a 200-report library;
    - error fixtures;
    - a MalTrace feed and a STIX bundle with CVSS 3.1 and 4.0;
    - a labeled benchmark corpus, evaluated with `tools/run-demo-benchmark.mjs`.
  - A genuine benign recording (`tools/record-benign-session.ps1`, `fixtures/recordings/`): it captures only the fixture's own dialog window.
  - Illustration frames with a visible SYNTHETIC banner, plus an invalid image (`fixtures/screens/`).
- **Built-in demo samples:** Sample A, B, C and Benign control now carry richer simulated evidence.
  - Static and dynamic findings with ATT&CK IDs, sample metadata, process trees with documented parents, timelines and network metadata (reserved `.example` domains, documentation IP ranges).
  - Sample A shares 10 of the 16 techniques in the bundled WannaCry profile, so "Report vs. public profile" has real overlap to explain; the UI still states that the overlap is not attribution.
  - Sample C is static-only and closest to A. **Add simulated sandbox evidence** still adds its Startup-folder finding.
- **Compare, clearer ownership:**
  - The public-profile comparison names both sides everywhere: "Shared by both", "Only in <report>" and "Only in <profile>" replace "In this report only" and "In this profile only".
  - A new table, **Where each technique comes from**, lists every technique with its side: the report's evidence type and excerpt next to the MITRE profile.
  - **Where they match** cards show the report evidence (left, "Your report") beside the MITRE documentation (right, "MITRE ATT&CK public profile").
  - The local "Why this match?" panel says "only in <name>" instead of "sample-only" and "reference-only".
- **Code excerpts in Compare:** a finding may carry an optional `code` excerpt (assembly and/or C pseudocode, see CONFIGURATION.md). Compare shows it in the match cards, side by side when both reports supply one. The built-in samples carry simulated excerpts that are labeled "Simulated excerpt: written for demonstration, not decompiled from a real file". Public profiles never show code.
- **Sandbox:** a new provenance, "Recorded benign session", for files that declare `recording.kind: "benign-recording"`.
- **Fixed:**
  - Thumbnails, side-by-side views, the replay stage and the print view now show "Evidence unavailable" for images that cannot be decoded, instead of a broken image.
  - The replay banner no longer lowercases proper nouns in the provenance label.
- **Server:** serves the fixture images, the recording and the benign EXEs read once at startup (exact names, at most 4 MiB each).
- New tests: `tests/demo-fixtures.cjs` (node:test), `tests/demo-center.cjs`, `tests/demo-pe-tools.cjs`. Guide: `DEMO.md`.

## V44

- Added the **Threat intelligence workspace** (`intel-workspace.js`, `#intel-workspace`, linked from Analysis, the threat intelligence panel and the Encyclopedia).
- **Sources:** read-only intelligence feeds that the analyst imports as files: MalTrace feed `maltrace/intel-feed-v1` or a STIX 2.1 bundle with hash, IPv4, domain, URL and registry patterns. Feeds are validated, bounded (24 MiB, 20 feeds, 20,000 indicators) and stored in IndexedDB. Nothing is queried online.
- **SHA-256 lookup** searches the reports and feeds in this browser. Online services remain manual links.
- **Indicators:**
  - Types: hashes, IP addresses, domains, URLs, file paths and registry keys, drawn from every report and Sandbox session and from the imported feeds.
  - Deduplication by normalized value.
  - Each indicator shows its source field, report, feed, family, confidence, times and citations.
  - Search, type and origin filters, and CSV/JSON export (with CSV formula-injection protection).
  - Values are shown defanged and are never links.
- **Correlations** separate *confirmed matches* (the same value recorded in two or more reports, each linked to its source field and to Compare and Sandbox) from *documented associations* (a value an imported feed lists, linked to the Encyclopedia entry when the family matches a bundled profile).
- **ATT&CK explorer:**
  - A tactic-column matrix for one report, or side-by-side coverage for two (A, B, A+B).
  - Technique details show the bundled detection and mitigation guidance, evidence from each report (or "Evidence unavailable"), and the MITRE page with published references from the bundled profiles.
- **Vulnerabilities:** CVE records from reports and feeds, with CVSS 3.1 and 4.0 scores, vectors and sources, vendor advisories and published mitigations. CVSS stays separate from severity and similarity.
- **Encyclopedia** articles add "Intelligence from your workspace": related library reports (three or more shared techniques, labeled as technique overlap and not attribution), published indicators from imported feeds, and links to the ATT&CK explorer and Compare.
- Release label set to MalTrace V44. New test: `tests/intel-workspace.cjs`.

## V43

- Added **Sandbox → Replay** (`replay.js`): steps through recorded events (process start, reported API events, timed network records and screenshots) in recorded time order. A banner states that it replays recorded data and is not a live session.
- Controls: play and pause, playback speed (0.5–4× steps), timeline scrubbing, previous and next event, and fullscreen. Events can be searched and filtered by category and by process.
- Screenshots are synchronized only from documented data: the event link recorded in the report first, otherwise the nearest earlier capture by documented time, which is labeled as such. The stage shows the capture time, session identifier, provenance, and an on-demand image SHA-256 check.
- Event bookmarks and analyst notes are kept per session in this browser (bounded) and included in **Export session evidence**. Activity without timestamps is listed separately rather than placed on the timeline.
- New test: `tests/replay.cjs`.

## V42

- Added the unified evidence graph (`evidence-graph.js`): processes, files, registry, network, ATT&CK techniques, capability findings, screenshots and references. It appears as the Sandbox **Evidence graph** tab, and in Compare → Supporting evidence as a side-by-side comparison graph.
- Relationships come only from report data: parents from reported PIDs, actors named in network records, and PIDs documented in screenshot metadata. Links inferred from text matches are labeled as inferred. Everything else is placed under its category without implying cause.
- Graph controls: drag to pan, wheel and keyboard zoom, fit, fullscreen, minimap, node search, expandable and collapsible categories with progressive loading (40 at a time, up to 2,000 per category), category filters, severity highlighting, SVG/JSON export and a list view.
- The comparison graph marks shared items, selecting an item selects its match in the other graph, and evidence types available on only one side are listed.
- New test: `tests/evidence-graph.cjs`.

## V41

- The comparison engine moved to `compare-engine.js` (engine 1.0.0) without changing its scores, and is shared with Node for the benchmark.
- Compare explains each result: the overall score, a category breakdown chart, reasons, shared and unique findings, the scoring methodology, and wording that separates similarity from probability, family attribution and severity.
- Added a side-by-side findings table with evidence availability, an evidence inspector with evidence classes (observed, documented, inferred, synthetic, unavailable), a sources and versions table, and comparison export (`maltrace/comparison-v1`).
- File imports record the report SHA-256, file name, engine version and ATT&CK version. The original file is kept in IndexedDB (128 MiB budget) and can be downloaded from History after a hash check.
- Added the Benchmark Results page, a deterministic synthetic dataset (`tools/build-benchmark-dataset.mjs`), a CLI runner (`tools/run-benchmark.mjs`), METHODOLOGY.md and BENCHMARK.md.
- New tests: `compare-engine` (node:test), `compare-explain` and `benchmark` (browser).

## V40

- Navigation has six sections: Compare (landing page), Analysis, Sandbox, Encyclopedia, History and Settings. Analysis offers Standard and Expert presentations of the same evidence.
- Removed Lightweight mode and the Performance Mode switch. Settings → Processing Location chooses local or remote retrieval without hiding features; animation load is reduced automatically. V39 preferences migrate.
- Added the Sandbox investigation workspace: session display with frame player, fullscreen and local recorded-session playback, process tree and graph, evidence inspector, severity, and timeline, connections, DNS/HTTP, files, registry, API events, screenshots and metadata tabs.
- Added screenshot evidence management: provenance labels, documented capture time/process/event, timeline synchronization from documented metadata only, side-by-side comparison, analyst-supplied images, thumbnail cache, and screenshot metadata in exports.
- Compare shows evidence coverage and comparison confidence beside similarity and severity, plus file metadata, static vs. behavioral findings, missing evidence, process graph and screenshot comparisons.
- Expert workbench adds hashes, entropy, exports, function navigation, CAPA capability findings and evidence bookmarks.
- Added a threat intelligence panel built from bundled ATT&CK data, supplied CVE/CVSS records and observed indicators, with manual hash-lookup links only.
- Encyclopedia articles state indicators, defensive recommendations and screenshot evidence explicitly and label the behavior tree as an educational diagram.
- Added ARCHITECTURE.md and six browser test suites.

## V39

- Added a persistent analysis mode selector, hardware guidance, optional dependency detection, performance controls and live resource monitoring.
- Added a bounded local task queue, cancellation and timeouts, and a persistent cache for completed static-analysis outputs.
- Added read-only CAPE-compatible connection profiles and completed report retrieval with source tracking and volatile credentials.
- Added unified reports for file import, local PE inspection and remote retrieval, with legacy JSON support and browser PDF printing.
- Grouped Settings into six searchable sections. Retained Compare as the landing page and kept workspace presentation independent of analysis mode.
- Renamed the working application folder to `MalTrace`; updated launcher discovery for the new location.
