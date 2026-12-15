# AGENTS.md

Shared progress board for every coding agent working on MalTrace (Claude Code, Codex, others). Agents do not share conversation context, so **this file is the shared memory**. Project guidance (commands, architecture, conventions) lives in `CLAUDE.md`; read it too.

The project is a git repository pushed to a private GitHub repo. Git history shows *what* changed; this file records *why*, what was tested, and what is left.

## Development priorities (feature freeze lifted 2026-12-15)

The V60 feature freeze was lifted by the user on 2026-12-15 (docs/FEATURE_FREEZE.md); new features are allowed. Every session follows these rules unless the user explicitly asks otherwise:

- Direction: prefer work for the audience in docs/POSITIONING.md (SOC analysts and incident responders deciding whether an alert on a Windows executable is a true or a false positive). Features for other audiences need a stated reason.
- Out of scope: any LLM integration; detection, classification, verdicts and family attribution.
- Bug fixes come with a reproducing test; performance work is measured before and after.
- Comparison scoring changes need a hypothesis, a benchmark against **both** kept baselines (engine 1.0.0 `compareBaseline()` and engine 1.1.0 `compare()`, fingerprints `d0228744` / `a77621d3` / `5233ab05`), a version bump and updated METHODOLOGY.md, COMPARISON_METHODOLOGY.md and BENCHMARK.md. Never edit `compareBaseline()`.
- Never present synthetic or inferred data as observed; record passed, failed, skipped and unverified tests separately.

## Git workflow

- Before starting: `git pull` on `main`, then create your own branch named after your agent ID (`git switch -c claude-compare`).
- Commit in small steps and push your branch. Merge into `main` only when your task is done and the tests listed in your log entry pass.
- Include your `AGENTS.md` updates in the same commits as the code they describe.
- Never commit samples, secrets or local state; `.gitignore` covers the usual cases.

## Protocol

1. **Before starting:** pull, then read this whole file. Check **Active work** for anything that touches the same files as your task.
2. **Claim:** add a row to **Active work** naming your agent ID, the task, and the files you expect to edit. Commit and push it to `main` right away, before you edit any code, so other agents see the claim.
3. **Don't touch claimed files.** If you must, add a note under **Blockers / questions** and stop, or coordinate through the user.
4. **While working:** keep your row's status current (`in progress`, `testing`, `blocked`).
5. **When finished:** remove your row from **Active work** and add an entry at the top of **Log**: what changed, which files, which tests you ran with their results, and what is left. Be honest about what was not verified.
6. Keep entries short. Move resolved blockers into the log. Trim log entries older than the current release into a single summary line when the log gets long.

Agent ID format: `<tool>-<short-topic>`, e.g. `claude-compare`, `codex-settings`. Use the same ID for the whole task.

## Avoiding collisions between parallel agents

- **Ports:** each agent uses its own server and test ports. Pick from the block assigned to your row (for example agent 1 uses 21000–21099, agent 2 uses 21100–21199) via `MALTRACE_PORT` and `MT_TEST_PORT`. Several test files hard-code default ports, so always set `MT_TEST_PORT` explicitly.
- **State:** set `MALTRACE_DATA_DIR` to your own temporary directory. Never point at the default `~/.maltrace-v39` while another agent or the user's server is running.
- **Hot files:** `web/index.html` (one ~450 KB file), `server/server.mjs` and `web/compare-ui.js` are edited by most features. Only one agent at a time should claim each of them. Use small, exact edits, never full rewrites.
- **Generated files:** `web/attack-catalog.js` and `web/attack-reports.js` come from `tools/build-attack-catalog.py`, `web/benchmark-dataset.js` from `tools/build-benchmark-dataset.mjs`, and `fixtures/demo/` from `tools/build-demo-fixtures.mjs`. Don't hand-edit them.
- **Release docs:** only the agent finishing a release updates `docs/CHANGELOG.md` / `docs/VERIFICATION.md`. Other agents record their results in the log below.

## Current state

Updated 2026-12-16 by claude-ui-spacing.

- **Direction (2026-12-15):** the V60 feature freeze is lifted (docs/FEATURE_FREEZE.md). MalTrace is positioned for SOC analysts and incident responders deciding whether an alert on a Windows executable is a true or a false positive (docs/POSITIONING.md); the revised research question there awaits the thesis supervisor's approval, RESEARCH_FOUNDATION.md keeps the old one until then. LLM integration, detection, verdicts and family attribution stay out of scope.
- **Branches.** The user's rule: commit locally, push only when asked, and then only the work branch, never `main`. Chain built on `Maltrace-v60` (`2eee575`): `claude-positioning` (`b6d6dfe`, POSITIONING.md, freeze lifted) → `claude-compare-clarity` (`b19dc79`, one confidence tile, severity below the tiles, "rule strength") → `claude-sandbox-testcase` (`2edea4c`, tc-behavior program, ground truth, converter, first sandbox results) → `claude-sandbox-drop` (`b5836d6`, Hybrid Analysis / ANY.RUN reports dropped straight into Compare) → `claude-attack-filter` ("ATT&CK techniques only" option, processes and DNS from sandbox reports) → `claude-ui-spacing` (spacing fixes; **pushed to `origin/claude-ui-spacing` on 2026-12-16**, which carries the whole chain). Each branch contains the previous ones.
- **Not in that chain:** `claude-v60-verify` (`41a2b1c`, from `Maltrace-v60`) holds the CSP fix `612836e` (inline scripts allowed by SHA-256 instead of `'unsafe-inline'`) and its tests; its verification is paused (see its Log entry). Pushed to `origin/claude-v60-verify` on 2026-12-16. It must be merged with the chain before a release.
- **Remote:** `origin/Maltrace-v60` (`c7fdb32`, V60 QA run), `origin/claude-ui-spacing` (`46cdba4`, the whole post-V60 chain), `origin/claude-v60-verify` (`41a2b1c`, CSP fix) and `origin/main` (`82213a1`); no pull request opened; `main` waits for the user's OK. Local tags `v56`–`v60` not pushed. Kept, unmerged, not logged here: `opencode-compare-workbench`, `opencode-import-notes`, `opencode-yara-setup`.
- **Release docs:** no V61 section in docs/CHANGELOG.md or docs/VERIFICATION.md yet; everything after V60 is recorded only in the Log below.
- **Comparison engines unchanged:** 1.1.0 (`compare()`) and the 1.0.0 baseline (`compareBaseline()`); fingerprints `d0228744` (synthetic-v41-1, both), `a77621d3` / `5233ab05` (drift, 1.1.0 / 1.0.0), rechecked 2026-12-16. A scratch property check matched `compare()` to an independent implementation of METHODOLOGY.md on 14,197 random pairs.
- **Latest verification:** V60 release (commit `edf1771`): node 69 + 1 skipped of 70 ×3, 264/264 browser runs at six widths, see docs/VERIFICATION.md. After V60, per branch in the Log: `claude-compare-clarity` 39/39 browser suites at 1280, 830 and 390 plus 11 Compare suites at 1920; `claude-sandbox-drop` 40 suites at 1280 and 390 (one expectation updated and rerun), node 76 + 1 skipped of 77; `claude-attack-filter` and `claude-ui-spacing` 40/40 at 1280, 830 and 390 (plus 9 Compare suites at 1920 for the spacing change), node 77 + 1 skipped of 78. Widths 1440/1366 not run since V60.
- **Sandbox comparison data:** benign `TESTCASE(TEMPORARY)/bin/tc-behavior-x64.exe` (SHA-256 `cc6b0031…27d82`, built locally, not committed) with ground truth `TESTCASE(TEMPORARY)/groundtruth/`. ANY.RUN report (HTML, IOCs, matrix screenshot) in `TESTCASE(TEMPORARY)/anyrun report/`; the Hybrid Analysis overview was only pasted in chat and still has to be saved as a file; Triage not yet fetched. Results so far: ANY.RUN 4/9 designed techniques, Hybrid Analysis 8/9 plus about 26 others; Hybrid Analysis called the benign file Malicious 71/100.
- **Browser matrix on this machine:** at most two widths in parallel (four at once exhausted memory and produced false failures).
- `TESTCASE(TEMPORARY)/`: benign C sources and build script for Ghidra tests; built EXE/DLL stay local. Real Ghidra 12.1.3 is at `..\ghidra\ghidra_12.1.3_PUBLIC`, JDK 27, objdump in MSYS2 (`start-maltrace.bat --check`).
- A MalTrace server that is not part of any test listens on 127.0.0.1:21663 on this machine; avoid that port.
- Playwright on this machine: `NODE_PATH=C:/Users/evand/AppData/Local/Temp/opencode/node_modules`, `CHROME_PATH=C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe`. Portable YARA-X `yr.exe` 1.25.0 is under `%LOCALAPPDATA%\Temp\opencode\yara-x-1.25.0`.
- Open gaps carried from earlier releases: stripped binaries still match through unnamed runtime code (flagged, not excluded); no MSVC or real-world binaries tested; per-line code colors reach screen readers only through titles; fullscreen tested headless only.

## Active work

| Agent ID | Task | Files claimed | Ports | Status | Started |
|---|---|---|---|---|---|

## Blockers / questions

_None._

## Log

Newest first. Template:

```
### YYYY-MM-DD — <agent-id> — <task>
- Changed: <what, in which files>
- Tests: <commands run → result; or "not run" and why>
- Not verified / known gaps: <...>
- Next: <follow-up for the next agent, if any>
```

### 2026-12-16 — claude-ui-spacing — text that sat flush against its neighbours
- Why: the user found several UI texts cramped. Screenshots of every room at 1280 and 390 px located them.
- Changed (CSS block at the end of `<style id="glass-workspace">` in `web/index.html`, plus one span): an old `.toolbar{margin:0}` left paragraphs glued under button rows (Investigations ×2, elsewhere) → `.toolbar+p` gets a top margin; Compare assessment: space around the tiles and between the lines below them, severity in its own bordered block; Match summary: `auto-fit minmax(260px)` made 4 columns of 283 px for 3 sections at 1280 px → 6-track grid with 3 sections per row, Supports / Cannot establish at half width each, 2 columns under 980 px and 1 under 600 px; "· weight n" is a nowrap `span.ms-weight` (`web/compare-explain.js`, same text); spacing for the Settings General recommendation line, the Encyclopedia count line, the stacked My library eyebrows and the paragraph above Triage queue.
- Tests: all 40 browser suites at 1280, 830 and 390 → 40/40 each; 9 Compare and layout suites at 1920 → 9/9 (metrics still in the first screen); node 77 passed + 1 skipped of 78. Before/after screenshots checked at 1280 and 390.
- Not verified: 1440/1366; non-Chromium browsers; spots not reached by the screenshots (opened modals, deep Analysis tabs).

### 2026-12-16 — claude-attack-filter — "ATT&CK techniques only" in Compare; processes and DNS from sandbox reports
- Why: sandbox-specific signature findings (`anyrun-…`) can never match another product's report, so ground truth vs ANY.RUN scored 18% although 4 of ANY.RUN's 5 techniques are in the ground truth; and converted sandbox reports had no processes or network data, so coverage and process/network comparisons stayed empty.
- Changed: Compare → Filters and demos gains **ATT&CK techniques only** (`#attack-only`): `render()` compares the query and every reference through `attackView()` (only `attack-…` findings, `fullFindings` kept); `compare()` and `compareBaseline()` untouched, so no engine bump and unchanged fingerprints. `assess()` and `reviewId()` use `fullFindings`, so severity and saved reviews never depend on the filter. Every place that resets the evidence filter to "all" also clears it. The exported comparison records `settings.attackTechniquesOnly`; the explanation line names it. `web/sandbox-import.js` now fills `telemetry`: Hybrid Analysis Process Tree (PID, name; no parents) and DNS Resolutions; ANY.RUN Process information (PID, path, parent named in the report → ppid only when exactly one listed process has that name) and DNS requests. No telemetry object when the sections are missing. Docs: METHODOLOGY.md (Evidence filter), CONFIGURATION.md (telemetry), HA fixture extended verbatim with its DNS and Process Tree sections.
- Tests: `tests/sandbox-convert.cjs` 8 (telemetry test failed first); `tests/sandbox-import.cjs` extended: the option raises ground truth vs ANY.RUN similarity, one-sided reference findings drop from 10 to 1, severity unchanged, unchecking restores the value, HA vs ANY.RUN shows evidence coverage 4 of 5 and "2 process names appear in both reports" (failed first on the missing option). All 40 browser suites: 1280 → 40/40, 830 → 40/40, 390 → 40/40. Node 77 passed + 1 skipped of 78; fingerprints `d0228744`/`a77621d3`/`5233ab05` unchanged; validate-library 0 errors. Converter fuzz with telemetry checks: 6,000 inputs, 0 failures. Screenshots at 1280 and 390: option fits; ground truth vs ANY.RUN with the option: 30%, overlap of smaller report 80%, confidence Medium.
- Not verified: 1920/1440/1366; whether analysts find the option where they expect it.
- Next (user's request, postponed until testing finished): fix UI text that sits too close together; find it with screenshots of every room at 1280/830/390.

### 2026-12-16 — claude-sandbox-drop — Hybrid Analysis and ANY.RUN reports straight into Compare
- Changed: conversion moved to `web/sandbox-import.js` (classic script, also `require`d by Node; registered in `server/server.mjs`, loaded after report-schema.js); `tools/sandbox-to-maltrace.mjs` is now a thin wrapper. Compare's import accepts `.json, .md, .html, .htm, .txt`: a Hybrid Analysis overview or an ANY.RUN report is detected by content and converted; one ATT&CK matrix list (`.txt`) applies to the one ANY.RUN report of the same import; an ANY.RUN report without it imports with a note that no technique was imported; a lone list or an unknown file gets a clear error; a JSON report with another extension still imports, a `.md`/`.html` is never taken for JSON. Each converted report carries a `runId`, because the library merges non-run reports with the same SHA-256 (ground truth, Hybrid Analysis and ANY.RUN of one file would otherwise collapse into one entry). HTML text extraction is a linear scan (no regex backtracking on hostile input). Docs: README, CONFIGURATION.md (formats), CLAUDE.md, TESTCASE README, fixtures README.
- Tests: `tests/sandbox-convert.cjs` 7 (+ detection, linear parsing, full vs trimmed ANY.RUN report); new browser suite `tests/sandbox-import.cjs` (failed first on the missing accept list, then passes; added to `tools/qa/run-browser.sh`); `ui-redesign` expectation updated for the new accepted types. Browser matrix 1280 and 390: 39/40 each, the one failure was that old expectation (rerun after the update: pass); note the file-type detection fix was edited while that matrix ran, `sandbox-import` and `ui-redesign` were rerun afterwards. Node 76 passed + 1 skipped of 77; benchmark fingerprints unchanged. Property check (scratch): `compare()` equals an independent implementation of METHODOLOGY.md on 14,197 random pairs, and 1.1.0 equals 1.0.0 when no granularity pair exists (5,230 pairs). Mutation fuzz of both converters: 6,000 inputs, 0 failures, none over 200 ms.
- Not verified: 830 px after this change; re-importing the same sandbox file creates another entry each time (same as CAPE runs with telemetry).

### 2026-12-16 — claude-sandbox-testcase — sandbox report converter and first cross-sandbox results
- Why: ANY.RUN's free tier offers no JSON (only an HTML report, IOCs and UI views) and Hybrid Analysis blocks downloads for non-vetted accounts; the user could provide ANY.RUN's HTML report plus a matrix screenshot, and Hybrid Analysis's Markdown overview (pasted in chat, not yet saved as a file).
- Changed: `tools/sandbox-to-maltrace.mjs` (offline CLI + exported functions): Hybrid Analysis overview Markdown → one `attack-t…` finding per MITRE-tagged indicator, static/dynamic from the indicator source, observed/inferred by source kind; ANY.RUN HTML → `anyrun-…` findings from Behavior activities, ATT&CK only from a hand-transcribed matrix file (`--attack`), because the HTML holds no technique IDs. Verdicts go into the report name only (MalTrace severity levels do not map to sandbox verdicts). `tests/sandbox-convert.cjs` (4 tests; checks the parseReports limits) with fixtures in `fixtures/sandbox/` (verbatim HA excerpt, ANY.RUN HTML minus scripts/styles/images, matrix transcription; provenance in its README). The user's `TESTCASE(TEMPORARY)/anyrun report/` (HTML, IOCs, matrix screenshot) committed with its conversion `tc-behavior.anyrun.maltrace.json`. POSITIONING.md: *Evidence from our own test* (HA verdict Malicious 71/100 and ANY.RUN Suspicious activity for the benign program). TESTCASE README: converter usage and results. CLAUDE.md command list.
- Results: ANY.RUN found 4/9 ground-truth techniques (T1547.001, T1059.003, T1012, T1082) plus T1204.002; Hybrid Analysis 8/9 (all but T1140) plus about 26 others, counted by hand from the pasted overview. MalTrace similarity ground truth vs ANY.RUN is 0.18 because the nine `anyrun-…` signature findings can never match the ground truth: technique recall, not similarity, is the measure for this comparison.
- Tests: `node --test tests/sandbox-convert.cjs` 4/4 (passed on first run; not red-first); all node suites 73 passed + 1 skipped of 74; the converted ANY.RUN report and the ground truth import together in Compare (scratch Playwright check). Browser suites not rerun (no web/ or server/ change).
- Not verified: the converter on the full Hybrid Analysis overview (file not saved yet); other HA or ANY.RUN reports (formats undocumented, may change); the matrix transcription was made by Claude from the screenshot and should be checked by the user.
- Next: save the HA overview as `TESTCASE(TEMPORARY)/hybrid-analysis report/overview.md` and run the converter; Triage via its API; consider a Compare option that scores ATT&CK findings only, so sandbox-specific signatures do not dilute similarity (scoring change: needs the benchmark procedure).

### 2026-12-16 — claude-sandbox-testcase — benign behavior program and ground truth for cross-sandbox comparison
- Why: the user wants MalTrace to work with reports from several sandboxes (ANY.RUN, Triage, Hybrid Analysis, ...) and to know how similar their results are. Adapter formats must come from real exports, not guesses; a benign program with known behavior lets the user produce those exports safely and gives a ground truth to measure each sandbox against.
- Branch `claude-sandbox-testcase` (from `claude-compare-clarity`), local only, not pushed.
- Changed: `TESTCASE(TEMPORARY)/src/tc-behavior.c` (9 actions mapped to T1140, T1082, T1012, T1057, T1083, T1070.004, T1059.003, T1547.001, T1071.004; Run key value and temp folder are removed again; one DNS query for `maltrace-test.invalid`, no other network); `build.sh` builds `bin/tc-behavior-x64.exe` (`-ldnsapi`) and now compiles from the TESTCASE folder with both MSYS and Windows path maps, because builds started from the repo root embedded `C:\Users\<name>\...` in debug info. With the fix every existing binary has its committed hash again; `bin/SHA256SUMS` only gains tc-behavior (`cc6b0031…`). `groundtruth/tc-behavior.groundtruth.json` (maltrace/v1, 9 findings, `synthetic: true`, evidence "by design"). README section *Uji antar-sandbox* (Indonesian, like the rest of that README).
- Tests: `-Wall -Wextra` clean for tc-behavior.c; ran the program on this machine: 9/9 steps ok, exit 0, Run value `MalTraceTestcase` absent afterwards (checked with PowerShell), `%TEMP%\maltrace-behavior` absent; `strings` finds no `Users\` path in any binary; the ground truth imports in Compare as "Synthetic report" (scratch Playwright check, not a repo suite). No repo suite changed or run.
- Not verified: behavior inside any sandbox (needs the user's manual uploads); Windows Defender or sandbox verdicts on the file; x86 build (not built).
- Next: the user uploads `tc-behavior-x64.exe` to sandboxes and exports JSON; then build one adapter per sandbox from those real exports, with tests, and record per-sandbox detection against the ground truth.

### 2026-12-16 — claude-compare-clarity — one "confidence" in Compare, severity out of the tiles
- Why: user feedback (the author, 2026-12-15): in Compare it was unclear what similarity and confidence mean. Compare showed two tiles called confidence (comparison confidence and the severity rule's "confidence") and severity, which almost always read "Insufficient evidence" (only two impact rules exist), as an equal tile beside similarity.
- Branch `claude-compare-clarity` (from `claude-positioning`), local only, not pushed.
- Changed: Compare tiles are now Similarity (or Comparable findings overlap), Comparison confidence, Evidence coverage and Overlap of smaller report, each with a one-line meaning in place (`metricTile()` in `web/compare-ui.js`, `addMeasureTiles()` in `web/compare-evidence.js`, `web/index.html`; tiles carry `data-metric`). Severity is a line below the tiles: "Severity: X · rule strength: Y. <rule>: <why> Rated for this report alone, independent of similarity." (`severityNote()`). The severity rule's confidence is labeled **rule strength** everywhere it is shown (investigation summary, investigation report column, Dynamic analysis severity, printable report); data fields (`assessment.confidence`, `severityConfidence`) unchanged. Tile grid is `auto-fit` (one row of four at 830 px and wider). README and METHODOLOGY.md wording.
- Tests: updated `compare-evidence`, `compare-insights`, `compare-regressions`, `compare`, `demo-center`, `dynamic-analysis` first; four failed on the old code (red), all passed after. All 39 browser suites: 1280 → 39/39 twice, 390 → 39/39 twice, 830 → 39/39; 11 Compare suites at 1920 → 11/11 (metrics still in the first screen). node:test 69 passed + 1 skipped of 70; validate-library 0 errors; benchmark fingerprints unchanged (`d0228744`, `a77621d3`, `5233ab05`). No scoring change.
- Not verified: 1440/1366 widths; non-Chromium browsers. CHANGELOG/VERIFICATION not updated (release docs).
- Next: triage outcome True positive / False positive / Escalated; shared behaviors before numbers.

### 2026-12-15 — claude-positioning — feature freeze lifted (docs only)
- Why: the user lifted the V60 feature freeze so that work for the new audience (POSITIONING.md) can include new features, starting with Compare readability and known-normal references.
- Changed: `docs/FEATURE_FREEZE.md` (status lifted, direction, still out of scope, rules for every change, history); AGENTS.md Development priorities and Current state; CLAUDE.md, README.md (V60 section), docs/ROADMAP.md and docs/VALIDATION_ROADMAP.md wording. Kept: evidence integrity rules, offline-only, scoring changes benchmarked against both baselines, `compareBaseline()` untouched. Still out of scope: LLM integration; detection, verdicts, family attribution. CHANGELOG/VERIFICATION not touched (release docs).
- Tests: docs only, none run. Checked with grep that no current document still describes the freeze as in force (CHANGELOG/VERIFICATION history excepted).
- Next candidates (proposed to the user, not started): rename "Severity confidence" and explain each Compare tile in place; take Severity out of Compare's main tiles; triage outcome True positive / False positive / Escalated; shared behaviors before numbers; mark common techniques; known-normal references; move Benchmark out of the main navigation.

### 2026-12-15 — claude-positioning — audience and positioning (docs only)
- Why: the thesis supervisor found MalTrace's identity unclear (newcomers or experts?) and its urgency missing, and asked for one audience, not 50/50. The author chose technically trained analysts: SOC analysts and incident responders deciding whether an alert on a Windows executable is a true or a false positive, with evidence for both sides (known malware and known normal software).
- Branch `claude-positioning` (from `Maltrace-v60`), local only, not pushed. Design: `docs/superpowers/specs/2026-12-15-positioning-design.md`; plan: `docs/superpowers/plans/2026-12-15-positioning.md`.
- Changed: new `docs/POSITIONING.md` (audience, decision, why it matters, what MalTrace does not do, exists vs planned, proposed research question); README opening paragraph and V60 section; RESEARCH_FOUNDATION.md target users narrowed (students, instructors and researchers removed) and a pointer to the proposed question; CLAUDE.md docs list.
- Tests: docs only, no code changed; no suite run. Checked: every relative link in POSITIONING.md resolves; verdict wording appears only as negation or about other tools; no remaining doc names students/instructors/researchers as target users (CHANGELOG history left as is).
- Not done / open: the research question in RESEARCH_FOUNDATION.md is unchanged until the supervisor approves the proposal. Known-normal references (the false-positive side) are **not built**; they are a new feature and need the user's decision on the feature freeze. Making the information readable for analysts ("most of it is hard to understand") is a separate later step.

### 2026-12-15 — claude-v60-qa — QA run and bug hunt
- Branch `claude-v60-qa` (from `claude-v56-59`), now `Maltrace-v60`.
- Changed: with CAPE unset, unknown routes, `HEAD /` and wrong methods now answer 404 instead of 503 (`server/server.mjs`, `tests/security-v60.cjs`). QA scripts in `tools/qa/` (see CLAUDE.md). VERIFICATION.md and CHANGELOG.md have a "V60 QA" section.
- Open findings closed: (1) the `compare()` TypeError from `fuzz-import` was a harness artifact (sparse arrays from `delete`; JSON input cannot produce them, all import paths parse JSON); the harness now round-trips through JSON, and its capa seed is valid. (2) `explore-hostile` imported no v1 report because of an invalid CVE ID too; fixed, and it now checks every query option. `fuzz-server`'s wrong-Host case used fetch(), which drops Host; now a raw socket (403).
- Tests: node:test 69 + 1 skipped of 70; fingerprints unchanged; validate-library 0 errors; 39 browser suites at 1280/830/390 → 117/117; 13 critical suites 2 more times → 78/78; fuzz-import 6,000 mutations 0 crashes; fuzz-server no 500/crash/hang; explore-hostile clean at three widths. No app bug found besides the 404 fix.
- Not verified: non-Chromium browsers, real Ghidra (`MT_GHIDRA=1`), live CAPE/CAPA, widths 1920/1440/1366 after the 404 fix.

### 2026-12-15 — claude-v56-59 — V56–V60
- V56 reliability: windowed API timeline (`web/virtual-table.js`), workspace audit with corrupted storage and large data (`tests/workspace-audit.cjs`), negative server tests (`tests/reliability.cjs`), `compare()` weight cache.
- V57 engine 1.1.0: ATT&CK parent/sub-technique pairs at half credit, 1.0.0 kept as `compareBaseline()`, drift dataset, Match summary with supported / cannot-establish statements and bundled guidance, overlap of the smaller report, ranking coverage (`web/compare-engine.js`, `web/compare-explain.js`, `web/benchmark-lab.js`, `tools/*benchmark*`). Code-normalization variants evaluated with real Ghidra on 12 benign binaries: no effect, not adopted.
- V58 unified evidence inspector (`web/evidence-inspector.js`: documented vs text-match links), process graph find and full screen.
- V59 library quality: `tools/validate-library.mjs` → `web/library-quality.js`, Sources and review, related profiles, technique filter, tactic impact.
- V60: security audit (F1 YARA include bypass via comments fixed with a linear scanner; F2 HTTP anti-framing/referrer headers), `tests/security-v60.cjs`, feature freeze, research foundation, comparison methodology, validation roadmap; Compare metrics kept in the first screen at 1920 px.
- Bugs found by verification and fixed: windowed timeline jumped back at 390 px; Benchmark table overflowed at 390 px; Match summary loaded the 0.8 MB ATT&CK library on the landing page; Match summary source line credited guidance before it loaded; library quality freshness check failed on CRLF checkouts; Compare metrics past the first screen at 1920 px (also on V55).
- Tests: see VERIFICATION.md V56, V57, V58–V59 and V60 (final: 264/264 browser runs at six widths, 78/78 repeats, node 69+1 skipped ×3).
- Not verified: live CAPE/CAPA, remote HTTPS, YARA/YARA-X include behavior, non-Chromium browsers, real-world accuracy (all benchmarks synthetic).
- Branch pushed to `origin/claude-v56-59` (not merged into `main`); tags `v56`–`v60` local only.

### 2026-12-13 – 2026-12-15 — earlier releases (summary)
- Repo setup and docs (claude-init); V40–V44 navigation, engine/benchmark, evidence graph, replay, intel (claude-v40/v41/v42-44); Demo & Validation Suite 2.0 (claude-demo2); V45 saved code indexes (claude-codeindex); repository layout (claude-tidy); V46 glass workspace and V47 reference library of 120 ATT&CK profiles (claude-glass/encyclopedia); V45–V49 investigations, report builder, settings backup (opencode-investigation); V48 Assembly/C highlighting (claude-codehl); V50 YARA evidence (claude-yara); V51–V52 consolidation and evidence persistence RCs (opencode-stability); V53 Compare consolidation, V54 one Analysis page, V55 visual redesign (claude-compare-v53, claude-analysis-v54, claude-ui-v55).
- Changes, test results and gaps of each release: `docs/CHANGELOG.md` and `docs/VERIFICATION.md`; full entries: `git show 9630cc5:AGENTS.md`.
