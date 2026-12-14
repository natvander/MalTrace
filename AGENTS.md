# AGENTS.md

Shared progress board for every coding agent working on MalTrace (Claude Code, Codex, others). Agents do not share conversation context, so **this file is the shared memory**. Project guidance (commands, architecture, conventions) lives in `CLAUDE.md`; read it too.

The project is a git repository pushed to a private GitHub repo. Git history shows *what* changed; this file records *why*, what was tested, and what is left.

## Development priorities (feature freeze since V60)

MalTrace is in a feature freeze (docs/FEATURE_FREEZE.md). Every session follows these rules unless the user explicitly asks otherwise:

- Allowed: bug fixes (with a reproducing test), security hardening, performance work measured before and after, dependency compatibility, comparison methodology research, evidence quality, scientific validation (docs/VALIDATION_ROADMAP.md), usability changes backed by user feedback, documentation.
- Postponed: desktop migration, major rewrites, new unrelated workspaces, performance modes, decorative features, any LLM integration, feature expansion without a validation need.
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
- **Hot files:** `web/index.html` (one ~330 KB file), `server/server.mjs` and `web/compare-ui.js` are edited by most features. Only one agent at a time should claim each of them. Use small, exact edits, never full rewrites.
- **Generated files:** `web/attack-catalog.js` and `web/attack-reports.js` come from `tools/build-attack-catalog.py`, `web/benchmark-dataset.js` from `tools/build-benchmark-dataset.mjs`, and `fixtures/demo/` from `tools/build-demo-fixtures.mjs`. Don't hand-edit them.
- **Release docs:** only the agent finishing a release updates `docs/CHANGELOG.md` / `docs/VERIFICATION.md`. Other agents record their results in the log below.

## Current state

- Local branches (nothing pushed): `claude-compare-v53` → `claude-analysis-v54` → `claude-ui-v55` → `claude-v56-59` (V56–V60). Each contains the previous one. `main`/`origin/main` are still on `82213a1`. Local tags: `v56`, `v57`, `v58`, `v59`, `v60`.
- **MalTrace V60**: feature freeze in force (see Development priorities above and docs/FEATURE_FREEZE.md). Research question, objectives and status: docs/RESEARCH_FOUNDATION.md; components and third-party boundaries: docs/COMPARISON_METHODOLOGY.md; security: docs/SECURITY_AUDIT_V60.md; next evaluation phases: docs/VALIDATION_ROADMAP.md.
- Comparison engines: 1.1.0 (`compare()`) and the 1.0.0 baseline (`compareBaseline()`); fingerprints `d0228744` (synthetic-v41-1, both), `a77621d3` / `5233ab05` (drift, 1.1.0 / 1.0.0).
- Latest verification (V60, commit `edf1771`): node:test 69 passed + 1 skipped of 70 ×3; 44 browser suites at 1920/1440/1366/1280/830/390 → 264/264; critical suites 2 more times at 1280/830/390 → 78/78. See docs/VERIFICATION.md.
- `TESTCASE(TEMPORARY)/`: benign C sources and build script for Ghidra tests; built EXE/DLL stay local. Real Ghidra 12.1.3 is at `..\ghidra\ghidra_12.1.3_PUBLIC`, JDK 27, objdump in MSYS2 (`start-maltrace.bat --check`).
- A MalTrace server that is not part of any test listens on 127.0.0.1:21663 on this machine; avoid that port.

## Active work

| Agent ID | Task | Files claimed | Ports | Status | Started |
|---|---|---|---|---|---|

_No active claims._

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

### 2026-12-15 — claude-v56-59 — V56–V60
- V56 reliability: windowed API timeline (`web/virtual-table.js`), workspace audit with corrupted storage and large data (`tests/workspace-audit.cjs`), negative server tests (`tests/reliability.cjs`), `compare()` weight cache.
- V57 engine 1.1.0: ATT&CK parent/sub-technique pairs at half credit, 1.0.0 kept as `compareBaseline()`, drift dataset, Match summary with supported / cannot-establish statements and bundled guidance, overlap of the smaller report, ranking coverage (`web/compare-engine.js`, `web/compare-explain.js`, `web/benchmark-lab.js`, `tools/*benchmark*`). Code-normalization variants evaluated with real Ghidra on 12 benign binaries: no effect, not adopted.
- V58 unified evidence inspector (`web/evidence-inspector.js`: documented vs text-match links), process graph find and full screen.
- V59 library quality: `tools/validate-library.mjs` → `web/library-quality.js`, Sources and review, related profiles, technique filter, tactic impact.
- V60: security audit (F1 YARA include bypass via comments fixed with a linear scanner; F2 HTTP anti-framing/referrer headers), `tests/security-v60.cjs`, feature freeze, research foundation, comparison methodology, validation roadmap; Compare metrics kept in the first screen at 1920 px.
- Bugs found by verification and fixed: windowed timeline jumped back at 390 px; Benchmark table overflowed at 390 px; Match summary loaded the 0.8 MB ATT&CK library on the landing page; Match summary source line credited guidance before it loaded; library quality freshness check failed on CRLF checkouts; Compare metrics past the first screen at 1920 px (also on V55).
- Tests: see VERIFICATION.md V56, V57, V58–V59 and V60 (final: 264/264 browser runs at six widths, 78/78 repeats, node 69+1 skipped ×3).
- Not verified: live CAPE/CAPA, remote HTTPS, YARA/YARA-X include behavior, non-Chromium browsers, real-world accuracy (all benchmarks synthetic).
- Nothing pushed (local branch `claude-v56-59`, tags `v56`–`v60`).

### 2026-12-15 — claude-ui-v55 — V55 visual redesign
- Changed: charcoal glass, one table style, file pickers with drag-and-drop, four-part Settings behind the gear icon, Encyclopedia readability (see CHANGELOG V55).
- Tests: node:test 52 pass + 1 skipped ×3; benchmark `d0228744`; 35 browser suites at 1280/830/390 → 35/35, 35/35, 33/35 (port collision and a test race, both passed on rerun); touched suites 2 more times → 10/10, 10/10, 8/10. Details in VERIFICATION.md V55.
- Not verified / known gaps: `glass-workspace` failed once at 390 with no log kept; live CAPE/CAPA, remote HTTPS, non-Chromium browsers.
- Nothing pushed (local branch `claude-ui-v55`).

### 2026-12-14 — claude-analysis-v54 — V54 one Analysis page
- Changed: Analysis has Dynamic (former Standard + Sandbox) and Static (former Expert) tabs; navigation Compare, Analysis, Encyclopedia, Investigations (former History), Settings; header button Cases. Dynamic workspace: session overview with file overview and reputation links, recorded/live label, resizable process/display/inspector panels, sections API timeline, Replay, Evidence graph, Network and indicators, Files and registry, Findings, Vulnerabilities, Compare, Investigation summary, Screenshots (`web/sandbox-workspace.js`, new `web/dynamic-analysis.js`, `web/index.html`). API timeline table with search, sort, filters, sticky header, category colors, bookmark icons and Bookmark selected, also in the run report. Threat intelligence blocks moved into those sections (`web/threat-intel.js`, `web/static-workbench.js`); routes and saved tabs migrated (`web/investigation-navigation.js`, `web/replay.js`). Docs: CHANGELOG, VERIFICATION, README, ARCHITECTURE, DEMO, CLAUDE.md.
- Tests: new `tests/dynamic-analysis.cjs`; 16 suites follow the new structure. node:test 53/53 ×3; benchmark `d0228744` ×3; 33 browser suites at 1280/830/390 plus the 17 touched suites 3× (201/201).
- Not verified / known gaps: live CAPE console label against a real lab; live CAPA; non-Chromium browsers.
- Nothing pushed (local branch `claude-analysis-v54`).

### 2026-12-14 — claude-compare-v53 — V53 Compare consolidation
- Changed: Code Evidence moved into the comparison as an Inspect functions inspector (`web/index.html`, `web/compare-ui.js`); one Where they match card per matched finding for report and MITRE comparisons, with basis (textual match / documented association), provenance and the shared Assembly + C viewer, and one Code evidence section (`compare-ui.js`, `index.html`); Why this match? and the Evidence inspector link to the card instead of repeating code (`compare-insights.js`, `compare-explain.js`); saved-index pairs open in the viewer (`code-index-library.js`, `code-highlight.js`); MinGW-w64 runtime names and `unnamedPairs` in `web/auto-match.mjs`, warnings in `auto-compare.mjs`; references strip and one table style. Scoring (`compare()`, engine 1.0.0) unchanged. Docs: CHANGELOG, VERIFICATION, METHODOLOGY, ROADMAP, ARCHITECTURE, README, CLAUDE.md.
- Tests: new `tests/compare-consolidation.cjs`, two cases in `auto-compare-core.cjs`, updated compare/compare-workspace/code-highlight/compare-insights/public-compare/glass-workspace/analysis-mode. node:test 53/53 ×3; benchmark `d0228744` ×3; 32 browser suites at 1280/830/390 (96/96) and the 14 touched suites 3× at each width (126/126). Real Ghidra on the five benign fixtures for the code-similarity review.
- Not verified / known gaps: stripped binaries still match through unnamed runtime code (flagged, not excluded); MSVC and real-world binaries; live CAPE; non-Chromium browsers.
- Nothing pushed (local branch `claude-compare-v53`).

### 2026-12-14 — opencode-stability — V52 evidence persistence RC
- Changed: byte-exact Compare/Sandbox originals and multiple originals for merged reports (`web/report-schema.js`, `web/index.html`); bounded, hash-verified screenshot copies (`web/sandbox-persistence.js`); Sandbox/Replay and investigation tab restoration, saved Evidence Board filters, and screenshot verification and export through the report builder. Glass UI, semantic Assembly + C, and comparison engine 1.0.0 are unchanged.
- Tests: 51/51 node tests and benchmark `d0228744` in three rounds and a final confirmation. The full standalone matrix was 30/31 at 1280 and 31/31 at 830 and 390; the YARA report preview regression was fixed, and `yara-browser`, `evidence-persistence` and `investigation` passed again at all three widths. Eight focused browser suites also passed at all widths; real Ghidra/objdump passed 3× on benign PEs. Verified actual profile/server restart, storage limits, retained originals across V51 rollback, and PDF/JSON/CSV export after restoration.
- Limits: local browser profile and port; old Replay notes with transient IDs can be exported for manual matching. Video and live CAPE console state stay temporary. Real CAPE/CAPA, remote HTTPS, browser-driven eviction, non-Chromium browsers and native print dialogs were not verified.

### 2026-12-14 — opencode-stability — V51 consolidation RC
- Fetched `origin`. `v50`/`origin/claude-yara` (`cca1353`) contains all other feature lines, including both V45–V48 histories. The only commit unique to `origin/main` was `82213a1` (completed reorganization claim); merged its ancestry on the candidate and retained the completed state of the board. The stale V48 footer now identifies the V51 RC.
- QA: 51/51 node tests and benchmark `d0228744` in each of three runs. All 29 browser suites and the real objdump fixture suite passed at 1280/830/390. Official YARA-X 1.25.0 (archive SHA-256 checked) returned correct metadata and pattern matches for all five benign PE files through `/api/yara` in all three runs.
- Reversible checkpoint: `v51-rc`. Live CAPE/CAPA and remote HTTPS were not exercised; no branch was removed.

### 2026-12-14 — claude-yara — V50 YARA evidence and Assembly + C code view
- Changed:
  - YARA: new `server/yara.mjs` (rule checks, private temp copies, YARA / YARA-X output parsing, bounds) and `POST /api/yara` in `server/server.mjs` through the job queue and cache; `yara` tool detection (`yr`, `yara64`, `yara`, `MALTRACE_YARA`) in `server/local-services.mjs`.
  - New `web/yara-evidence.js`: report `yara` field, CAPE YARA extraction on import, separate Compare panel (Supporting evidence, never scored), Static Workbench scan block. Hooks in `web/index.html` (import, merge, export, PE report save), `web/compare-evidence.js`, `web/static-workbench.js`, `web/investigation-report.js` (YARA section).
  - Code viewer (`web/code-highlight.js`): Assembly + C view (default), Assembly, Decompiled C; settings backup accepts it (`web/settings-ui.mjs`).
  - Docs: CHANGELOG, VERIFICATION, CONFIGURATION, METHODOLOGY, ARCHITECTURE, DESKTOP, README, CLAUDE.md.
- Tests: new `tests/yara.cjs` (node:test) and `tests/yara-browser.cjs`; `code-highlight.cjs` and `compare-insights.cjs` updated. node:test 50/50; benchmark `d0228744` unchanged. Browser suites: 28/29 at 1280 (one `code-highlight` run hit a machine pause; 3/3 on rerun), 29/29 at 830 and 390; `yara-browser.cjs` rerun at all widths after the last panel fix.
- Not verified: a real YARA / YARA-X binary (none installed; none downloaded) and YARA output from a live CAPE.
- Follow-up: the V51 entry records the completed YARA-X NDJSON validation on the five benign `demo-testing/` executables. The portable `yr.exe` is under `%LOCALAPPDATA%\Temp\opencode\yara-x-1.25.0`.

### 2026-12-14 — opencode-investigation — Investigation V49 finalized (checkpoint `investigation-v49`)
- Changed: header icon sprite (`#ph-magnifying-glass` was missing) and compact header buttons in `web/index.html`; investigation tabs save/restore only their own room's controls in `web/investigation-navigation.js` (an Encyclopedia tab used to reset Compare filters). New `docs/DESKTOP.md`; V49 sections in `docs/VERIFICATION.md` and `docs/CHANGELOG.md`; README/CLAUDE.md links. Tests: icon/header assertions and the filter regression in `tests/investigation.cjs`; selector fix in `tests/glass-workspace.cjs`; first-navigation timeout in `tests/compare.cjs`.
- Tests: node:test 43/43; benchmark `d0228744`. 28 browser suites at 1280/830/390 run sequentially: 28/28, 28/28, 27/28 (the 390 failure was the tab-filter bug, fixed and rerun). Affected suites rerun at all widths and the V48 set 3× at 1280: all pass. Details in VERIFICATION.md.
- Not verified: live CAPE, real Ghidra on malware, native print, non-Chromium browsers.
- Next: V50 on branch `claude-yara`.

### 2026-12-14 — opencode-investigation — Investigation V49 handoff (not finalized)
- Changed: Settings backup/restore (browser preferences and bounded server values only; excludes credentials, paths, profiles and reports); server rejects malformed settings shapes; report builder loads on demand; global search reuses saved-index metadata until invalidated; detached code viewers no longer accumulate. Case autosave ignores cross-tab refreshes while an edit is pending.
- Files: `server/local-services.mjs`, `web/index.html`, `web/settings-ui.mjs`, `web/investigations.js`, `web/investigation-navigation.js`, `web/investigation-report.js`, `web/code-highlight.js`, `tests/investigation.cjs`.
- Tests: `tests/investigation.cjs` passed at 1280, 830, and 390 px on Windows headless Edge, including rejected unsafe settings backup, valid restore, credential-free export scope, and proof the report builder was not requested at startup. Seven `node:test` suites passed 43/43: local-services, server-hardening, compare-regressions, auto-compare-core, sandbox-artifacts, compare-engine and demo-fixtures. The full standalone-browser regression matrix on the final V49 draft was not run.
- Measurements (three browser runs while tests ran in parallel): server start 316–365 ms; Compare visible 2.76–3.59 s; fixture search 248–276 ms; idle JS heap 5.3 MiB; post-export heap 9.7–26.4 MiB. The print fixture produced 39 pages with embedded images in 808–1,048 ms. These are not isolated process/RAM benchmarks.
- Next: continue from `opencode-investigation`. Finish full regression and performance checks, image/report/dependency hardening review and desktop-readiness docs; add final verification and checkpoint only after passing. Review remaining scope against the request: tabs restore route, Compare selectors and scroll, not complete state for every viewer; temporary evidence may be unavailable after reload; the report builder uses a bounded graph and only locally supplied CVE context in Threat Intelligence. Live CAPE, real Ghidra and native print were not verified in this work.

### 2026-12-14 — opencode-investigation — Investigation V48 report builder
- Changed: configurable case/report builder with section ordering, preview, provenance, print/PDF, JSON and formula-safe CSV in `web/investigation-report.js`.
- Tests: `investigation.cjs` passed at 1280/830/390 (39-page Chromium PDF with images, ~205 KB, 818–1,006 ms in this run); existing Demo Center, V39 browser and Compare passed.
- Not verified: native print dialog and page-margin support in non-Chromium browsers. Expired session images may be unavailable.

### 2026-12-14 — opencode-investigation — Investigation V47 evidence and deterministic summaries
- Changed: summary in Compare, independent analyst-confirmed annotations and textual-alignment labels; benchmark controls for duplicate, missing, unrelated and conflicting findings. Engine unchanged.
- Tests: `investigation.cjs` at 1280/830/390; compare engine 12/12 ×3; code-highlight, compare-explain, compare-insights and public-compare passed. Synthetic benchmark fingerprint `d0228744` over three runs.
- Limits: no conclusions about real-world classification accuracy.

### 2026-12-14 — opencode-investigation — Investigation V46 search and tabs
- Changed: bounded local search and workspace snapshots in `web/investigation-navigation.js`; findings, ATT&CK, reports, evidence metadata, notes and saved function indexes reuse existing stores and viewers.
- Tests: `investigation.cjs` passed at 1280/830/390; `compare-workspace.cjs`, `analysis-mode.cjs`, `encyclopedia.cjs` passed at 1280.
- Limits: tabs store route, selectors and scroll rather than retaining copies of live sessions or binaries. Exact evidence may no longer be available after a restart.

### 2026-12-14 — opencode-investigation — Investigation V45 case and evidence board
- Changed: versioned browser-local cases, ordered source bookmarks and autosave in `web/investigations.js`, integrated with Compare, code viewers, Analysis and Sandbox.
- Tests: `investigation.cjs` passed at 1280/830/390; `compare-workspace.cjs`, `code-highlight.cjs`, `process-graph.cjs` passed at 1280.
- Not verified: live CAPE screenshots and real Ghidra output. Temporary originals may no longer be available; the saved card does not re-create them.

### 2026-12-14 — claude-codehl — V48 code comparison highlighting
- Changed:
  - New `web/code-highlight.js`: side-by-side Assembly / Decompiled C viewer.
    - Line numbers, addresses, function names and evidence source; synchronized scrolling.
    - Selecting a line reveals its counterpart. Fullscreen.
  - Line colors: green exact, yellow partial, blue related documented, purple unique, gray unmatched/unavailable. Each also has a gutter glyph.
  - Colors come only from existing associations: `compareCode()` alignment, `alignEvidence` over two excerpts of a shared finding, Ghidra's line-to-instruction mapping, and a shared finding or ATT&CK technique.
  - Controls: persistent on/off (`maltrace.code.highlight.v1`), matched-only filter, previous/next match, legend, search. Off keeps the syntax colors.
  - Used in Code Evidence (replaces the Assembly/Pseudocode diff tables in `compare-ui.js`), the Evidence inspector (`compare-explain.js`; old `codeExcerptView` removed), Why-this-match proofs (`compare-insights.js`) and report-vs-profile cards (`index.html`).
  - `index.html`: CSS block, caret icons, script tag, footer V48. `server.mjs` registers the file.
  - Docs: CHANGELOG (V48), METHODOLOGY (color rules), ARCHITECTURE, CONFIGURATION, CLAUDE.md. Scoring is unchanged (engine 1.0.0).
- Tests:
  - New `tests/code-highlight.cjs`: on/off, persistence across reload, accuracy (Ghidra demo plus synthetic shared, one-sided and unique excerpts), navigation, tab switching, missing reference code, evidence links, fullscreen and a 2×1500-line listing (~130 ms).
  - `tests/compare.cjs` was updated to the new Code Evidence layout.
  - Results at the time of this entry, run as `bash run-all.sh` from the session scratchpad:
    - node:test 42/42; benchmark exit 0.
    - At 1280: 19 browser suites passed (analysis-mode through process-graph, alphabetically, including code-highlight, compare, compare-insights, compare-explain, glass-workspace). No failure so far.
  - Not finished when this was pushed (the user stopped the session):
    - the rest of the 1280 suites (public-*, reference-library, replay, sandbox-*, settings, static-workbench, threat-intel, v39);
    - every suite at 830 and 390. The 390 layout was checked only with screenshots;
    - the 3× repeat of the related suites. **`docs/VERIFICATION.md` has no V48 section yet.**
- Not verified / known gaps:
  - Real Ghidra output (`MT_GHIDRA_TEST_EXE` path in `compare.cjs`) was not run.
  - Fullscreen was tested headless only.
  - Per-line color meaning reaches screen readers only through the line title and the selection status.
- Next:
  - Run all browser suites at 1280/830/390, plus code-highlight, compare, compare-insights, compare-explain, public-compare, glass-workspace and analysis-mode 3× each. Then add the V48 section to `docs/VERIFICATION.md`.
  - Branch cleanup: every old `claude-*` branch is already contained in `maltrace-v47`. `main` has only one extra AGENTS claim commit. Delete them only with the user's OK; remote deletion is a push.

### 2026-12-14 — claude-glass / claude-encyclopedia — V46 glass workspace, V47 reference library
- Changed:
  - V46: full-width rooms; glass surfaces (`<style id="glass-workspace">`, blur only on top-level panels); former accordions shown as `section.flat-section`; evidence rows in a multi-column grid; sticky tables and references; theme hue transition.
  - V47: `tools/build-attack-catalog.py` outputs 120 profiles (50 curated, unchanged, plus 70 best-documented ATT&CK 20.1 malware) and an on-demand `web/attack-library.js`.
    - Encyclopedia: evidence availability, ATT&CK matrix, Evidence inspector, campaign timeline, detection, mitigations, CVEs, sortable sticky tables, platform filter.
    - Compare: category and platform filters, linked technique highlighting.
  - ATT&CK stays 20.1 (released 2026-11-05): it is the latest official release, and the downloaded STIX matches the bundled SHA-256.
- Tests:
  - V46, before the merge: node:test 42/42. Every browser suite passed at 1920, 1440, 1366 and 1280 (26/26 each). The 830/390 runs of that pass were stopped when the user asked to merge.
  - Bug found and fixed: glass stacking contexts hid the reference-search popup under the sticky reference list.
  - After the merge, at 1280: node:test 42/42 and reference-library, encyclopedia (all 120 profiles), encyclopedia-v40, glass-workspace, public-compare, public-bookmarks and compare-insights all pass.
  - A full rerun at 1280/830/390, plus 3× reference-library and glass-workspace at six widths, is in progress. See `docs/VERIFICATION.md` once it is recorded.
- Not verified / known gaps:
  - Linked highlighting does not reach the evidence graph or carry over from Compare to the Encyclopedia.
  - 12 added profiles are Unclassified.
  - ATT&CK has no IOCs or screenshots, so those are shown as unavailable.
  - The backdrop-filter fallback was not exercised in a real browser without support.
- Next: the user decides whether to merge `claude-glass` into `main`.

### 2026-12-14 — claude-tidy — repository layout
- Changed: files are grouped into `server/` (server.mjs and its modules), `web/` (index.html, browser scripts, `web/demo/`), `docs/` (all docs, changelog, licenses) and `examples/` (now also holds `aurora-cape-demo.json`). `start-maltrace.bat`, README, CLAUDE.md and AGENTS.md stay at the root. The empty `.dist/` folder was removed; no used file was deleted. Paths were updated in the server (`appRoot`/`webRoot`), the launcher, every test, the tools, the ATT&CK generator and the docs. URLs are unchanged.
- Tests:
  - node:test 42/42; benchmark unchanged.
  - All 25 browser suites at 1280 → 25/25.
  - `start-maltrace.bat --check` resolves Node, Ghidra, JDK and objdump.
  - A live server served all script and asset URLs with HTTP 200.
- Not verified: the 830/390 runs were stopped early to start the UI redesign. The redesign branch reruns every width.

### 2026-12-14 — claude-codeindex — V45 tidy-up and reusable code indexes
- Changed:
  - Phase 1: ROADMAP.md refreshed (Function Explorer and Automatic Code Compare were already done in V40). The Connections process graph pages past 60 records ("Show next N processes"). `attack-reports.js` stays eager on purpose (four modules read it synchronously).
  - Phase 2: new `code-index-library.js`: IndexedDB `maltrace-code-index` keyed by SHA-256, 40 indexes / 16 MiB, validated on read.
    - Static Workbench saves indexes and reuses a saved one when the file is opened.
    - Automatic Code Compare reuses saved indexes and adds a "Saved code indexes" list (use as reference/sample, delete).
    - Compare gets a separate "Code similarity" panel. `compare()` is unchanged.
  - `demo-testing/` holds benign EXE copies, a matching report file and an Indonesian manual test guide. The `.gitignore` exception covers its EXEs.
  - Docs: CHANGELOG, VERIFICATION, ARCHITECTURE, CONFIGURATION, METHODOLOGY, DEMO.md, CLAUDE.md.
- Tests:
  - node:test 42/42.
  - Benchmark unchanged and reproducible.
  - All 25 browser suites at 1280/830/390 → 75/75, including the new `tests/code-index-library.cjs` and the extended `tests/process-graph.cjs`.
  - Real Ghidra 12.1.3 on the benign fixtures: index, reuse (62 ms, no request), Compare panel and Workbench all pass.
  - The user tested `demo-testing/` by hand: all steps OK.
- Playwright: use `NODE_PATH=C:/Users/evand/AppData/Local/Temp/opencode/node_modules` with `CHROME_PATH` set to Edge (`C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe`).
- Not verified / known gaps:
  - The runtime filter in `auto-match.mjs` misses MinGW routines, which inflates code similarity on MinGW builds (ROADMAP).
  - No real malware indexes; no multi-tab sync of the saved list.
- Next:
  - The user decides whether to merge `claude-codeindex` into `main` and delete the merged old branches.
  - Then extend the MinGW runtime filter.

### 2026-12-14 — claude-merge — merge claude-demo2 into main
- Changed: `main` fast-forwarded from `617c520` (V39) to `claude-demo2` (`39d8977`), which also carries V40–V44. No conflicts. Updated **Current state**.
- Tests: node:test suites (local-services, server-hardening, auto-compare-core, sandbox-artifacts, compare-engine, demo-fixtures) on `main` → 31/31 pass. Browser suites not rerun; same commit as the fully verified `claude-demo2`.

### 2026-12-14 — claude-demo2 — Demo & Validation Suite 2.0
- Changed:
  - Benign PE fixtures with source and a reproducible MinGW build (`fixtures/pe`, BUILD.md).
  - Synthetic reports for 6 categories, comparison scenarios with expected relationships, graph, replay, performance, error, intel and benchmark fixtures: `demo-fixtures.js` generates `fixtures/demo/` via `tools/build-demo-fixtures.mjs`.
  - A benign recording (`tools/record-benign-session.ps1` → `fixtures/recordings`) and labeled synthetic screenshots (`fixtures/screens`).
  - Demo Center room (`demo-center.js`, 21 cards); server serves fixture assets (`demoAssets`); DEMO.md.
  - Built-in Sample A–C and Benign control enriched with simulated findings, telemetry and code excerpts. Sample A shares 10/16 WannaCry techniques.
  - Compare names the owner of every technique: "Shared by both", "Only in <report>", "Only in <profile>", plus a "Where each technique comes from" table and "Where they match" cards.
  - Optional `findings[].code` excerpt (assembly/C, bounded in `report-schema.js`) shown in Compare. It is never generated.
  - `.gitignore` exception `!fixtures/pe/bin/fixture-*.exe` for the benign EXEs only.
- Tests: new `tests/demo-fixtures.cjs` (node:test), `tests/demo-center.cjs`, `tests/demo-pe-tools.cjs` (objdump; Ghidra with `MT_GHIDRA=1`).
  - Demo suites ×3 passed; Ghidra ×3 passed (index ~21 s, decompile ~21 s).
  - Full suite at 1280 after the Compare change: all pass, after updating assertions that depended on the old, telemetry-free Sample A and the old labels.
  - After the Compare change: 1280 and 830 all pass. At 390 a code-excerpt overflow bug was found and fixed (`minmax(0,1fr)`, new assertion).
  - The full 390 rerun then passed: node:test 42/42 and all 24 browser suites. All three widths pass.
- Not verified:
  - The recording is a scripted benign run, not API hooking or a sandbox.
  - The demo benchmark is small and synthetic, so it says nothing about real-world accuracy.
  - Fullscreen was tested headless only.
  - Live CAPE was not tested.
- Next:
  - The user decides whether to merge `claude-demo2`.

### 2026-12-14 — claude-v42-44 — MalTrace V42, V43, V44
- Changed: `evidence-graph.js` (V42), `replay.js` (V43), `intel-workspace.js` (V44) plus hooks in Sandbox, Compare, Encyclopedia, Analysis; docs.
- Tests: V42 46/46, V43 42/42, V44 87/87 (all 23 suites at 1280/830/390 + V44 suites ×3). Bugs fixed listed in VERIFICATION.md. Checkpoints tagged v42, v43, v44.
- Not verified: real CAPE sessions/graphs, real intelligence feeds, headed fullscreen.

### 2026-12-14 — claude-v41 — MalTrace V41
- Changed: `compare-engine.js` (engine moved verbatim + methodology/metrics), `compare-explain.js` (explanation, inspector, export), integrity records + preserved originals, Benchmark page + synthetic dataset + CLI; METHODOLOGY.md, BENCHMARK.md.
- Tests: 141/141 runs passed (full suite + V41 suites ×3 at 1280/830/390). Two bugs fixed (Compare header link pushed metrics down; CRLF-sensitive determinism test).
- Not verified: real-world benchmark, IndexedDB eviction, integrity for CAPE/remote sources.

### 2026-12-14 — claude-v40 — MalTrace V40
- Changed: six-section navigation (Compare, Analysis Standard/Expert, Sandbox, Encyclopedia, History, Settings); removed Lightweight and Performance Mode; new `sandbox-workspace.js`, `compare-evidence.js`, `static-workbench.js`, `threat-intel.js`; Encyclopedia sections; docs incl. `ARCHITECTURE.md`.
- Tests: full suite at 1280/830/390 px; one real failure (390 px nav wrap) fixed and retested 3×; all pass. Measurements in `VERIFICATION.md`.
- Not verified / known gaps: no live CAPE/VM/Ghidra/CAPA/remote server; `attack-reports.js` (400 KB) still loads eagerly; process graph still capped at 60 nodes rather than virtualized; recorded-session video not covered by automation.
- Next: user decides whether to merge `claude-v40` into `main`. Test with a real CAPE lab and Ghidra before relying on live integrations.

### 2026-12-13 — claude-init — git setup
- Changed: initialized the git repo, added `.gitignore` (excludes samples, secrets, local state), added the git workflow section to this file.
- Tests: none (repo setup only).

### 2026-12-13 — claude-init — project docs
- Changed: added `CLAUDE.md` (commands, architecture, conventions) and this `AGENTS.md`.
- Tests: none (docs only).
- Next: agents claim work in **Active work** before editing.
