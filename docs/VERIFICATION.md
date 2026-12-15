# MalTrace verification

## V60 QA run (after the V60 release)

- Branch `claude-v60-qa`, Windows 11, Node 24.19.0, headless Edge 159.0.4402.55.
- Fix: with CAPE unset, unknown routes, `HEAD /` and wrong methods answered 503 "CAPE is not configured". They now answer 404; only `/api/analyze` and `/api/analysis/*` report the missing CAPE (`tests/security-v60.cjs` tightened).
- node:test 69 passed, 1 skipped (optional native YARA-X), 0 failed of 70. Benchmark fingerprints `d0228744` / `a77621d3` / `5233ab05` unchanged. `validate-library --check`: 120 profiles, 0 errors, 34 warnings.
- 39 browser suites (38 Playwright + `demo-pe-tools` with real objdump) at 1280, 830 and 390 px after the fix: 117/117. Critical workflows (the 13 V60 suites) two more times at the three widths: 78/78.
- Exploratory QA (`tools/qa/`, not release suites):
  - `fuzz-server.mjs`: malformed bodies, methods, paths, Host and Sec-Fetch-Site variants, raw-socket requests. No 500, crash or hang; wrong Host values over a raw socket get 403. A body shorter than its Content-Length gets 408 after about 90 s (`requestTimeout` 65 s plus Node's 30 s check interval), as designed.
  - `fuzz-import.cjs`: 6,000 mutations of CAPE, maltrace/v1, demo and capa reports through `adapters()`, `compare()` and `compareBaseline()`: 3,468 accepted, 2,532 rejected with a validation message, 0 crashes. An earlier run reported a `compare()` TypeError; it came from sparse arrays that the harness made with `delete`, which no JSON file can produce (every import path parses JSON). The harness now round-trips mutations through JSON.
  - `explore-hostile.cjs`: HTML/script payloads in every text field of a maltrace/v1 report, a CAPE report and an intelligence feed, then clicks through every room. At 1280, 830 and 390 px both hostile reports imported and showed their payloads as text (23 in the Compare detail, 11 in Dynamic); no script ran, no element was injected, no `javascript:` link, CSP report, page error or external request, no horizontal overflow. The first runs had not imported the v1 report (invalid name, finding IDs, CVE ID); those were harness errors.
- Not verified: browsers other than Chromium/Edge, real Ghidra (`MT_GHIDRA=1`), live CAPE and CAPA, the 1920/1440/1366 widths after the 404 fix.

## V60: security hardening, feature freeze, research foundation

- Separate worktree of commit `edf1771` (V60 code; documentation commits after it change no code), Windows 11, Node 24.19.0, headless Edge 159.
- node:test: 69 passed, 1 skipped (optional native YARA-X, needs `MT_REAL_YARA_X`), 0 failed of 70 in each of three runs, including the new `tests/security-v60.cjs`.
- Benchmark in each of three runs, three repetitions each: fingerprints `d0228744` (synthetic-v41-1, engines 1.1.0 and 1.0.0), `a77621d3` (drift, 1.1.0) and `5233ab05` (drift, 1.0.0), unchanged since V57. Medians per 990-pair run while the browser matrix ran: 1.0.0 23.1–37.5 ms, 1.1.0 51.0–75.8 ms (on an idle machine earlier: 21–22 ms and 41–42 ms).
- 44 browser suites (the node suites are also run directly) at **1920, 1440, 1366, 1280, 830 and 390 px**: 44/44 at every width, 264/264, three widths at a time.
- `workspace-audit` at the six widths: 10,000-event session import 390–561 ms, 29–38 timeline rows in the DOM, worst scroll delay 13–29 ms, JS heap 12 MiB; 200-report library import 225–402 ms, ranking one report against 199 in 3.3–6.5 ms.
- Critical workflows repeated two more times at 1280, 830 and 390 px, three runs in all: match-summary, evidence-inspector, library-v59, compare-workspace, workspace-audit, compare-explain, sandbox-workspace, dynamic-analysis, reference-library, benchmark, compare, demo-center and investigation (report export) — 78/78.
- Security: see SECURITY_AUDIT_V60.md. Two findings fixed (F1 YARA include check, F2 HTTP framing/referrer headers); both covered by `security-v60.cjs`.
- Not verified: live CAPE and CAPA, real remote HTTPS servers, native YARA/YARA-X include behavior, browsers other than Chromium/Edge, machines other than this one.

## V58 and V59: unified evidence and library quality

- One verification run covered both releases: a separate worktree of commit `db31a03` (V59, containing V58), Windows 11, Node 24.19.0, headless Edge.
- node:test: 66 passed, 1 skipped (optional native YARA-X), 1 failed of 68 in each of three runs. The failure: `library-quality.cjs` compared `web/library-quality.js` byte for byte, and the worktree checkout had CRLF line endings. Fixed in `21e071c` (both the test and `validate-library.mjs --check` ignore line endings); 3/3 passed in that checkout afterwards.
- Benchmark in each of the three runs: `d0228744` (synthetic-v41-1, both engines), `a77621d3` and `5233ab05` (drift); medians 43.5–52.2 ms for 1.1.0 and 21.5–23.4 ms for 1.0.0 per 990 pairs while the browser matrix was running.
- 43 browser suites (the node suites are also run directly) at six widths: 1280 43/43, 830 43/43, 1440 43/43, 1366 43/43, 390 42/43, 1920 40/43. Failures and their resolution:
  - `match-summary` at 390 and 1920: the guidance source line was added before the ATT&CK library had loaded and already credited its detections, so the test read the panel too early. A real wording defect; fixed in `b392294` (the line names only what is shown) and passed 2/2 at 390 and 1280.
  - `compare-workspace` at 1920: the Compare metrics started at 842 px, past the 840 px first-screen limit, because the heading and top padding grew with the viewport width. The same suite also failed at 1920 on the V55 baseline, which had never been tested at that width. Fixed in `edf1771`; passed at all six widths.
  - `encyclopedia-v40` at 1920: page navigation timed out while three widths ran in parallel; it passed twice when run alone.
- V58 checks (`evidence-inspector.cjs`, `evidence-inspector-core.cjs`) and V59 checks (`library-v59.cjs`, `library-quality.cjs`) passed at every width except as listed above.
- Not verified: the evidence inspector on real CAPE reports with signature call links; an analyst review of the library (the V59 check is automated only).

## V57: comparison engine 2.0

- Windows 11, Node 24.19.0, headless Edge, separate worktree of commit `f310b61`. node:test 60 passed and 1 skipped (optional native YARA-X) of 61 in each of three runs.
- `node tools/run-benchmark.mjs` in each of the three runs, three repetitions each: synthetic-v41-1 `d0228744` for engine 1.1.0 and the 1.0.0 baseline (identical rankings); synthetic-v57-drift-1 `a77621d3` (1.1.0) and `5233ab05` (1.0.0). Medians during the browser matrix: 1.1.0 58.4 ms and 63.7 ms, 1.0.0 25.1 ms and 22.9 ms per 990-pair run. After the pairing rewrite in `69f3b15`, on an otherwise idle machine: 1.1.0 41–42 ms, 1.0.0 21–22 ms.
- 39 browser suites at 1280, 830 and 390 px: 38/39 at each width. `reference-library` failed at every width: the new Match summary loaded the on-demand `attack-library.js` with the Compare landing page. Fixed in `69f3b15` (guidance loads when asked; `match-summary.cjs` now asserts the library is not loaded with Compare); `reference-library`, `match-summary` and `evidence-inspector` passed again at 1280.
- Found and fixed during V57 development: the virtualized timeline jumped several hundred rows back at 390 px when its row-height estimate changed (V56 verification, `sandbox-workspace` at 390); the Benchmark page's engine table widened the page at 390 px (found by `workspace-audit`).
- Code similarity review with real Ghidra 12.1.3 (indexes 18–23 s each) on 12 benign binaries: three normalization variants gave identical scores on 5 related and 9 unrelated pairs; no change adopted. Details in METHODOLOGY.md.
- Not verified: the granularity rule on real reports from different sandboxes; MSVC or real-world binaries for code similarity.

## V56: reliability and performance

- Windows 11, Node 24.19.0, headless Edge, separate worktree of commit `19363e4`. node:test 53 passed and 1 skipped of 54 in each of three runs, including the new `tests/reliability.cjs`. Benchmark unchanged (`d0228744`) in each run, with the `compare()` weight cache.
- 37 browser suites at 1280, 830 and 390 px: 37/37, 36/37 and 36/37. At 830 `ui-redesign` hit the V55 measurement race again (the test was rewritten to measure the live cell in one step; it has passed since). At 390 `sandbox-workspace` showed a real defect of the new windowed timeline: after scrolling to the end, a changed row-height estimate moved the window ~460 rows back. Fixed in V57 by keeping the first visible row anchored and averaging the measured height; the suite passed twice at 390, 830 and 1280 after the fix.
- `tests/workspace-audit.cjs` at the three widths: every room and Settings opened clean and with every stored preference corrupted six ways, without page errors, overflow or external requests. 10,000-event synthetic session: import 452–489 ms, 41 timeline rows in the DOM, worst main-thread delay while scrolling the whole timeline 13–18 ms, 2,366–2,519 DOM nodes, JS heap 11–12 MiB. 200-report synthetic library: import 219–267 ms; ranking one report against 199 took 1.8–3.3 ms.
- `tests/reliability.cjs`: missing Ghidra, objdump and YARA, malformed and cross-origin requests, an undersized file and a remote server that refuses connections all returned bounded 4xx/5xx errors (never 500) without local paths or tokens, quickly, and the server kept serving. No server defect was found.
- Rendering audit: the frontend has no `innerHTML`, `insertAdjacentHTML`, `document.write`, `eval` or `new Function`; all report text reaches the page as text nodes, and the CSP has no `unsafe-eval`.
- Not verified: browsers other than Chromium/Edge; machines with less memory than this one (the heap figures above are far below the 16 GB target).

## V55 RC: professional investigation workspace

- Windows 11, Node 24.19.0, headless Edge, run from a separate worktree of commit `57d5976`. node:test 52 passed and 1 skipped (the optional native YARA-X check) out of 53 in each of three runs; synthetic benchmark unchanged (`d0228744`, engine 1.0.0).
- All 35 standalone browser suites (34 earlier plus `tests/ui-redesign.cjs`) at 1280, 830 and 390 px, the three widths in parallel: 35/35, 35/35 and 33/35. The two 390 px failures: `static-workbench` could not start its server because another agent's test was using the same port (passed on rerun), and `ui-redesign` measured an Encyclopedia table cell while the on-demand library was re-rendering the table (passed on three reruns).
- The suites touched by V55 (ui-redesign, settings-browser, glass-workspace, encyclopedia, v39-browser) ran two more times at each width: 10/10 at 1280 and 830, 8/10 at 390. Failures: the same `ui-redesign` measurement race once, and `glass-workspace` once (its log was overwritten by the passing second run, so the cause was not recorded; it passed at 390 in the other two runs). The `ui-redesign` race is a test defect, fixed in V56 by measuring the live cell in one step.
- Not verified: live CAPE and CAPA, remote HTTPS, non-Chromium browsers, native print dialogs.

## V54 RC: one Analysis page

- Windows 11, Node 24.19.0, headless Edge. node:test 53/53 in each of three runs (including native YARA-X 1.25.0); synthetic benchmark unchanged (`d0228744`, engine 1.0.0).
- All 33 standalone browser suites (32 earlier plus the new `tests/dynamic-analysis.cjs`; `demo-pe-tools.cjs` uses the real objdump) passed at 1280, 830 and 390 px: 99/99. The 17 suites touched by V54 (analysis-mode, compare-workspace, demo-center, dynamic-analysis, evidence-graph, evidence-persistence, glass-workspace, intel-workspace, investigation, process-graph, replay, sandbox-session, sandbox-workspace, static-workbench, threat-intel, v39-browser, yara-browser) passed two more times at each width, three times in all: 201/201 runs with no failure. The matrix ran from a separate worktree of commit `9a27f2d`; later commits changed only documentation and the footer.
- `dynamic-analysis.cjs` covers the complete workflow: the four-plus-Settings navigation and old routes, the Analysis tabs, the benign recording imported as a recorded session (file overview, hash-lookup links, Recorded label), the API timeline table (columns, sticky header, sorting both ways, search, category and result filters, category colors, inspector link, row bookmarks and Bookmark selected with source field, report, provenance and route checked on the case), resizable panels by keyboard and pointer with stored widths, independent scrolling, the live/recorded label rules, the Aurora synthetic session sections, the run report timeline table, a benign PE fixture in Static analysis with the reputation block, and the Investigations page. Evidence persistence (`evidence-persistence.cjs`) and report export (`investigation.cjs`: 39-page PDF, JSON, CSV) passed at every width.
- Bug found during development and fixed: sort arrows were CSS generated content, which changed the sort buttons' accessible names after sorting; they are now aria-hidden spans and `aria-sort` carries the order.
- Not verified: a live CAPE session label against a real CAPE console (covered by the mock CAPE suite and a unit check), live CAPA, remote HTTPS, non-Chromium browsers and native print dialogs.

## V53 RC: Compare consolidation

- Windows 11, Node 24.19.0, headless Edge. node:test 53/53 in each of three runs (51 earlier tests plus two new `auto-compare-core.cjs` cases for the MinGW names and unnamed pairs), including the native YARA-X 1.25.0 check (`MT_REAL_YARA_X`). Synthetic benchmark unchanged in each run (`d0228744`, engine 1.0.0).
- All 32 standalone browser suites (31 earlier plus the new `tests/compare-consolidation.cjs`; `demo-pe-tools.cjs` uses the real objdump) passed at 1280, 830 and 390 px: 96/96. The 14 suites touched by V53 (analysis-mode, auto-compare-browser, code-highlight, code-index-library, compare, compare-consolidation, compare-evidence, compare-explain, compare-insights, compare-workspace, glass-workspace, investigation, public-bookmarks, public-compare) passed two more times at each width, so three times in all: 126/126. The 1280 pass and the first eight 830 suites ran in the main checkout; the rest ran from a separate worktree of the same commit (`8fd7b8b`) so that later work could not change the files under test.
- `compare-consolidation.cjs` checks: Inspect functions is closed by default, opens in place and by the `#code-evidence` route, and there is one manual function form; every matched finding has one card with basis, owners, provenance and a Code evidence block; code viewers appear only in cards (none in Why this match? or for a shared finding in the Evidence inspector); the Overview shows three cards and offers the rest; report × MITRE cards state the documented association and the profile's missing code; synthetic saved code indexes open matched pairs in the viewer with exact and partial lines, an "assembly only" C block and the unnamed-pair warning; references precede a full-width comparison on wide screens and follow it on narrow ones; tables fill their containers; no horizontal overflow, page errors or external requests.
- Code similarity review with real Ghidra 12.1.3 on the five benign PE fixtures (indexes 17.8–24.9 s each): adding the MinGW-w64 runtime names lowered same-source x86 debug × release from 0.613 to 0.050 and x64 debug × release from 0.399 to 0.237; x64 debug × GUI from 0.304 to 0.187. The two stripped x64 fixtures (different programs) still score 0.532, all through unnamed runtime pairs, which the panel now reports. Details in METHODOLOGY.md.
- Layout: Compare metrics start at 830, 789 and 814 px from the top at 1280, 830 and 390 px (the `compare-workspace.cjs` first-screen limit is 840 px; V52 measured 811, 727 and 835).
- Not verified: code similarity on MSVC or real-world binaries, recognizing runtime in stripped binaries by content, live CAPE/CAPA, remote HTTPS, non-Chromium browsers and native print dialogs.

## V52 RC: evidence persistence

- Windows, Node 24.19.0, headless Edge. Four node:test runs passed 51/51 each, with the synthetic benchmark unchanged (`d0228744`, engine 1.0.0).
- All 30 browser suites and the objdump fixture suite ran at 1280, 830 and 390 px. The full matrix was 30/31 at 1280 and 31/31 at 830 and 390. After the YARA preview fix, `yara-browser`, `evidence-persistence` and `investigation` passed at all three widths. An additional eight-suite regression pass (persistence, Sandbox session/workspace, Replay, Investigation, code highlighting, Compare explanation and Demo Center) was 24/24.
- `tests/evidence-persistence.cjs` closes both the app server and Chromium, reopens the same browser profile, and verifies the selected screenshot, Replay filters/bookmarks/notes, and the restored case's PDF, JSON and CSV. It verifies exact original bytes including a UTF-8 BOM and CRLF, separate originals for merged imports, bounded concurrent IndexedDB writes, and graceful recovery after an original is removed and an image blob is corrupted. It also checks for external requests, page errors and image URLs in the JSON export.
- The mock CAPE suite tests reopening saved screenshots when the temporary task screenshot URLs are blocked. No live CAPE instance was used. The real optional Ghidra/objdump test passed three times on bundled benign PE fixtures (Ghidra index 25.1–31.3 s, `main` decompilation 28.8–34.2 s).
- A same-origin rollover from `v51-rc` to the V52 candidate and back retained downloadable originals created by both versions. The synthetic Aurora session restored its selected illustrative frame, and the Evidence Board restored its category and search text. Legacy Replay data was available in its explicit export without being assigned to the current report.
- A case report opened from a fresh Compare page displayed its archived screenshot without first opening Sandbox.
- A storage-budget smoke test added four synthetic 20 MiB screenshot galleries. The three newest (60 MiB) remained, and a 25 MiB replacement was refused without replacing the retained gallery.
- Regression fixed during QA: the report builder did a storage lookup before displaying reports without screenshots, delaying the YARA evidence preview. Only reports with a saved screenshot manifest now trigger that lookup.
- The Compare regression group passed 11/11 at 830 and 390 px as well. Glass UI and semantic Assembly + C tests passed at 1920 and 1366 px.
- V50 Replay entries keyed only by transient IDs cannot be safely matched to a report across versions; the Replay view can export those entries for manual matching. Settings backup does not include evidence; videos and CAPE consoles remain temporary. Browser-driven site-data eviction, non-Chromium browsers, native print dialogs, live CAPE/CAPA and remote HTTPS were not verified.

## V51 RC: consolidated baseline

- Updated ref information from `origin`. Only the completed reorganization claim (`82213a1`) was outside `v50` (`cca1353`). The candidate contains both histories. The V48 footer left on V50 was corrected and verified through the local server. The separate local checkpoint is `v51-rc`.
- Windows, Node 24.19.0, headless Edge: 51/51 node tests and benchmark fingerprint `d0228744` in each of three runs. The 29 browser suites and the native objdump fixture suite passed at each of 1280, 830 and 390 px.
- Downloaded official YARA-X 1.25.0 x64, checked the release SHA-256 digest, and ran the real binary through the MalTrace endpoint three times against all five benign `demo-testing` PE fixtures. The actual NDJSON `strings` entries have `identifier`, numeric `offset`, and `match`; the app returned `$dos`, `0x0`, `MZ`, and the expected rule metadata. Run this optional check by setting `MT_REAL_YARA_X` to the `yr.exe` path and running `node --test tests/yara.cjs`.

## V50: YARA evidence and Assembly + C

Branch `claude-yara` (from `investigation-v49`). Headless Edge, Windows 11, Node 24.19.

**Automated**
- node:test suites including the new `tests/yara.cjs`: 50/50 passed. `yara.cjs` covers classic YARA and YARA-X output parsing, bounds (500 rules, 20 strings, 120-character data), rule-file checks (UTF-8, 1 MiB, no `include`), clean-up of the temporary copies, a compile error reported without temporary paths, and the endpoint: foreign origin 403, bad framing 413, `include` 400, missing tool 503, and a tool that cannot run the rules 422.
- `node tools/run-benchmark.mjs`: unchanged, fingerprint `d0228744`. The compare engine is unchanged (1.0.0); `yara-browser.cjs` also checks that removing YARA matches leaves the score identical.
- New `tests/yara-browser.cjs` at 1280, 830 and 390 px: CAPE YARA results from the target, a dropped file and a payload with their source fields; the Compare panel's shared / only-in rows; defanged URLs in rule descriptions; export; the report builder section; Static Workbench with the tool missing (clear message) and with a mocked scan whose matches are saved with the inspection report.
- All 29 standalone browser suites at 1280, 830 and 390 px: 28/29 at 1280 and 29/29 at 830 and 390. The one 1280 failure was a `code-highlight.cjs` run during which the machine paused (recorded duration 4,548 s); rerun alone it passed 3/3 in 8 s each. The YARA panel table fix (stacked rows on narrow screens, defanged descriptions) landed during the 1280 pass, so `yara-browser.cjs` was rerun afterwards at all three widths: 3/3.
- Assembly + C: `code-highlight.cjs` checks the default view, both block titles, line classes across both blocks, one metadata header per side, Show mapped assembly without leaving the view, keyboard order and the migration of a pre-V50 stored "assembly". Visual checks at 1280 and 390 px for the viewer and the YARA panel (stacked rows below 700 px, no horizontal overflow).

**Not verified**
- A real YARA or YARA-X binary. None is installed on the test machine and none was downloaded. Classic YARA's text output is documented; the YARA-X NDJSON fields for metadata and matched patterns are read defensively, and unknown shapes are left out rather than guessed.
- YARA results from a live CAPE installation; the CAPE fields were taken from CAPE's report layout and tested with fixtures.

## Investigation V49: reliability and desktop readiness

Branch `opencode-investigation` (V48 code highlighting plus investigation milestones V45–V49). Headless Edge, Windows 11, Node 24.19. V48 had no section of its own; these runs also cover its code viewer.

**Automated**
- node:test suites (local-services, server-hardening, compare-regressions, auto-compare-core, sandbox-artifacts, compare-engine, demo-fixtures): 43/43 passed.
- `node tools/run-benchmark.mjs`: Top-1 36/36, reproducible (fingerprint `d0228744`). `compare()` is unchanged (engine 1.0.0).
- All 28 standalone browser suites at 1280, 830 and 390 px, run one width after another: 28/28 at 1280 and 830, 27/28 at 390. The 390 failure was a real bug (below); after the fix `investigation.cjs` passed at all three widths and three more times at 390.
- Suites touched by the fixes (investigation, compare-workspace, analysis-mode, encyclopedia, static-workbench) passed again at 1280, 830 and 390. Code-highlight, compare, compare-insights, compare-explain, public-compare, glass-workspace, analysis-mode and investigation each passed 3× at 1280.
- `investigation.cjs` also produced a 39-page Chromium PDF with images (≈205 KB, 680–726 ms).

**Bugs found and fixed**
- The Global search button had no icon: its `#ph-magnifying-glass` symbol was missing from the bundled sprite. `investigation.cjs` now checks that every icon reference resolves.
- The new header buttons used the default 43 px button height while Setup Guide is 32 px. At 390 px the header grew from 86 to 95 px and pushed Compare's metrics out of the first screen (`compare-workspace.cjs`). Header tool buttons now share the compact size.
- Opening an Encyclopedia investigation tab reset Compare's filters (for example Evidence type) to the values stored when that tab was created. Tabs now save and restore only their own room's controls. `investigation.cjs` asserts that the Compare filter survives.
- Test-only: `glass-workspace.cjs` selected `.settings-dialog`, which now also matches the investigation dialogs; it selects `#settings-dialog`. `compare.cjs` gives its first navigation its own 15 s timeout: with three browsers running in parallel, the page `load` event took longer than the 2.5 s interaction timeout.

**Performance** (isolated, 1280 px, three runs; details in DESKTOP.md)
- Server start 269–281 ms; server memory 62–63 MiB; page `load` 1.00–1.10 s; Compare heading visible 2.64–2.76 s; idle heap after garbage collection 3.2 MiB.

**Hardening review**
- Report builder: images come only from an allowlist of local fixture and session-screenshot paths; JSON export omits image URLs; CSV cells that start with `=`, `+`, `-` or `@` are prefixed; network targets are defanged; analyst notes are excluded unless selected.
- Settings backup: 32 KiB limit, exact schema and keys, values validated in the browser and again by the server, no credentials, tool paths or profiles.
- Dependencies: no package manifest, no external script, style or font; the CSP allows only `'self'` for scripts, connections and images.

**Not verified**
- Live CAPE, remote HTTPS servers, real Ghidra output on malware, and the native print dialog.
- Firefox and Safari.
- Investigation tabs restore route, Compare selectors and scroll position, not the full state of every viewer.

## V45: reusable code indexes

Branch `claude-codeindex`, based on `main` after the Demo Suite 2.0 merge. Headless Edge, Windows 11, Node 24.19.

**Automated**
- node:test suites (local-services, server-hardening, compare-regressions, auto-compare-core, sandbox-artifacts, compare-engine, demo-fixtures): 42/42 passed.
- `node tools/run-benchmark.mjs`: Top-1 36/36, reproducible (fingerprint `d0228744`). The output is unchanged because `compare()` was not touched.
- All 25 standalone browser suites passed at 1280, 830 and 390 px (75/75 runs). This includes:
  - the new `tests/code-index-library.cjs`: saved after indexing, kept after reload, reused with no second `/api/code-index` request in Automatic Code Compare and Static Workbench, a separate Compare panel with unchanged behavior metrics, "unavailable" without an index, damaged IndexedDB records ignored, and Delete;
  - `tests/process-graph.cjs`, extended with 130 process records: 60 → 120 → 130, focus moves to the next button, and the notice disappears once all records are shown.

**Real Ghidra** (12.1.3, JDK 27, benign fixtures in `demo-testing/executables`)
- Automatic Code Compare indexed 4 executables in 188 s (4 requests). Sample `fixture-x64-debug.exe` ranked x64-release 40%, gui-x64 30% and x86-release "Not comparable" (different architecture).
- Choosing the debug file again reused its saved index in 62 ms, with no new request.
- Compare (x64 debug vs x64 release reports): **40% code similarity · 13 matched function pairs · 28 and 16 eligible functions**, with a partial-index note (the debug build reaches the 72-function export limit). The panel says the measure is not part of the similarity score.
- Static Workbench opened the debug file with "72 of 72 functions · partial index. Saved index from …" and no new request.
- Finding: the top matched pairs are MinGW runtime routines (`__mingw_SEH_signal_dispatcher`, `__do_global_dtors`, a C++ exception filter). The runtime filter in `auto-match.mjs` recognizes MSVC CRT names only, so MinGW startup code adds to code similarity. This predates V45 and is recorded in ROADMAP.md.

**Manual**
- The user followed `demo-testing/README.md` in a browser and reported that every step worked.

**Not verified**
- Code similarity on MSVC-built or real-world binaries. The runtime-routine filter misses MinGW (see above).
- IndexedDB quota eviction under browser storage pressure, beyond the app's own 40-index / 16 MiB limit.
- Indexes of real malware samples.
- Several tabs editing the saved list at the same time: the list refreshes when the panel opens or after a change in the same tab.

## Demo & Validation Suite 2.0

Branch `claude-demo2`, based on v44. Headless Edge, Windows 11, Node 22.

**Fixtures**
- `tests/demo-fixtures.cjs` passes 6/6:
  - deterministic regeneration matches `fixtures/demo/`;
  - 219 synthetic reports and 8 sessions are labeled synthetic, and their indicators are inert;
  - ordinal relationships and the benchmark corpus check out;
  - PE headers, SHA-256 and the import allow-list are as expected, and the programs produce the expected output.
- The MinGW build of the benign PE fixtures is reproducible: two builds gave identical hashes.

**Demo Center**
- `tests/demo-center.cjs` passed 3× at 1280. It covers every Demo Center card, the importer schema checks and PDF export, plus the 200-report library loaded in a fresh profile.

| Measurement | Result |
|---|---|
| Import 22 reports | 387 ms |
| Sandbox import, large graph (400 processes) | 233 ms |
| Sandbox import, 10,000 events | 271 ms |
| Graph expand-all, large | 130 ms (562 nodes) |
| PDF | 42,872 bytes |
| 200-report library | 283 ms, heap 27 MiB |

**Local tools** (`tests/demo-pe-tools.cjs`)
- objdump decoded 73 instructions in the x64 debug fixture and 78 in the x86 release fixture.
- Ghidra with `MT_GHIDRA=1` passed 3×: code index in 20.9–22.9 s, `main` decompiled in 20.5–23.7 s.

**Demo benchmark**

| Setting / result | Value |
|---|---|
| Engine, threshold | 1.0.0, 0.5 |
| Reports, pairs | 20 reports, 190 pairs (2 ambiguous excluded) |
| Precision / recall / F1 | 76.0% / 79.2% / 77.6% |
| FPR | 3.6% |
| Top-1 | 16/16 |

The corpus is small and synthetic. These numbers say nothing about real-world malware classification accuracy.

**Built-in samples and Compare ownership.** Sample A–C are enriched, and the public-profile view names its owners ("Only in <report>", "Only in <profile>"), with a technique-origin table and side-by-side code excerpts. New checks were added to `compare-insights` and `public-compare`. Assertions in `compare-evidence`, `intel-workspace` and `public-bookmarks` were updated because Sample A now carries simulated telemetry and the labels changed.

**Bugs found and fixed**
- The Demo Center link made the Compare hero taller, which pushed the metrics below the first viewport at 1280 and 390.
- Lazily loaded thumbnails never triggered the broken-image fallback during the test.
- At 390 px, code excerpts widened the page: a single-column `1fr` grid grows to the longest code line. Fixed with `minmax(0,1fr)` and covered by a new assertion.

**Full suite**
- All 1280 and 830 suites passed after the Compare change.
- At 390, settings-browser and benchmark failed on the overflow above. After the fix, the full 390 suite passed: node:test 42/42 and all 24 browser suites. All three widths pass.

**Not verified**
- The benign recording is a scripted run of harmless fixtures, not API hooking or a sandbox. Its label is a declaration that MalTrace cannot re-verify.
- Fullscreen was tested headless only.
- There was no live CAPE or remote server.
- The code excerpts in the built-in samples are simulated, not decompiled.

## V44 release QA

- **Validation: 87 of 87 passed**, run in a separate git worktree (CRLF checkout):
  - one full regression run of all 23 suites at **1280, 830 and 390 px**;
  - three runs of `intel-workspace`, `encyclopedia`, `encyclopedia-v40`, `threat-intel`, `analysis-mode` and `evidence-graph` at 1280 px.
- **Covered by `tests/intel-workspace.cjs`:**
  - feed import: a MalTrace feed with one invalid IP skipped, a STIX 2.1 bundle, and a rejected malformed feed;
  - offline SHA-256 lookup and invalid-hash handling;
  - indicators: deduplication across case, defanged display with no links, type and origin filters, and CSV/JSON export;
  - confirmed matches and documented associations, with the Encyclopedia link;
  - the ATT&CK explorer: tactic columns, the A/B/A+B comparison, guidance, evidence or "Evidence unavailable", and the MITRE link;
  - CVSS 3.1 and 4.0 from a report and from a feed, with advisories and mitigations;
  - the Encyclopedia intelligence section, feed removal, and no external requests.
- **Bugs found and fixed during development:**
  - The ATT&CK explorer placed techniques with v20 tactic names (Stealth, Defense Impairment) in an extra "not in bundled profiles" column.
  - A stale feed error message carried over to other tabs.
  - The correlations view rendered every report for every match: 4.5 s and 167 MiB heap with 200 reports, now 0.28 s and 57 MiB after bounding.
- **Measured** with 200 reports of 160 network records each plus a 20,000-indicator feed: feed import 478 ms, indexing 20,980 indicators 44 ms, Indicators tab 609 ms, Correlations tab 281 ms, JS heap 57 MiB.
- **Not verified:**
  - Feeds from real providers (only synthetic MalTrace and STIX fixtures were used).
  - STIX patterns with AND/OR combinations beyond simple equality.
  - Live reputation services, which are intentionally not integrated.

## V43 checkpoint QA

- **Validation: 42 of 42 passed**, run in a separate git worktree (CRLF checkout):
  - one full regression run of 22 suites at 1280 px;
  - three runs of `replay`, `sandbox-workspace`, `sandbox-session` and `evidence-graph` at 1280 px;
  - one run of those suites at 830 and at 390 px.
- **Covered by `tests/replay.cjs`:**
  - the "not a live session" banner;
  - next, previous, scrub, play (advances), pause (stops) and speed;
  - documented screenshot synchronization with its stated reason, and image SHA-256 verification;
  - bookmark and note persistence across re-render;
  - search, category and process filters, and the list of untimed activity;
  - bookmarks and notes in **Export session evidence**.
- **Bugs found and fixed during development:**
  - Playback stopped after one step, because its liveness check referenced the replaced panel.
  - The filter disclosure closed on every re-render.
  - The speed selector stretched to full width.
- **Not verified:** replay of real CAPE sessions; fullscreen in a headed browser; very long sessions beyond the existing 5,000-event bound.

## V42 checkpoint QA

- **Validation: 46 of 46 passed.**
  - One full regression run of 21 suites at 1280 px.
  - Three runs of the V42-relevant suites (`evidence-graph`, `sandbox-workspace`, `sandbox-session`, `compare-explain`, `process-graph`) at 1280 px.
  - One run of those suites at 830 and at 390 px.
- **Covered by `tests/evidence-graph.cjs`:**
  - progressive loading (45 files: 40 then "Load 5 more");
  - search, the inspector, and parent links that come only from reported PIDs (a reported parent PID missing from the report creates no edge);
  - screenshot-to-process links from documented PIDs;
  - zoom, fit, wheel zoom, the minimap, category filters and severity highlighting;
  - JSON and SVG export, and the list view;
  - the Compare side-by-side graphs with shared/unique marking and synchronized selection.
- **Bugs found and fixed during development:**
  - Search did not propagate the selection to the paired comparison graph.
  - An expanded category could leave its items off-screen; the view now centers on it.
  - A category whose items are linked elsewhere looked empty; its label now says "(N linked elsewhere)".
- **Measured** on a synthetic report with 400 processes, 1,000 files, 1,000 registry keys and 500 DNS requests, in Edge 159: building the graph model took 6 ms, building the view 3 ms and re-rendering Sandbox 16 ms. **Expand all** (534 SVG nodes) took 412 ms; one zoom step took about 100 ms including test-driver overhead.
- **Not verified:** graphs of real CAPE reports; fullscreen behavior in a headed browser (the headless test only checks that the control exists).

## V41 release QA

Environment: Windows 11, Node.js 24.19.0, headless Microsoft Edge 159.0.4402.55 (Playwright installed outside the app).

- **Validation: 141 of 141 passed.** At each of 1280, 830 and 390 px: one full run of all 20 suites (the `node --test` group, now including `compare-engine`, plus 19 browser suites), then three more runs of the V41-relevant suites (`node:test`, `compare-explain`, `benchmark`, `compare`, `compare-insights`, `compare-workspace`, `compare-evidence`, `v39-browser`, `sandbox-workspace`).
- **Confirmed bugs found and fixed during development:**
  - The new Benchmark button in the Compare header pushed the first metrics out of the initial viewport (`compare-workspace` at 1280 px); it is now an inline link.
  - The dataset determinism test compared raw bytes and would fail on a CRLF checkout; it now normalizes line endings.
- **Covered:**
  - Comparisons: identical reports (100%), unrelated reports (0%, not "not comparable"), missing evidence types (excluded, not penalized), duplicate keys (counted once; import rejects them with a message), empty reports ("Not comparable"), malformed JSON.
  - Determinism, and the rarity weight formula against hand-computed values.
  - Benchmark metrics: the confusion matrix and the precision, recall, F1, FPR and top-k values against hand-computed examples, and internal consistency of the dataset run.
  - Browser benchmark values equal to the Node computation.
  - Ranking presentation, the breakdown chart, reasons, the methodology, the side-by-side table and the evidence inspector (excerpts, process and timeline links, code address, references, "no screenshots are loaded").
  - Comparison export, report file hash and preserved-original download (re-hashed), JSON/CSV benchmark export, and no external requests.
  - Backward compatibility: all earlier suites unchanged and passing; `compare()` moved verbatim.
- **Measured** (see BENCHMARK.md): on `synthetic-v41-1` at threshold 0.5, precision 95.7%, recall 50.0%, F1 65.7%, FPR 0.2%, Top-1 and Top-5 100%. One all-pairs run takes 13.6–19.4 ms in the browser and 22.7–40.7 ms in Node on an idle machine; fingerprints are identical across runs. These are synthetic results, not real-world accuracy.

### Not verified

- No real malware reports or real CAPE output were benchmarked.
- IndexedDB eviction at the 128 MiB budget was not exercised.
- Integrity records exist only for file imports; CAPE and remote reports have no report file hash.

## V40 release QA

Environment: Windows 11, Node.js 24.19.0, headless Microsoft Edge 159.0.4402.55 driven by Playwright (installed outside the application folder; the app still has no npm dependency).

- Full run of 18 suites (the `node --test` group plus 17 browser suites) at **1280, 830 and 390 px**: 53 of 54 passed on the first pass. The failure was real: at 390 px the six-item navigation wrapped onto two rows and pushed the Compare metrics out of the first viewport (`compare-workspace`). The navigation now stays on one horizontally scrollable row; the affected suites then passed three consecutive times at 390 px and a second full 390 px run passed all 18 suites.
- New suites: `sandbox-workspace`, `compare-evidence`, `static-workbench`, `threat-intel`, `encyclopedia-v40`. `analysis-mode` was rewritten for the six-section navigation and V39 preference migration; `sandbox-session`, `settings-browser`, `compare-insights`, `compare-workspace`, `v39-browser` and `local-services` were updated for the removed Lightweight and Performance Mode controls.
- Covered: backward compatibility of V39 preferences and legacy imports, report import and validation, Compare ranking and evidence panels, screenshot gallery, fullscreen control, side-by-side screenshots, timeline synchronization from documented metadata, process graph navigation, Settings persistence, missing dependency handling, report and session export, a large CAPE report (30,000 calls) and low-memory behavior (fixture reporting low memory switches animation off automatically).
- Browser suites block external requests; the threat intelligence suite asserts that no external request is made.

### Measurements

| Viewport | Server startup | Compare ready | Settings change to second frame | Large report import (30,000 calls) | JS heap after import |
|---|---:|---:|---:|---:|---:|
| 1280 px | 99 ms | 355 ms | 28 ms | 397 ms | 22 MiB |
| 830 px | 117 ms | 434 ms | 22 ms | 434 ms | 34 MiB |
| 390 px | 126 ms | 402 ms | 33 ms | 367 ms | 32 MiB |

Single samples on a shared workstation (3.5–3.6 GiB RAM available, 8–23% system CPU during the runs); treat them as observations, not limits. The large import inspects at most 20,000 calls and keeps 5,000 events, paged at 100 rows.

### Not verified

- No live CAPE lab, real VM session, real Guacamole console, live remote HTTPS server or real Ghidra/CAPA execution. CAPE screenshots were tested against the existing mock CAPE server, the function index against a mock `/api/code-index` adapter, and recorded-session video playback was not exercised in automation.
- Real-world CAPE reports may not include the documented screenshot metadata (`screenshots[].timestamp/process_id/event`); without it, screenshots are shown without timeline links by design.

## V39 release QA

- Windows, Node.js 24.19.0, and headless Edge: **25 automated tests passed in each of three runs**. The 12 browser suites also passed in three rounds, with responsive scenarios at 1280, 830, and 390 px.
- Covered all ten V39 work areas, including settings persistence and failure handling, reduced motion, remote errors and credential handling, local cancellation and cleanup, cache invalidation, legacy imports, Compare, Encyclopedia, and JSON and PDF output.
- Fixed token persistence through a profile name, precedence of the Forget token control, cache lookups after a budget reduction, dependency controls during settings failures, and animation work on hidden theme layers.
- Three native smoke runs verified Ghidra 12.1.3 metadata, Java 27, GNU objdump 2.47.20260726, the expected missing-CAPA status, and a real objdump decode and cache hit using two benign instruction bytes. This did not run Ghidra or use a live CAPE lab.

### Resource samples

One headless Edge window at 1280 px, sampled after each scenario settled over a four-second wait. Windows working set measures resident pages; summing Edge processes can count shared pages more than once. Process CPU is relative to one logical core; host CPU covers the whole system and includes unrelated activity. These are observations, not capacity limits.

| Scenario | Host RAM available (of 15,723 MiB) | Host CPU | Node: RAM / CPU | Edge: summed RAM / CPU |
|---|---:|---:|---:|---:|
| Idle Compare | 5,346 MiB | 17.33% | 57.3 MiB / 0% | 473.6 MiB / 40.34% |
| Idle Compare, Performance Mode | 5,383 MiB | 19.12% | 55.7 MiB / 1.72% | 455.1 MiB / 1.37% |
| Compare with 120 synthetic reports, Performance Mode | 4,826 MiB | 17.75% | 55.7 MiB / 0% | 488.9 MiB / 0% |

Compare sent no API requests in these sampling windows. The browser reported five running infinite animations in normal mode and none in Performance Mode.

## V39 final validation

- Windows, Node.js 24.19.0, and headless Microsoft Edge with Playwright. `start-maltrace.bat --check` resolved Node, Ghidra, a full JDK, and GNU objdump after the folder move.
- Three passes of `node --test tests/local-services.cjs tests/server-hardening.cjs tests/compare-regressions.cjs tests/auto-compare-core.cjs tests/sandbox-artifacts.cjs`: **23 passed per run**, including low memory, missing dependencies, cache/version/schema invalidation, cancellation, and temporary-file cleanup.
- Browser suites passed at **1280, 830, and 390 px**, covering analysis mode, Settings, Compare and report compatibility, Encyclopedia, static comparison, mock CAPE, and remote retrieval. The V39 remote fixture exercised wrong credentials, an unfinished task, invalid or mismatched reports, redirect rejection, credential echo rejection, and successful report retrieval. It also validated the JSON export and generated a Chromium PDF from the print view. A 390 px first-viewport layout regression was corrected and retested.
- No live CAPE server, live remote HTTPS service, or real Ghidra execution was used. The loopback fixture covers the read-only HTTP contract; production connections require verified HTTPS.

### Local measurements

`tests/v39-browser.cjs` ran sequentially at the three widths. Startup is child process launch to loopback listening; Compare ready is navigation to visible heading; mode response is the elapsed time from selection to the second animation-frame callback. RAM and CPU came from the host hardware API; CPU is a whole-system sample during the run, not MalTrace process CPU.

| Viewport | Server startup | Compare ready | Mode response | Available RAM | System CPU |
|---|---:|---:|---:|---:|---:|
| 1280 px | 115 ms | 296 ms | 87 ms | 5,994 MiB | 23.5% |
| 830 px | 113 ms | 375 ms | 77 ms | 6,109 MiB | 23.1% |
| 390 px | 114 ms | 345 ms | 77 ms | 6,091 MiB | 14.9% |

## Windows launcher and evidence updates

- `start-maltrace.bat --check` verified Node.js 24.19.0, the Ghidra 12.1.3 launcher, a full JDK, and GNU objdump paths. A separate startup check confirmed the batch starts the loopback server in demo mode and exposes the configured Ghidra status without invoking Ghidra.
- `node --test tests/auto-compare-core.cjs tests/sandbox-artifacts.cjs tests/server-hardening.cjs` passed seven tests using in-memory data, mock CAPE, and a fake headless launcher. The hardening tests cover off-host HTTP rejection, credential filtering, and status replay after an interrupted report.
- The ten browser suites passed in headless Edge with Playwright. They covered separate same-hash runs, synthetic labels, failed saves and retry, report export, CAPE resume after reload without a second upload, graph controls, and Compare workspace layouts at 1280, 830, and 390 px. The Windows automatic comparison test uses a fake `.bat` that returns synthetic assembly, not real Ghidra.
- No executable specimen or real CAPE/Guacamole lab was used. Real Ghidra decompilation and indexing were not validated by these checks.

## v38: Compare workspace

`node tests/compare-workspace.cjs` verifies a fresh browser opens Compare without a setup modal, its metrics start within the first viewport, filters and evidence open on demand, and the native reference picker and searchable combobox stay in sync. The suite checks keyboard selection and dismissal, pointer selection, manual setup, cross-workspace navigation, and no horizontal overflow. Set `MT_TEST_WIDTH` to 1280, 830, or 390 to cover the three layouts. Web layout checks use Chromium and do not require a CAPE or Ghidra installation.

## v37: CAPE screenshot gallery and Live VM

- `node --test tests/sandbox-artifacts.cjs` checks ZIP ordering, raster filtering, rejected entries, and size limits.
- `node tests/sandbox-session.cjs` drives Chromium against the real MalTrace server and a controlled CAPE server with test PNG artifacts and a test console. It checks the interactive request, per-task console URL, embedded keyboard input, automatic console close, gallery pagination and zoom, report hash verification, empty galleries, and task-scoped access. Set `MT_TEST_WIDTH` to 1280, 830 or 390 for the three viewport runs.
- A real CAPE/Guacamole/KVM lab was not available for these tests. Browser-level input is verified against a fixture, not against a Windows VM. Before testing with other files, verify the console and screenshot route for the same benign task on your actual CAPE installation.

## v36: Automatic Code Compare

Run `node --test tests/auto-compare-core.cjs` to check ranking controls, one-to-one matching, and unsupported/limited cases. The Chromium suite `node tests/auto-compare-browser.cjs` uses the real local server with a controlled Ghidra launcher on Linux or Windows. It checks synthetic ranking and visible assembly, the index HTTP endpoint, selection and validation of PE inputs, report SHA-256 matching, an explicit ATT&CK function citation, and no external requests. Set `MT_TEST_WIDTH` to 1280, 830, or 390 and `CHROME_PATH` to a compatible browser if needed.

The browser suite substitutes the Ghidra launcher; it does not verify Java script compilation or end-to-end indexing with a live Ghidra installation. For that, use the real launcher from Setup Guide and two known benign Windows programs.

## v35.1: regression checks

The new suite, `tests/compare-regressions.cjs`, covers eight failures reproduced on v35: a blank public-pair view after import; an open MITRE reference lost when adding evidence; an exact weighted match displayed as >99%; CAPE reports with process or timeline context refused at import; equal timestamps putting call 10 before call 2; repeated imports duplicating evidence; the 200-report limit counting demos; and outdated pseudocode remaining visible after an RVA change. The last test also checks delayed replies. CAPE inputs are synthetic. The Ghidra UI test supplies controlled HTTP replies; it does not execute Ghidra, a VM, or an executable.

To reproduce the regression suite, install Playwright and Chromium for development and run `node --test tests/compare-regressions.cjs`. Set `MT_TEST_WIDTH` to 1280, 830, or 390 to vary the viewport, `CHROME_PATH` for a custom Chromium executable and `MT_TEST_PORT` to change the loopback test port. The regular application still requires no npm install.

## v35: explaining a match and recording CVSS

`tests/compare-insights.cjs` starts the actual Node server and exercises the app in a fresh Chromium browser. The release check uses three viewport widths: 1280, 830 and 390 pixels. The test imports the bundled walkthrough; verifies the 42% → 63% local change, ties in count mode, static and dynamic proof, the Next check, all-profile ranking and MITRE ID deduplication; switches CVSS versions; saves a zero score; checks missing ratings, export and reload; and rejects a conflicting rating, an out-of-range score and a mismatched vector. It checks for uncaught page errors and blocks external network requests. The five earlier browser suites are also included.

To reproduce, use Playwright with Chromium installed and run `node tests/compare-insights.cjs` three times, setting `MT_TEST_WIDTH` to 1280, 830 and 390. Set `CHROME_PATH` if using an external Chromium binary. The application itself has no npm dependency. The new tests use synthetic JSON and a bundled catalog. They do not execute a specimen, contact CAPE or run a live Ghidra installation.

## v34: Encyclopedia interactive graph

The Encyclopedia and Analyze suites cover the shared graph renderer. The
Encyclopedia suite checks Fit, reset, mouse drag and wheel zoom, node details,
source links, domain filtering, mobile layout and matching graph and text
technique nodes in all 50 catalog profiles. The Analyze suite checks the
existing process graph controls and node selection.

## v33: Encyclopedia documented behavior tree

The Encyclopedia browser suite checks that the tree contains the same
technique mappings as the existing tables across all 50 ATT&CK profiles.
It also checks default visibility, expand/collapse, the ICS filter, source
links, the Mirai article topics, navigation, and mobile viewport width.

## v32: Ranked public profile bookmarks

The Chromium public-bookmarks suite checks all 50 picker scores and descending
order, 0%, partial, 100% and unscored cases, deduplication across static and
dynamic evidence, evidence and source links, bookmark creation, reopening,
removal, persistence across refresh, Encyclopedia navigation and mobile width.
Network requests to external services are blocked during the test.
## v31: 50 public Encyclopedia reports

The Chromium Encyclopedia suite opens and checks all 50 reports, verifies the
exact membership of their Enterprise technique lists against Compare, and tests
WannaCry's ICS rows, technique search, Lazarus group link, catalog alias and ID
search, direct links, mobile width and navigation to Compare and back. It blocks
external requests during testing. The public and local Compare suites verify
the 50-profile picker and regression coverage for existing reports and demos.
The generator produces byte-identical output from the pinned version 20.1 STIX
bundles. No live malware, CAPE or Ghidra execution was needed for these checks.

## Earlier releases

The new public Compare end-to-end suite passed three consecutive Chromium runs.
It covers the 20-profile picker, shared and one-sided technique counts, a
zero-overlap pair, official profile and technique links, keeping the selected
report when switching modes, importing a capa-tagged technique and applying the
evidence filter, Encyclopedia navigation, and mobile layout. The test blocks
external requests and confirms none are needed to compare. The existing
Compare and Encyclopedia suites also passed. Live CAPE and Ghidra runs were
outside these tests.


Eleven Chromium checks passed for v14, including navigation into Compare from an analysis result and directly from the main menu, animated blue background, library import/export, desktop and mobile layouts, and reduced motion.

The v13 Chromium checks cover ring motion in both modes, pausing the rings, and disabling ring motion with reduced motion.

The v12 Chromium checks cover animated background movement, intermediate opacity in both directions when switching rooms, and instant switching with reduced motion.

The v11 browser checks verify that the bundled icons resolve locally, survive label updates, and preserve explicit button labels.

The v10 Chromium checks cover both aura modes, retaining the loaded PE when switching modes, browser back and reload, pausing motion, reduced motion, and viewport widths from 360 to 1366 pixels. The demo, import, compare, export, static inspection, and objdump browser regression checks also passed. CAPE and Ghidra backends are unchanged; their integration entries below describe the v9 baseline.

The dashboard was tested in Chromium 158 on Linux, with Node.js 24.22.3. Browser tests used a benign Windows PE and synthetic reports. MalTrace did not execute the PE.

| Flow | Coverage |
| --- | --- |
| Startup and demo | Dashboard with CAPE and Ghidra unconfigured; demo report, controls and simulated evidence |
| Comparison | Built-in profile selection and matching source details, saved reports, evidence filter and ranking method |
| Library | MalTrace, capa and CAPE JSON import; merge by SHA-256; malformed JSON message; export; reload persistence; warning when saved data cannot be read |
| Static inspection | PE metadata and imports, offset navigation and hex paging, string filtering, text listing paging/filtering |
| Assembly | Native GNU objdump 2.44 on Linux; decode a benign x64 PE, filter instructions, carry RVA into Decompile |
| Decompile | Live Ghidra 12.0.4 with Temurin JDK 21 on Linux; assembly and C-like pseudocode for the entry function of a benign x64 PE |
| Layout | 1440px and 390px Chromium viewports; mobile navigation and overflow; keyboard skip link |
| CAPE client | Local mock API; benign file submission, report polling, rendering and download, saving, comparison, and rejection of a mismatched SHA-256 |
| Live Windows CAPE lab | Pending; the mock does not launch a Windows guest |
| Windows launcher paths | Pending on a Windows installation |

## Try it on Windows

1. Stop the old server, extract v26 to a new folder, then run `node server.mjs` in that folder.
2. Use the same address as before, <http://127.0.0.1:8765/>. Select **Explore the demo → Compare with built-in profiles → WannaCry** to see evidence for a shared technique in the simulated report.
3. Select **Expert Workbench → Open executable** and use a benign EXE. Check **PE layout**, **Hex view**, and **Strings**. With GNU objdump set up, open **Assembly**.
4. With Ghidra and its matching JDK configured, open **Decompile** and select **Decompile function**. Expect assembly and C-like pseudocode. If this fails, record the engine status, the exact error text, and the Ghidra and JDK versions.
5. After configuring a CAPE lab, submit a benign Windows program you control to verify one full sandbox round trip. **Configured** means MalTrace has settings; it does not establish that the lab has successfully run a sample.

The v16 Chromium regression suite passed, as did the simulated CAPE API flow: submit a benign test file, receive synthetic evidence, open a summary evidence link, verify sorted call timestamps, verify the source field and reported result, download and save the report, compare it, and reject a mismatched sample hash. No live CAPE run was performed for v16.

The v17 Chromium suite passed, including opening a demo process branch, following a run-level observation to the original JSON field, leaving malformed or missing parent links unresolved, and checking the Connections layout at mobile width. No live CAPE test was run for v17.

The v18 Chromium suite passed, including navigating from Expert evidence to its original value, accessing fields without a dedicated view, filtering and paging an array, and rendering HTML-like evidence as inert text. No live CAPE test was run for v18.

The v19 Chromium tests verify that the embedded complex demo matches the shipped JSON, shows 26 processes, exposes capped evidence and timeline counts, opens extra raw fields, and can enter Compare. No executable was run for Aurora Case.

The v20 Chromium suite verified the Aurora graph (26 nodes, 25 recorded links), click-to-evidence navigation, the alternate process list, and that the graph scrolls within the page at mobile widths. No live CAPE test was run for v20.

The v21 Chromium regression suite passed all 16 checks. The onboarding check covered the fresh browser launch, Back and Next, download links, finishing and skipping, reopening from Setup Guide, Escape, and fit at 390px. A simulated browser speech engine verified that narration only starts on request, selects Indonesian when available, and stops when switching steps. This did not test audio playback, Windows setup, or a live CAPE lab.

The v22 browser fixture uses synthetic CAPE-shaped JSON. It checks default Overview, Detailed, matching evidence and score explanation, network-only import, DNS/packet/failure/success distinctions, missing telemetry, a clickable original field path with a bounded excerpt, the persisted analyst severity and triage filter, public profile coverage, the three-case demo, and mobile overflow. No live CAPE execution or real network impact was tested.

To run the bundled v22 check, provide Playwright and Chromium, then run `node tests/compare.cjs` from the project directory. Set `CHROME_PATH` if using a custom Chromium binary.

The full v21 Chromium regression suite also passed all 16 checks against v22.

V23: verified the Assembly controller against a live local GNU objdump server using a benign x64 PE. The test covered normal .text decoding, rejection of .rdata by default, opt-in previews of .rdata and .idata, file offset mapping, the absence of a Decompile handoff for data, and rejection of an unmapped RVA. Browser end-to-end and Windows runs were not performed for v23.

### v24: Ghidra and the original complex EXE

Linux, Ghidra 12.1.3, and Temurin JDK 21. Analysis was static; the Windows binaries were not executed.

- Baseline v23: the original complex EXE returned the generic launcher error at both entry RVA `0x74640` and application RVA `0x110080`. The small fixture still returned the entry function.
- Direct headless import with the old 35-second analysis budget: the complex EXE produced 1,381,846 bytes of combined diagnostics and hit that analysis timeout, but the post-script recovered the startup function. The previous 512 KiB output buffer could stop this run before the result was returned.
- v24, real local API: the original complex EXE returned assembly and pseudocode at `0x74640` (`_rt0_amd64_windows`, 62.4 seconds) and `0x110080` (`main.main`, 63.9 seconds). The small fixture still returned its entry at `0x1000` (8.0 seconds).
- Simulated launcher and script responses verified a clear missing-JDK message, a flagged partial result, and a timeout without a result. Server and browser scripts passed Node syntax checks. The v24 Windows launcher was not tested in this environment.

### v25: Compare changes

The new Compare browser suite passed three independent runs. Each run used a
fresh Chromium browser and local server, synthetic CAPE-style input and demo
data, plus actual Ghidra 12.1.3 and Temurin JDK 21 analysis of RVAs 0x1020 and
0x1040 from the benign small fixture. The Windows EXE was not executed.
The suites also checked page overflow at 390, 768, and 1280 CSS pixels.

Each run verified:
- conflicting connection outcomes even without timestamps; missing telemetry versus not observed in the available slice; and evidence links;
- ordered process/file/socket API alignment, the different outcome, and the Static only filter;
- separate finding and behavior coverage, ranking, report import, review persistence and public profiles;
- aligned assembly, preserved constants, a highlighted 4 → 5 pseudocode change, clickable Ghidra line mappings, and invalid RVA rejection.

The prior 16-check Chromium suite also passed once against v25. Neither CAPE
live execution nor the Windows Ghidra launcher was exercised in this environment.

To replay the browser suite, install Playwright and Chromium, configure the
Ghidra launcher, set MT_GHIDRA_TEST_EXE to the benign small fixture's path,
and run `node tests/compare.cjs`. Set CHROME_PATH if needed; set MT_TEST_WIDTH
to change the final viewport check. Without MT_GHIDRA_TEST_EXE, the live
two-function test is skipped and the built-in code demo is still checked.

The original complex Go fixture also passed a v25 live API check at RVA 0x110080: main.main returned with 21 pseudocode lines mapped to instruction addresses, in 62.56 seconds.


### v26: Malware Encyclopedia

The Chromium Encyclopedia suite opened all five articles and checked category
and alias searches, empty results and reset, references and article navigation,
keyboard focus, direct links and reload, browser history, unknown articles,
mobile overflow, and returning to Compare. It ran with CAPE and Ghidra
disabled and external requests blocked. To reproduce, run
`node tests/encyclopedia.cjs` with Playwright and Chromium available.

The existing 16-check Chromium suite passed after its navbar expectation was updated for Encyclopedia; the Compare browser suite also passed without live Ghidra.

### v27: Process graph pan and zoom

Chromium passed tests for mouse drag, wheel zoom anchored to the cursor,
keyboard pan, fit and reset, node click versus dragging from a node, and
page overflow at mobile width. The existing Aurora graph test also passed:
26 process nodes and 25 recorded edges, selecting the collector and opening
its original evidence. The test uses Fit before clicking an offscreen node.
To rerun the interaction checks, use `node tests/process-graph.cjs` with
Playwright and Chromium installed.

### v28: English product copy

The Encyclopedia Chromium suite passed for all five translated articles,
including English search labels, citation accessibility labels, navigation,
filters, and empty and missing-article states. The 16-check regression
suite passed, including the translated Setup Guide controls and progress
text. A simulated speech engine verified the English utterance and voice
selection; actual audio depends on the browser and installed voices.

### v29: Technique IDs and defensive response

The Chromium Compare suite passed. It checked a supported shared ATT&CK ID
and its official link, sample versus profile evidence, defensive guidance,
static filtering, no ATT&CK C2 label from socket traffic alone, and OWASP
notes that require evidence and survive reload only for the selected sample.
Existing comparison and triage flows also passed. Tests used synthetic reports;
live Ghidra was not needed for this change.
