# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

MalTrace is a local, loopback-only dashboard for reviewing Windows malware analysis reports (CAPE sandbox JSON, MITRE ATT&CK public profiles, Ghidra/objdump static output). It has **no npm dependencies and no build step**: a single Node.js (≥ 22.2) server plus plain browser scripts. User-facing docs live in `README.md` and `docs/`: `docs/CONFIGURATION.md` (env vars, settings, report schema), `docs/VERIFICATION.md` (per-version test notes) and `docs/CHANGELOG.md`. `docs/ARCHITECTURE.md` describes modules, trust boundaries and the evidence model; read it before structural changes.

**V60 feature freeze:** new work is limited to the priorities in `docs/FEATURE_FREEZE.md` (also summarized in AGENTS.md). Research context: `docs/RESEARCH_FOUNDATION.md`, `docs/COMPARISON_METHODOLOGY.md`; security: `docs/SECURITY_AUDIT_V60.md`.

**Several agents work on this repo in parallel, each with its own context. Before you change anything, read `AGENTS.md`, claim your task there, work on your own git branch, and log your result there when done.**

## Layout

```
start-maltrace.bat  README.md  CLAUDE.md  AGENTS.md   # stay at the root
server/     server.mjs + server-only modules (local-services, remote-reports, sandbox-artifacts, yara)
web/        index.html and every browser script, served at /<name> (URLs have no web/ prefix); web/demo/ images
docs/       ARCHITECTURE, CONFIGURATION, DESKTOP, METHODOLOGY, BENCHMARK, DEMO, ROADMAP, VERIFICATION, CHANGELOG, licenses
ghidra/     Ghidra post-scripts      fixtures/  test and demo fixtures (served under /fixtures/...)
examples/   sample report JSON       demo-testing/  benign EXEs + manual test guide (Indonesian)
tests/      node:test and Playwright suites       tools/  generators and benchmark runners
```

`server/server.mjs` resolves files from `webRoot` (`web/`) and `appRoot` (project root, for `ghidra/` and `fixtures/`). Shared modules (`web/auto-match.mjs`, `web/compare-engine.js`, `web/demo-fixtures.js`) live in `web/` because the browser loads them; the server, tests and tools import them from there.

## Commands

```sh
node server/server.mjs              # serve http://127.0.0.1:8765/ (MALTRACE_PORT to change)
start-maltrace.bat                  # Windows launcher: checks Node, finds Ghidra/JDK/objdump, then runs server/server.mjs
start-maltrace.bat --check          # resolve tool paths only; does not start the server
```

Tests come in two kinds (Playwright is only a dev/test dependency; install it and Chromium separately — the app itself never needs `npm install`):

```sh
# node:test suites (no browser except compare-regressions)
node --test tests/local-services.cjs tests/server-hardening.cjs tests/compare-regressions.cjs tests/auto-compare-core.cjs tests/sandbox-artifacts.cjs tests/compare-engine.cjs tests/demo-fixtures.cjs tests/yara.cjs tests/reliability.cjs tests/compare-engine-v57.cjs tests/evidence-inspector-core.cjs tests/library-quality.cjs tests/security-v60.cjs
node tools/run-benchmark.mjs                     # engine 1.1.0 and the 1.0.0 baseline on both synthetic datasets (docs/BENCHMARK.md)
node tools/validate-library.mjs --check          # V59 source-quality checks of the bundled library (rewrite without --check)
node --test tests/auto-compare-core.cjs           # single suite

# Standalone Playwright scripts — run each one directly with node, not node --test
node tests/compare-workspace.cjs
```

Exploratory QA scripts (not part of the release suites) live in `tools/qa/`: `run-browser.sh <width> <portbase> <outdir>` runs every Playwright suite at one width, `fuzz-server.mjs` sends malformed API requests, `fuzz-import.cjs` mutation-fuzzes `adapters()` + `compare()` in the page, and `explore-hostile.cjs` imports XSS payloads and clicks through every room. They expect `NODE_PATH` to contain Playwright and `CHROME_PATH`. Hostile maltrace/v1 fixtures must still pass `parseReports` (name ≤ 100 characters, finding IDs `^[a-z0-9][a-z0-9._-]{0,79}$`, label ≤ 160, evidence ≤ 800, source `static|dynamic`), or the whole report is rejected and nothing is tested.

Browser test env vars: `MT_TEST_WIDTH` (release checks use 1280, 830 and 390; V59 also ran 1920, 1440 and 1366), `CHROME_PATH` (custom Chromium/Edge), `MT_TEST_PORT`. On a 16 GB machine run at most two widths in parallel: four at once exhausted memory and produced false failures (suites taking 1,000+ s). Each browser test spawns its own `server/server.mjs` on a test port with `MALTRACE_CAPE_URL`/`TOKEN` blanked, and often sets a temporary `MALTRACE_DATA_DIR`. Most tests block external network requests and fail on uncaught page errors. CAPE, remote servers and Ghidra are always mocks or fixtures (fake launcher `.bat`, loopback CAPE). `MALTRACE_REMOTE_LOOPBACK=1` allows loopback remote profiles for mocks.

To regenerate the ATT&CK data: `python tools/build-attack-catalog.py <enterprise-stix.json> <ics-stix.json>`. This rewrites `web/attack-catalog.js`, `web/attack-reports.js` and the on-demand `web/attack-library.js` (V47: 50 curated profiles from `tools/profile-editorial.txt` plus the best-documented ATT&CK malware up to `--total`, default 120). They are generated and very large. Do not hand-edit them. After regenerating, run `node tools/validate-library.mjs` (V59): it checks the new data and rewrites the generated `web/library-quality.js`. Official STIX bundles: https://github.com/mitre-attack/attack-stix-data.

## Architecture

**Server (`server/server.mjs`, ES modules).** A single `http.createServer` handler that routes with `req.method` and exact `req.url` comparisons (`/api/settings`, `/api/analyze`, `/api/decompile`, `/api/code-index`, `/api/disassembly`, `/api/remote/*`, `/api/queue`, `/api/cache`, …). Key points:
- Every static asset is read with `readFileSync` **at startup** and served from memory. After you edit a frontend file, restart the server. To add a new frontend file, put it in `web/`, register it in `server/server.mjs` (the `autoFiles` map or an explicit route) and add a `<script>` tag in `web/index.html`.
- Security hardening is part of the design: it binds only to `127.0.0.1` and checks the `Host` and `Sec-Fetch-Site` headers. CAPE must be a private IPv4 over verified HTTPS (HTTP is allowed only on loopback), and tokens stay in server memory. Responses never echo tokens. `tests/server-hardening.cjs` enforces this. Unknown routes answer 404; without CAPE only `/api/analyze` and `/api/analysis/*` answer 503 "CAPE is not configured" (`tests/security-v60.cjs`). The CSP sits in `web/index.html` as `script-src 'self' 'unsafe-inline'`, but the server never serves that: at startup it replaces `'unsafe-inline'` with the SHA-256 of each executable inline script (after CRLF → LF, as the HTML parser does) and refuses to start if the CSP string or the inline script is missing. Editing the inline script needs no manual hash; a new inline `<script>` is hashed automatically, while inline event handlers and `javascript:` URLs stay blocked. The server also rewrites `frame-src` only when CAPE embedding is enabled. `tests/security-v60.cjs` checks the hashes and `tests/workspace-audit.cjs` fails on any CSP violation.
- Ghidra integration copies `ghidra/MalTraceDecompile.java` / `MalTraceIndex.java` into a temp dir and runs `analyzeHeadless` as a post-script. A hash of those two files (`scriptIdentity`) is part of the cache key.

**Server helper modules** (in `server/`, except `auto-match.mjs` in `web/`):
- `local-services.mjs`: `AppError`, persistent settings (`MALTRACE_DATA_DIR`, default `~/.maltrace-v39`), dependency detection, hardware info, the bounded job queue (one job at a time, with a timeout), the result cache, and `runTool`/`safeCmdArg` for spawning external tools safely on Windows.
- `remote-reports.mjs`: read-only CAPE-compatible remote profiles (connection test, task view and report import).
- `sandbox-artifacts.mjs`: bounded ZIP parsing for CAPE screenshot archives.
- `auto-match.mjs`: function-index parsing and assembly-similarity ranking. It is shared by the server and the browser (`auto-compare.mjs` imports it).

**Frontend** (all in `web/`). Navigation (V54): Compare, Analysis, Encyclopedia, Investigations, Settings. Rooms (`body[data-room]`): `compare` (landing), `standard` (Analysis · Dynamic, including the investigation workspace of the former `sandbox` room), `expert` (Analysis · Static), `encyclopedia`, `history` (shown as Investigations), plus sub-pages `benchmark` and `intel`; `dynamic-analysis.js` holds the API timeline table, panel resizing and the recorded/live label; `syncRoom()` in `index.html` maps hashes to rooms. V40–V44 features live in separate classic scripts: `sandbox-workspace.js`, `replay.js` (Sandbox Replay tab), `evidence-graph.js` (Sandbox/Compare evidence graph), `compare-evidence.js`, `compare-explain.js`, `static-workbench.js`, `threat-intel.js`, `intel-workspace.js` (room `intel`), `benchmark-lab.js` (room `benchmark`), `yara-evidence.js` (V50 YARA matches from CAPE reports and local scans; separate Compare panel, never scored), `code-highlight.js` (V48 side-by-side Assembly/Decompiled C viewer, V50 default Assembly + C with evidence highlighting; V53: shared by the Where they match cards, function inspection and saved-index pairs), `code-index-library.js` (V45 saved Ghidra function indexes in IndexedDB, shared by Static Workbench, Automatic Code Compare and the Compare "Code similarity" panel), `demo-center.js` (room `demo`, fixtures from `demo-fixtures.js`; regenerate `fixtures/demo/` with `node tools/build-demo-fixtures.mjs`, see docs/DEMO.md). V53 Compare: `matchCard()`/`codeEvidenceSection()` in `compare-ui.js` build one evidence card per matched finding (report and profile comparisons) and one Code evidence section; function inspection (`#code-evidence`) is a closable inspector opened by **Inspect functions**. The comparison engine is `compare-engine.js` (loaded first; also `require`d by Node tests and `tools/run-benchmark.mjs`). Changing `compare()` scoring requires bumping `compareEngineVersion` and updating docs/METHODOLOGY.md and docs/BENCHMARK.md. V57: `compare()` is engine 1.1.0 (parent/sub-technique granularity pairs at half credit, `containment`, lazy `differences`); `compareBaseline()` is engine 1.0.0 and must stay unchanged, because every benchmark run compares against it. `comparisonConclusions()` produces the Match summary's supported / cannot-establish statements. `benchmark-dataset-drift.js` is generated with `benchmark-dataset.js`. V56 `virtual-table.js` (`vtWindow`) windows long tables (API timeline). V58 `evidence-inspector.js` (`evInspect`) is the unified evidence inspector; its associations are documented (the finding's own `references`) or labelled text matches, never inferred causes. V59 `library-quality.js` is generated by `tools/validate-library.mjs`. `benchmark-dataset.js` is generated by `tools/build-benchmark-dataset.mjs`; do not hand-edit it. The V46 glass design system is the last `<style id="glass-workspace">` block (surfaces derive from the room hue `--h`; blur only on top-level panels; former accordions are `section.flat-section` with `.section-title`). `index.html` is a ~350 KB monolith containing the CSS, the markup, a large inline script, and embedded demo data (`<script id="complex-demo-data">`). The other `.js`/`.mjs` UI files (`compare-ui.js`, `compare-insights.js`, `compare-workspace.js`, `encyclopedia.js`, `report-schema.js`, `settings-ui.mjs`, `remote-ui.mjs`, `sandbox-ui.mjs`, `auto-compare.mjs`) mostly load as **classic scripts that share globals**, for example `$ = id => document.getElementById(id)` defined in `index.html`. Script order in `index.html` therefore matters. The report library and preferences persist in `localStorage` under versioned keys such as `maltrace.compare.view.v1`. Compare is the landing page.

**Report format.** `report-schema.js` defines the unified export (`schema: "maltrace/v1"`, `schemaVersion: 2`, with sources `file-import | local-static | cape-lab | remote-server`). Legacy and raw CAPE JSON must keep importing; `docs/CONFIGURATION.md` documents the fields. Missing telemetry stays "unavailable" and must not be treated as evidence of absence. `compare-insights.js` explains the scorer, and analyst ratings (CVSS) are never fed back into scoring.

## Conventions

- The code is dense, minified-style JS (short names, few line breaks). Match the surrounding style rather than reformatting.
- Each release adds a section to `docs/VERIFICATION.md` and `docs/CHANGELOG.md` and usually a regression test in `tests/`. Bug fixes typically come with a reproducing test (see `tests/compare-regressions.cjs`).
- Relationship rule (V42): graph edges come only from report data (reported parent PIDs, named actors, documented screenshot PIDs); anything else is placed under its category, and text-match links are labeled inferred. Indicators are displayed defanged and never fetched (V44).
- Evidence integrity rules: never present synthetic or illustrative data as observed, show "Evidence unavailable" instead of guessing, keep similarity / evidence coverage / confidence / severity / CVSS separate, and never send files or hashes to third parties automatically.
- Keep everything offline: no CDN assets and no external requests (browser tests assert this).
