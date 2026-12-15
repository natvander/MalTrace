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
- **Hot files:** `web/index.html` (one ~450 KB file), `server/server.mjs` and `web/compare-ui.js` are edited by most features. Only one agent at a time should claim each of them. Use small, exact edits, never full rewrites.
- **Generated files:** `web/attack-catalog.js` and `web/attack-reports.js` come from `tools/build-attack-catalog.py`, `web/benchmark-dataset.js` from `tools/build-benchmark-dataset.mjs`, and `fixtures/demo/` from `tools/build-demo-fixtures.mjs`. Don't hand-edit them.
- **Release docs:** only the agent finishing a release updates `docs/CHANGELOG.md` / `docs/VERIFICATION.md`. Other agents record their results in the log below.

## Current state

- Latest work: local branch `claude-v56-59` (V56–V60; code last changed in `9630cc5`). It contains `claude-compare-v53` → `claude-analysis-v54` → `claude-ui-v55`. Pushed to `origin/claude-v56-59` (2026-12-15); `main`/`origin/main` are still on `82213a1` and tags are not pushed. Local tags: `v56`–`v60` (older: `v41`–`v44`, `v50`, `v51-rc`, `v52-rc`). Merging into `main` and pushing wait for the user's OK.
- **MalTrace V60**: feature freeze in force (see Development priorities above and docs/FEATURE_FREEZE.md). Research question, objectives and status: docs/RESEARCH_FOUNDATION.md; components and third-party boundaries: docs/COMPARISON_METHODOLOGY.md; security: docs/SECURITY_AUDIT_V60.md; next evaluation phases: docs/VALIDATION_ROADMAP.md.
- Comparison engines: 1.1.0 (`compare()`) and the 1.0.0 baseline (`compareBaseline()`); fingerprints `d0228744` (synthetic-v41-1, both), `a77621d3` / `5233ab05` (drift, 1.1.0 / 1.0.0).
- Latest verification (V60, commit `edf1771`): node:test 69 passed + 1 skipped of 70 ×3; 44 browser suites at 1920/1440/1366/1280/830/390 → 264/264; critical suites 2 more times at 1280/830/390 → 78/78. See docs/VERIFICATION.md.
- `TESTCASE(TEMPORARY)/`: benign C sources and build script for Ghidra tests; built EXE/DLL stay local. Real Ghidra 12.1.3 is at `..\ghidra\ghidra_12.1.3_PUBLIC`, JDK 27, objdump in MSYS2 (`start-maltrace.bat --check`).
- A MalTrace server that is not part of any test listens on 127.0.0.1:21663 on this machine; avoid that port.
- Playwright on this machine: `NODE_PATH=C:/Users/evand/AppData/Local/Temp/opencode/node_modules`, `CHROME_PATH=C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe`. Portable YARA-X `yr.exe` 1.25.0 is under `%LOCALAPPDATA%\Temp\opencode\yara-x-1.25.0`.
- Open gaps carried from earlier releases: stripped binaries still match through unnamed runtime code (flagged, not excluded); no MSVC or real-world binaries tested; per-line code colors reach screen readers only through titles; fullscreen tested headless only; old `claude-*` branches are merged and can be deleted only with the user's OK.

## Active work

| Agent ID | Task | Files claimed | Ports | Status | Started |
|---|---|---|---|---|---|
| claude-v60-qa | Full benchmark + regression run, exploratory bug hunt, fixes with reproducing tests | tests/, docs/VERIFICATION.md, docs/CHANGELOG.md; web/ and server/ files only per bug found | 22000–22399 | paused (see Log) | 2026-12-15 |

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

### 2026-12-15 — claude-v60-qa — QA run and bug hunt (paused, not finished)
- Branch `claude-v60-qa` (from `claude-v56-59`), local only.
- Changed: unknown routes, `HEAD /` and wrong methods answered 503 "CAPE is not configured" when CAPE is unset; now 404, and only `/api/analyze` and `/api/analysis/*` report the missing CAPE (`server/server.mjs`, tightened `tests/security-v60.cjs`). QA scripts in `tools/qa/`: `run-browser.sh` (all Playwright suites at one width), `fuzz-server.mjs` (malformed API requests), `fuzz-import.cjs` (mutation fuzzing of `adapters()` + `compare()` in the page), `explore-hostile.cjs` (XSS payloads in v1/CAPE/intel imports, then clicks through every room).
- Tests: node:test 69 + 1 skipped of 70; benchmark fingerprints `d0228744` / `a77621d3` / `5233ab05` unchanged; `validate-library --check` 0 errors (34 warnings); 39 browser suites (38 Playwright + `demo-pe-tools` with real objdump) at 1280/830/390 → 117/117, before the 404 fix. After the fix: security-v60, server-hardening, reliability, local-services → 12/12. Server fuzzing: no 500, crash or hang. Hostile CAPE import in Compare and Dynamic: payloads shown as text, no script execution, no injected elements, no external request.
- Open findings to continue:
  1. `fuzz-import.cjs` (3,000 mutations): 1 crash kind, 8 times — `compare()` throws `TypeError: Cannot read properties of undefined (reading 'findings')` (`web/compare-engine.js:72`) on mutated `examples/compare-walkthrough.json`. **Not yet confirmed** as reachable from the UI; it may be the harness (it passes every accepted report to `compare()`). Reproduce, then fix with a test in `tests/compare-regressions.cjs` if real.
  2. The first hostile run had invalid maltrace/v1 payloads: `parseReports` rejects names over 100 characters, finding IDs outside `^[a-z0-9][a-z0-9._-]{0,79}$` and evidence over 800 characters, so the v1 report was never imported (Compare detail showed 0 payloads). `tools/qa/explore-hostile.cjs` is the corrected version; its 1280 run had not finished when the session paused. Rerun it at 1280/830/390.
- Not done yet: browser matrix after the 404 fix; the 3× repeat of critical suites; VERIFICATION/CHANGELOG entries; non-Chromium browsers; Ghidra (`MT_GHIDRA=1`).
- Next: finish findings 1–2, rerun the full matrix, then record results in docs/VERIFICATION.md.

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
