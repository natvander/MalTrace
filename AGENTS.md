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

- Latest work: branch `Maltrace-v60` (V56–V60 plus the V60 QA run), pushed to `origin/Maltrace-v60` (2026-12-15). `main`/`origin/main` are still on `82213a1`; merging into `main` waits for the user's OK. Local tags `v56`–`v60` are not pushed (older: `v41`–`v44`, `v50`, `v51-rc`, `v52-rc`). Branch cleanup (2026-12-15): every merged branch was deleted locally and on GitHub, which now has only `main` and `Maltrace-v60`. Kept, unmerged and not logged here: `opencode-compare-workbench` (3 commits: automatic JSON import, paired YARA, Windows bundle; contains `opencode-yara-setup`) and `opencode-import-notes` (1 docs commit); the worktree `%TEMP%\opencode\maltrace-v51-qa` has an uncommitted `web/benchmark-dataset.js`.
- **MalTrace V60**: feature freeze in force (see Development priorities above and docs/FEATURE_FREEZE.md). Research question, objectives and status: docs/RESEARCH_FOUNDATION.md; components and third-party boundaries: docs/COMPARISON_METHODOLOGY.md; security: docs/SECURITY_AUDIT_V60.md; next evaluation phases: docs/VALIDATION_ROADMAP.md.
- Comparison engines: 1.1.0 (`compare()`) and the 1.0.0 baseline (`compareBaseline()`); fingerprints `d0228744` (synthetic-v41-1, both), `a77621d3` / `5233ab05` (drift, 1.1.0 / 1.0.0).
- Latest verification (V60, commit `edf1771`): node:test 69 passed + 1 skipped of 70 ×3; 44 browser suites at 1920/1440/1366/1280/830/390 → 264/264; critical suites 2 more times at 1280/830/390 → 78/78. See docs/VERIFICATION.md.
- `TESTCASE(TEMPORARY)/`: benign C sources and build script for Ghidra tests; built EXE/DLL stay local. Real Ghidra 12.1.3 is at `..\ghidra\ghidra_12.1.3_PUBLIC`, JDK 27, objdump in MSYS2 (`start-maltrace.bat --check`).
- A MalTrace server that is not part of any test listens on 127.0.0.1:21663 on this machine; avoid that port.
- Playwright on this machine: `NODE_PATH=C:/Users/evand/AppData/Local/Temp/opencode/node_modules`, `CHROME_PATH=C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe`. Portable YARA-X `yr.exe` 1.25.0 is under `%LOCALAPPDATA%\Temp\opencode\yara-x-1.25.0`.
- Open gaps carried from earlier releases: stripped binaries still match through unnamed runtime code (flagged, not excluded); no MSVC or real-world binaries tested; per-line code colors reach screen readers only through titles; fullscreen tested headless only.

## Active work

| Agent ID | Task | Files claimed | Ports | Status | Started |
|---|---|---|---|---|---|
| claude-v60-verify | Full fresh verification of every feature (all suites, real Ghidra/YARA-X/objdump) and a security review; fixes only with reproducing tests | tests/, docs/VERIFICATION.md, docs/CHANGELOG.md, docs/SECURITY_AUDIT_V60.md; web/ and server/ only per bug found | 22400–22799 | paused (see Log) | 2026-12-15 |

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

### 2026-12-15 — claude-v60-verify — full verification and security review (paused, not finished)
- Branch `claude-v60-verify` (from `Maltrace-v60`), local only, not pushed.
- Security finding fixed (`612836e`): the page CSP allowed `script-src 'unsafe-inline'`, so an HTML injection (none is known: the frontend has no HTML sinks) would have run script. `server/server.mjs` now hashes every executable inline script of `index.html` at startup and replaces `'unsafe-inline'` with the `'sha256-…'` values. The hash is taken after CRLF/CR → LF, as the HTML parser does; a fresh worktree here is checked out with CRLF (`core.autocrlf=true`), so hashing raw bytes would have blocked the whole app. Startup fails loudly if the CSP string or the inline script is missing. Tests: `security-v60.cjs` checks the served hashes; `workspace-audit.cjs` now fails on any CSP violation in every room and checks that an injected inline script is blocked. Red-green verified: both fail on the old server, pass on the new one (browser probe on a CRLF checkout: app runs, 0 violations, injected script blocked).
- Security review (source): no `innerHTML`/`eval`/`new Function`/inline handlers in `web/`; every `href` from report or feed data is filtered to `https://` at import (`ivUrl`, evidence inspector, compare-explain); external tool arguments (arch, hex address, RVA, sizes, Origin, content type) are validated; the Windows Ghidra launcher rejects CMD metacharacters. Not yet added to SECURITY_AUDIT_V60.md.
- Tests before the CSP fix (code `6da3595`): 39 browser suites at 1280/830/390/1920 → 156/156; real YARA-X 1.25.0 (`MT_REAL_YARA_X`) → `yara.cjs` 8/8, nothing skipped.
- Tests after the CSP fix: `validate-library --check` 0 errors; benchmark fingerprints unchanged. node:test 68 passed, 1 skipped, **1 failed** of 70: `server-hardening.cjs` "loopback CAPE is replayable and the fake analyzer gets only allowlisted environment" (ran in parallel with the 4-width browser matrix). Run alone once afterwards it did not fail; the root cause is **not investigated** yet (flaky under load, or related to the CSP change — check whether the test reads the page or the CSP).
- Browser matrix with the fix (4 widths in parallel) was **stopped by Claude Code because the machine ran critically low on memory**. Partial: 1280 15/17, 830 11/13, 390 11/13, 1920 11/13; failed `compare-regressions` (all four widths), `compare-workspace` (830, 1920), `demo-center` (1280). Those suites took 1,000–2,900 s each (normally well under the 900 s limit), so the machine was thrashing; the failures are **unverified**, not shown to be caused by the CSP change or to be independent of it. Rerun one width at a time (not four in parallel) before drawing any conclusion.
- Resolved (same day, code `612836e`, 5.4 GB RAM free, one suite at a time): every suite that had failed passed at the width where it failed, in normal time: `server-hardening` 3/3 (14 s), `compare-regressions` at 1280/830/390/1920 4/4 (23–24 s), `compare-workspace` at 1280/830/1920 3/3 (6–7 s), `demo-center` at 1280 (57 s). The failures came from memory exhaustion while four widths ran in parallel, not from the CSP change. Do not run four widths in parallel on this machine.
- Next: rerun node suites 3×; rerun the full browser matrix with the fix one width at a time (at most two in parallel); real Ghidra (`MT_GHIDRA=1 MALTRACE_GHIDRA_HEADLESS=..\ghidra\ghidra_12.1.3_PUBLIC\support\analyzeHeadless.bat node tests/demo-pe-tools.cjs`); then update SECURITY_AUDIT_V60.md (new finding F3), VERIFICATION.md and CHANGELOG.md. CLAUDE.md already describes the hashed CSP and the two-widths limit.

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
