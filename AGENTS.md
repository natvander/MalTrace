# AGENTS.md

Shared progress board for every coding agent working on MalTrace (Claude Code, Codex, others). Agents do not share conversation context, so **this file is the shared memory**. Project guidance (commands, architecture, conventions) lives in `CLAUDE.md`; read it too.

The project is a git repository pushed to a private GitHub repo. Git history shows *what* changed; this file records *why*, what was tested, and what is left.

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
- **Hot files:** `index.html` (one ~330 KB file), `server.mjs` and `compare-ui.js` are edited by most features. Only one agent at a time should claim each of them. Use small, exact edits, never full rewrites.
- **Generated files:** `attack-catalog.js` and `attack-reports.js` come from `tools/build-attack-catalog.py`. Don't hand-edit them.
- **Release docs:** only the agent finishing a release updates `CHANGELOG.md` / `VERIFICATION.md`. Other agents record their results in the log below.

## Current state

- Release: **V41** on branch `claude-v41` (tag `v41`), built on `claude-v40`. See `CHANGELOG.md`, `ARCHITECTURE.md`, `METHODOLOGY.md`, `BENCHMARK.md`. Landing page: Compare. Not yet merged to `main`.
- Last full verification (V40, `VERIFICATION.md`): 18 suites passed at 1280, 830 and 390 px in headless Edge. No live CAPE, remote HTTPS or real Ghidra/CAPA run.
- Open roadmap items (`ROADMAP.md`):
  - Expert Workbench: Analyze Binary and a searchable Function Explorer; open assembly/pseudocode from a function row.
  - Compare: binary-derived static comparison using reusable indexes; evaluate automatic sequence alignment; validate severity rules on real CAPE reports.

## Active work

| Agent ID | Task | Files claimed | Ports | Status | Started |
|---|---|---|---|---|---|
| claude-v42-44 | MalTrace V42 evidence graph, V43 replay, V44 threat intelligence | sandbox-workspace.js, compare-explain.js, encyclopedia.js, index.html, server.mjs, new evidence-graph.js/replay.js/intel-workspace.js, tests/*, docs | 21200–21299 | in progress (branch `claude-v42`) | 2026-12-14 |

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
