# Feature freeze (V60, lifted 2026-12-15)

**Status: lifted.** The project author lifted the V60 feature freeze on 2026-12-15, after the target user and the decision MalTrace supports were settled in [POSITIONING.md](POSITIONING.md). New features are allowed again. The rules below that protect evidence integrity and research rigor were never part of the freeze itself and still apply to every change.

## Direction for new work

Prefer work that helps the user in POSITIONING.md: a SOC analyst or incident responder deciding, with evidence, whether an alert on a Windows executable is a true or a false positive. A feature aimed at another audience (newcomers, research-only use) should state why it belongs in MalTrace. Hiding or moving a feature out of the analyst's main path is allowed when the reason is written down (POSITIONING.md can be that reason); removing one still needs a documented reason.

## Still out of scope

- LLM integration of any kind ([RESEARCH_FOUNDATION.md](RESEARCH_FOUNDATION.md), Scope).
- Detection, classification, verdicts and malware family attribution (POSITIONING.md). MalTrace shows evidence; the analyst decides.

## Rules for every change

- Keep existing working functionality; do not remove a feature without a documented reason.
- Keep everything offline and loopback-only; no new external requests.
- Never present synthetic, illustrative or inferred data as observed.
- Keep similarity, evidence coverage, confidence, severity and CVSS separate.
- Comparison scoring changes need a stated hypothesis, a benchmark against both kept baselines (engine 1.0.0 `compareBaseline()` and engine 1.1.0 `compare()`), an engine version bump and updated METHODOLOGY.md, COMPARISON_METHODOLOGY.md and BENCHMARK.md. Never edit `compareBaseline()`.
- Bug fixes come with a reproducing test where practical; performance changes are measured before and after.
- Record results honestly in AGENTS.md and VERIFICATION.md: passed, failed, skipped and unverified are different things.

## History: the V60 freeze

From V60 until 2026-12-15, work was limited to bug fixes, security hardening, measured performance work, dependency compatibility, comparison methodology research, evidence quality, scientific validation, usability changes backed by user feedback, and documentation. Desktop migration, major rewrites, new unrelated workspaces, performance modes, decorative features, LLM integration and feature expansion without a validation need were postponed. Of those, only LLM integration remains out of scope; the others are decided case by case under the direction above.
