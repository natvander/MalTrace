# Feature freeze (from V60)

V60 ends the major feature development phase. MalTrace's contribution is explainable, reproducible comparison of malware analysis evidence without LLMs; from here, work should make that contribution more correct, more trustworthy and better validated rather than larger.

## Approved priorities

1. **Bug fixes**, each with a reproducing test where practical.
2. **Security hardening** (see SECURITY_AUDIT_V60.md), within the local-first, loopback-only design.
3. **Performance optimization** of existing workflows, measured before and after.
4. **Dependency compatibility**: Node.js, browsers, Ghidra, JDK, objdump, CAPA, YARA/YARA-X, ATT&CK releases.
5. **Comparison methodology research**, run against the kept engine baselines (1.0.0 and 1.1.0). A scoring change needs a stated hypothesis, a benchmark against both baselines, an engine version bump and updated METHODOLOGY.md / BENCHMARK.md. See VALIDATION_ROADMAP.md.
6. **Evidence quality**: provenance, unavailable-evidence handling, source validation.
7. **Scientific validation**: datasets, independent evaluation, reproducibility.
8. **Usability improvements supported by user feedback** (notes from analyst sessions or reported problems), not speculative redesigns.
9. **Documentation**.

The freeze does not block fixing defects or improving a workflow that has been validated as useful.

## Postponed

- Desktop migration (see DESKTOP.md for the current packaging notes).
- Major architectural rewrites (for example splitting `index.html` or replacing the classic-script model).
- New unrelated workspaces or rooms.
- Additional performance modes.
- Decorative features and visual redesigns beyond consistency fixes.
- LLM integration of any kind.
- Feature expansion without a validation need.

## Rules for every change

- Keep existing working functionality; do not remove a feature without a documented reason.
- Keep everything offline and loopback-only; no new external requests.
- Never present synthetic, illustrative or inferred data as observed.
- Keep similarity, evidence coverage, confidence, severity and CVSS separate.
- Do not change comparison scoring without evaluation against the baselines.
- Record results honestly in AGENTS.md and VERIFICATION.md: passed, failed, skipped and unverified are different things.
