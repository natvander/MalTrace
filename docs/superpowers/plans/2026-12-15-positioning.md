# MalTrace positioning Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Write `docs/POSITIONING.md` and narrow the target user in README, RESEARCH_FOUNDATION.md and CLAUDE.md to analysts deciding true or false positive.

**Architecture:** Documentation only. One new document holds the framing; existing documents get small edits that point to it. No code, UI or scoring change.

**Tech Stack:** Markdown.

**Spec:** `docs/superpowers/specs/2026-12-15-positioning-design.md`

## Global Constraints

- English.
- No claim that MalTrace detects, classifies, gives a verdict or attributes families.
- Known-normal software references are described as planned, not built.
- No unsourced statistics about SOC practice.
- Target users: SOC analysts and incident responders only; newcomers, students and researchers are not target users.
- The current research question stays in RESEARCH_FOUNDATION.md; the new one is a proposal.
- AGENTS.md protocol: claim before editing, log when done; commit locally, do not push.

## Review Focus

- A reader skimming only README's first paragraph should still learn the audience and the decision (check: first paragraph names both).
- Facts in POSITIONING.md must match the repo (120 ATT&CK profiles, offline/loopback, synthetic-only benchmarks, no analyst study): check against README and RESEARCH_FOUNDATION.md.
- Relative links must resolve from `docs/` and from the root (check every link target exists).
- No existing sentence elsewhere may still name students/instructors/researchers as target users (grep).
- Words that imply a verdict ("detects", "classifies", "determines whether") must not describe MalTrace (grep POSITIONING.md).

---

### Task 1: Claim the task

**Files:** Modify: `AGENTS.md` (Active work table)

- [ ] **Step 1:** Add row `claude-positioning | Write docs/POSITIONING.md and narrow the target user (docs only) | docs/POSITIONING.md, README.md, docs/RESEARCH_FOUNDATION.md, CLAUDE.md | none | in progress | 2026-12-15`.
- [ ] **Step 2:** Commit `AGENTS.md` alone.

### Task 2: Write docs/POSITIONING.md

**Files:** Create: `docs/POSITIONING.md`

- [ ] **Step 1:** Write the sections named in the spec (*Who it is for*, *The decision it supports*, *Why it matters*, *What MalTrace does not do*, *What exists and what is planned*, *Proposed research question*), readable in about five minutes. Use the spec's draft research question verbatim.
- [ ] **Step 2: Verify:** `grep -niE "detects|classif|verdict|determines whether" docs/POSITIONING.md`. Every hit must be a negation ("does not ...") or about other tools. Check every relative link target exists.
- [ ] **Step 3:** Commit.

### Task 3: Point the existing documents to it

**Files:** Modify: `README.md` (opening paragraph, V60 section), `docs/RESEARCH_FOUNDATION.md` (*Research question*, *Target users*), `CLAUDE.md` (docs list line 9)

- [ ] **Step 1:** README opening paragraph: name the audience and the decision, and link `docs/POSITIONING.md`. V60 section: add the link to the list of research documents.
- [ ] **Step 2:** RESEARCH_FOUNDATION.md *Target users*: SOC analysts and incident responders only, plus a link. Under *Research question*: one line saying a revised question is proposed in POSITIONING.md, pending supervisor approval.
- [ ] **Step 3:** CLAUDE.md line 9: add `docs/POSITIONING.md` (audience and decision).
- [ ] **Step 4: Verify:** `grep -rniE "students|instructors|researchers who" README.md docs/RESEARCH_FOUNDATION.md docs/POSITIONING.md`. No hit may name them as target users.
- [ ] **Step 5:** Remove the AGENTS.md row, add a Log entry (changed files, checks run, what is left: known-normal references, readability for analysts, supervisor approval of the research question). Commit all of Task 3 together.
