# MalTrace positioning: one audience, one decision (design)

Status: proposed, 2026-12-15. Documentation only.

## Intent and why

The thesis supervisor raised two problems: (1) MalTrace has no clear identity: it is unclear whether it is for newcomers or for people who already know what to look for; (2) there is no urgency: the product is good, but nothing says why someone *needs* it. The supervisor asked for a decisive choice of audience, not a 50/50 split, and wants to see the framing before any feature work.

Decision (made by the author in discussion): MalTrace is for **technically trained analysts**: SOC analysts triaging alerts and incident responders. The urgency comes from a decision they make every day: **is this alert on a Windows executable a true positive or a false positive?** Evidence for a true positive is behavior that matches known malware; evidence for a false positive is behavior that matches known, normal software.

## Goals

- One written audience and one problem, stated the same way everywhere a reader meets MalTrace's purpose.
- An urgency argument the supervisor can evaluate: who, which decision, what they use today, what MalTrace adds.
- Honest status: what exists today and what is only planned (references of known normal software do not exist yet).
- A proposed new research question, marked as a proposal for the supervisor to approve.

## Non-goals

- No code, UI or scoring changes. No benign reference library is built in this step.
- No release docs (CHANGELOG, VERIFICATION); no engine version change.
- Making MalTrace's information easier to read for analysts (the "most of it is hard to understand" problem) is a later, separate step.

## Anti-goals (a failure even if the text reads well)

- Claiming MalTrace detects, classifies or gives a verdict. It shows evidence; the analyst decides. Detection and family attribution stay out of scope.
- Presenting the planned known-normal references, or any unmeasured benefit, as existing or proven.
- Keeping a split audience: newcomers, students and researchers are not named as target users.
- Unsourced claims about SOC practice (statistics, alert volumes).

## Constraints

- English, like every document in the repo.
- Feature freeze (docs/FEATURE_FREEZE.md): documentation is an approved priority.
- Evidence integrity rules (CLAUDE.md) and the Scope and Limitations in docs/RESEARCH_FOUNDATION.md.

## Approaches

1. Rewrite README and RESEARCH_FOUNDATION.md in place. Everything consistent at once, but the research question changes before the supervisor agrees, and a revision means changing the core documents twice.
2. **(Chosen)** A new `docs/POSITIONING.md` holding the whole framing, with small edits elsewhere that narrow the target user and point to it. The supervisor reads one document; the research question changes only as a proposal until approved.
3. A one-page brief for the supervisor outside the repo. Fastest, but the framing is not recorded in the project, so other documents and agents keep the old identity.

## What gets written

**New `docs/POSITIONING.md`**, sections:
- *Who it is for*: SOC analysts and incident responders who already read sandbox and static analysis output. Not for newcomers learning malware analysis.
- *The decision it supports*: true or false positive for an alert on a Windows executable, with evidence the analyst can show when escalating or closing.
- *Why it matters*: the evidence for both sides of that decision; local and offline, so a confidential file never leaves the organization; every statement traceable to recorded evidence; deterministic and reproducible. Compared with what analysts use today (EDR verdicts, public sandboxes and multi-scanner services): MalTrace does not replace a verdict, it shows why.
- *What MalTrace does not do*: no detection, classification, verdict or family attribution.
- *What exists and what is planned*: existing: comparison against 120 ATT&CK malware profiles and the analyst's own reports, evidence inspector, Match summary, offline operation. Planned, not built: references of known normal software (the false-positive side), and clearer presentation for analysts. Unvalidated: no analyst study, synthetic benchmarks only.
- *Proposed research question* (for supervisor approval), draft: "How can a deterministic, evidence-driven comparison of a suspicious Windows executable's analysis report against known malware and known normal software help analysts decide whether an alert is a true or a false positive, while handling incomplete and inconsistent evidence?"

**Small edits:**
- `README.md`: the opening paragraph names the audience and the decision, and links to POSITIONING.md.
- `docs/RESEARCH_FOUNDATION.md`: *Target users* narrowed to SOC analysts and incident responders; a note under *Research question* that a revised question is proposed in POSITIONING.md. The current question stays until the supervisor approves.
- `CLAUDE.md`: add POSITIONING.md to the list of docs.
- `AGENTS.md`: claim and log entry.

## Left to the builder

Wording, section order and length (aim: readable in five minutes); whether a short "a day in triage" example helps.
