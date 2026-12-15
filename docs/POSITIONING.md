# Positioning: who MalTrace is for and why they need it

Status: proposed framing, 2026-12-15, for review with the thesis supervisor. It narrows the audience in [RESEARCH_FOUNDATION.md](RESEARCH_FOUNDATION.md) and proposes a revised research question (last section). Nothing here changes the software.

## Who it is for

**SOC analysts triaging alerts, and incident responders.** They already read sandbox reports and static analysis output, know what ATT&CK techniques and API calls are, and have to act on what they find.

MalTrace is **not** aimed at newcomers learning how malware works. It assumes the reader knows what the evidence means; its job is to put the right evidence in front of them and show where each piece came from.

## The decision it supports

An alert fires on a Windows executable: an EDR flags it, a user reports it, a mail gateway quarantines it. The analyst has to decide:

> **Is this alert a true positive or a false positive?**

and then escalate or close it with evidence that someone else can check.

Two kinds of evidence settle that decision:

- **For a true positive:** the file behaves like known malware.
- **For a false positive:** the file behaves like known, normal software (an installer, an updater, an admin tool) that legitimately does things that look suspicious, such as creating persistence, editing the registry or starting PowerShell.

MalTrace's role is to compare the file's analysis report against both kinds of reference and show the evidence for each side. **The analyst makes the decision; MalTrace does not.**

## Why it matters

What analysts commonly use today gives a verdict: an EDR detection, a score from a public sandbox, a count of antivirus engines on a multi-scanner service. A verdict says *what* a tool concluded, not *why*, and it is not evidence an analyst can defend when the verdict is wrong in either direction. MalTrace adds:

1. **Evidence for both sides of the decision.** Not only "how close is this to malware", but also "how close is this to software we know is normal". Behaviors shared with normal software are exactly what produce false positives.
2. **Traceable statements.** Every match links back to the recorded evidence and its source (sandbox, static tool, ATT&CK profile). The Match summary separates what the evidence supports from what it cannot establish, and missing telemetry is shown as unavailable, never as absence of behavior.
3. **Local and offline.** Files go only to the analyst's own CAPE lab on a private network; nothing is sent to third parties, so a confidential file does not leave the organization to be checked.
4. **Deterministic and reproducible.** The same reports always give the same result, and every engine version is kept, so a decision can be re-checked later and explained to a colleague or an auditor. No language model is involved.

### Example (illustrative, partly planned)

An EDR flags `setup_helper.exe` on a finance workstation. The analyst runs it in the team's CAPE lab and opens the report in MalTrace. Compare shows that its closest malware profile shares two techniques (registry Run key, scheduled task), while a known-normal updater the team analyzed earlier shares those two plus five more of the file's findings. Each shared item opens to the evidence recorded for it on both sides. The analyst closes the alert as a false positive and attaches the comparison. *The known-normal reference in this example is the planned part (see below); today the analyst would have to import that report and keep track of which references are normal software themselves.*

### Evidence from our own test (2026-12-15)

We built a benign test program, `TESTCASE(TEMPORARY)/src/tc-behavior.c`, that performs nine harmless actions sandboxes associate with ATT&CK techniques (a Run key value written and deleted two seconds later, `cmd.exe /c echo`, process and file listing, a registry read, a DNS query for the reserved name `maltrace-test.invalid`, and so on) and undoes each one. Its expected behavior is recorded by design in `TESTCASE(TEMPORARY)/groundtruth/`. We submitted the same file (SHA-256 `cc6b0031…27d82`) to two free public sandboxes:

- **Hybrid Analysis** (CrowdStrike Falcon Sandbox, Windows 10 64-bit): verdict **Malicious, threat score 71/100**; CrowdStrike's static machine-learning check "malicious_confidence_60%"; 1 of 27 antivirus engines. Eight of the nine designed behaviors appear among its indicators with an ATT&CK ID (the in-memory decoding does not; it reports T1027 from the program's own log text instead). About 26 further techniques were attributed, several plainly wrong for this file: Data Encrypted for Impact from a DLL name string, OS Credential Dumping from a token query, Windows Service from a registry key that Windows itself writes.
- **ANY.RUN** (Windows 10 64-bit, public task): verdict **Suspicious activity**, with the autorun change marked MALICIOUS. Its ATT&CK matrix lists four of the nine behaviors, plus User Execution for the manual launch; the DNS query and the dropped file appear only in its raw data, without a technique.

What this shows: for a file that is harmless by construction, a verdict or a score alone points the analyst the wrong way, and two sandboxes describe the same file very differently (one reports nearly everything plus a lot of noise, the other little but precisely). What lets an analyst close the alert as a false positive is the per-behavior evidence: the Run value was deleted again, the command only echoed text, the DNS name cannot resolve. Limits: one benign file, two free public sandboxes, first-layer exports read on 2026-12-16. This illustrates the problem; it does not measure how often it happens.

### Why MalTrace shows assembly

Assembly is not there for the analyst to read on every alert. It is the evidence behind any claim that two files share code, so that such a claim never has to be taken on trust.

1. **A code match must be checkable.** When MalTrace says a function in one file matches a function in another, the instructions themselves are the proof. Showing only a number would repeat the problem this document criticizes in verdicts.
2. **Assembly is what actually runs.** An executable comes without source code. Decompiled C (from Ghidra) is easier to read but is a reconstruction, so MalTrace shows the two side by side: C to understand, assembly to verify.
3. **It matters in both directions of the decision.** Behavior such as a Run key or a PowerShell launch is shared by malware and normal software; identical code is far more specific, so it can strengthen a true positive. In the other direction, many programs, normal software included, contain the same compiler runtime code; when a "match" is only that runtime code, the analyst can see it and avoid a false true positive ([RESEARCH_FOUNDATION.md](RESEARCH_FOUNDATION.md), Limitations).
4. **It remains when behavior does not.** If the sandbox run does not trigger the malicious behavior (for example, the sample detects the virtual machine and stays idle), static code evidence is still available.

Where it appears today: in Compare, code sits inside the collapsed "Where they match" cards, marked "Code excerpt"; the full viewer is in Analysis · Static. Code similarity is never part of the similarity score. Analysts triaging alerts rarely read assembly; incident responders and reverse engineers use it when an alert is escalated. Planned: a plain summary above the code evidence (for example, "3 functions identical; 2 of them compiler runtime code") so the analyst can judge a code match without reading the instructions.

## What MalTrace does not do

- It does not detect malware, classify files or give a verdict.
- It does not attribute a sample to a malware family or an author. Similarity to a profile is overlap in documented or observed behavior, nothing more.
- It does not replace the sandbox or the static tools; it reads their output.

## What exists and what is planned

| Area | Status |
|---|---|
| Comparing a report against 120 ATT&CK malware profiles (v20.1) and against the analyst's own imported reports | **Exists** |
| Evidence per match (Where they match cards, evidence inspector with provenance), Match summary with supported / cannot-establish statements | **Exists** |
| CAPE, Ghidra, objdump, CAPA and YARA/YARA-X input; local and loopback-only operation | **Exists** (CAPE and CAPA verified with mocks and fixtures only) |
| **Known-normal references**: a set of reports of normal software, marked as such, so the false-positive side is shown next to the true-positive side | **Planned, not built.** An analyst can import reports of normal software today, but MalTrace does not mark them as normal or show the two sides separately. |
| Presentation tuned for triage: the evidence an analyst needs for the decision first, the rest on demand | **Planned** |
| Evidence that this helps real analysts decide faster or more correctly | **Not yet measured.** No analyst study has been run; all benchmarks use synthetic data ([RESEARCH_FOUNDATION.md](RESEARCH_FOUNDATION.md), [VALIDATION_ROADMAP.md](VALIDATION_ROADMAP.md)). |

## Proposed research question

Current question (in RESEARCH_FOUNDATION.md, unchanged until approved):

> How can a deterministic, evidence-driven comparison engine help security analysts identify meaningful similarities between malware analysis reports while handling incomplete and inconsistent evidence?

Proposed:

> How can a deterministic, evidence-driven comparison of a suspicious Windows executable's analysis report against known malware and known normal software help analysts decide whether an alert is a true or a false positive, while handling incomplete and inconsistent evidence?

What changes: the question names the user's decision (true or false positive) and adds known normal software as a reference, which makes the false-positive side, and the false positive rate on benign software, part of what must be evaluated. Scope stays the same: comparison and explanation, not detection or attribution.
