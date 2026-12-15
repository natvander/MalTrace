# MalTrace

MalTrace is a local workspace for SOC analysts and incident responders who have to decide whether an alert on a Windows executable is a true or a false positive. It can use a CAPE lab sandbox to analyze the file, display observed behavior, and compare findings with public malware profiles or your own reports, showing the evidence behind every match; the analyst makes the decision. See [POSITIONING.md](docs/POSITIONING.md) for who it is for, what exists and what is planned.

## Start on Windows

1. Extract the ZIP and install Node.js 22.2 or newer so `node.exe` is on PATH. No npm install is needed.
2. Open the `MalTrace` folder and double-click `start-maltrace.bat`. Or open Command Prompt (CMD) and run `start-maltrace.bat` from that folder.
3. Keep the window open and visit the URL it prints, normally <http://127.0.0.1:8765/>. Press Ctrl+C in that window to stop the server.

Run `start-maltrace.bat --check` in CMD to verify Node.js and see which optional tool paths the launcher would use. It checks files and JDK release metadata without starting the server, contacting CAPE, or running Ghidra, Java, or objdump. A successful check does not prove that the optional tools can run. Ghidra and objdump are not required for demo and report import mode.

The launcher looks for Ghidra 12.1.3 in the adjacent `ghidra` folder, then checks older package layouts and `%USERPROFILE%\OneDrive\Documents\reverse eng\ghidra`. It detects a full JDK and checks Ghidra's supported Java version range when available. For objdump it checks PATH and the standard MSYS2 UCRT64 location. Trusted path overrides and persistent Settings are described in [Configuration](docs/CONFIGURATION.md). YARA scans (V50) use your own rule file and a YARA or YARA-X command-line tool found on PATH (`yr`, `yara64`, `yara`) or set in Settings; rules are never downloaded, and YARA matches are shown beside the similarity score without changing it. [Desktop readiness](docs/DESKTOP.md) lists requirements, where data is kept and what a settings backup includes.

In CMD, `set "NAME=value"` changes the current CMD session and is inherited by programs started from it. Run the launcher from that same window to use those settings; double-clicking from Explorer does not inherit a separate CMD window's `set` values. The launcher's own changes apply only inside the batch and to its child processes, not to the calling CMD or future windows. `setx` is not needed: it persists settings for future processes and does not update the current CMD session.

MalTrace opens directly in **Compare** with a built-in example. Use **Import JSON reports** to bring in your own report (MalTrace, CAPE or capa JSON; from V61 also a Hybrid Analysis overview saved as `.md` or an ANY.RUN `.html` report, see [CONFIGURATION.md](docs/CONFIGURATION.md)), or use **Reference library**, **Sample**, and **Compare with** to switch comparisons. **Search references** finds a reference by name or ID; you can pick it with a mouse or use the arrow keys, Enter, and Escape.

**Overview** keeps the scores and the reason for the match in view. Expand **Supporting evidence** or choose **Detailed** to see the deeper evidence. Filters and demos, Automatic Code Compare, **Inspect functions** and library tools open on demand. Every matched finding has one **Where they match** card with both sides' evidence and any code excerpt in the Assembly + C viewer. The library stays in this browser and is available from previous releases when you use the same browser profile and local address.

**Setup Guide** remains available from the header and no longer interrupts startup. Choose **Analysis → Open demo report** to see a simulated sandbox run, or switch Analysis to **Expert** for static inspection. The tools are installed separately.

## Folder layout

| Folder | Contents |
|---|---|
| (root) | `start-maltrace.bat` (start here), this README, `CLAUDE.md` and `AGENTS.md` (for coding agents) |
| `server/` | The local Node.js server (`server.mjs`) and its modules |
| `web/` | The dashboard page (`index.html`) and every browser script |
| `docs/` | Configuration, desktop readiness, architecture, methodology, benchmark, demo guide, roadmap, verification notes, changelog and licenses |
| `examples/` | Sample report JSON files to import |
| `demo-testing/` | Benign executables and a step-by-step manual test guide |
| `fixtures/` | Test and demo fixtures (benign PE files, synthetic reports, recordings) |
| `ghidra/` | Ghidra scripts used for decompiling and function indexing |
| `tests/`, `tools/` | Automated tests, and generators and benchmark runners |

## V47: Encyclopedia and ATT&CK reference library

- **120 malware profiles** from MITRE ATT&CK v20.1 (released 2026-11-05, the latest official Enterprise and ICS release when this was built): the 50 curated profiles plus the 70 best-documented ATT&CK malware families. Encyclopedia and Compare share this one catalog, so every profile is also a Compare reference.
- **Profile contents:**
  - every profile shows its category and where the category comes from (curated, derived from the ATT&CK description, or not stated);
  - when the ATT&CK description states it, the discovery sentence;
  - platforms, aliases, dated campaigns, the ATT&CK matrix, a technique table with published usage, detection strategies, mitigations, CVEs named in the ATT&CK text, and dated references;
  - an **Evidence availability** summary separates published, observed, illustrative and unavailable material.
  - Indicators of compromise and screenshots are not in ATT&CK, so they are shown as unavailable. Nothing is invented.
- **Navigation:**
  - select a technique in the matrix or the table to highlight it everywhere on the page and open it in the **Evidence inspector**;
  - in Compare, select a technique row or match card to highlight the same technique across the comparison;
  - Compare can filter references by malware category and platform, and the Encyclopedia list by platform.
- Long text (`web/attack-library.js`, about 0.8 MB) loads only when a profile is opened.

## Demo Center and fixtures

Open **Compare → Demo Center** (`#demo-center`) for guided demonstrations. They use:

- benign executables;
- synthetic reports, labeled as synthetic;
- a genuine recording of benign programs;
- inert intelligence (reserved `.example` domains, documentation IP ranges, fictitious `CVE-2099-*` IDs).

Nothing runs malware or contacts the network. **docs/DEMO.md** describes every fixture, its expected results, a presentation workflow and known limitations. `fixtures/pe/BUILD.md` explains how to rebuild the executables.

## V44: threat intelligence and IOC correlation

Open **Analysis → Threat intelligence workspace** (`#intel-workspace`).

- **Sources and lookup:** import authorized, read-only intelligence feeds as files, either a MalTrace feed (`maltrace/intel-feed-v1`, documented in CONFIGURATION.md) or a STIX 2.1 bundle. The SHA-256 lookup searches your reports and imported feeds offline. MalTrace never contacts a feed provider or a reputation service.
- **Indicators:** every hash, IP, domain, URL, file path and registry key recorded in your reports or listed in feeds, deduplicated, with its sources and times, defanged, and exportable as CSV or JSON.
- **Correlations:** confirmed matches across your reports are kept apart from documented associations with feeds.
- **ATT&CK explorer:** coverage of one or two reports by tactic, with guidance, evidence and references for each technique.
- **Vulnerabilities:** CVSS 3.1/4.0 scores and vectors, advisories and mitigations, kept separate from malware severity.
- Encyclopedia articles link related reports, feed indicators and the explorer.

## V43: investigation replay

Open a session in **Sandbox** and choose the **Replay** tab.

- **Play**, **Previous event**, **Next event**, the speed selector and the slider step through recorded, timestamped events: processes, API calls, network records and screenshots. Spacing between steps is not real time, and the replay is never a live session.
- The screenshot beside each event is either documented for that event or labeled as the nearest earlier capture by documented time. Use **Verify image hash** to compute the image's SHA-256.
- Bookmark events and write notes. Both are saved in this browser and included in **Export session evidence**.
- **Search and filter events** narrows the timeline by text, category or process. Activity without timestamps is listed under the timeline.

## V42: unified evidence graph

Open **Sandbox → Evidence graph** for a session, or **Compare → Supporting evidence → Show evidence graphs** for two reports.

- Nodes are processes, files, registry keys, network observations, ATT&CK techniques, capability findings, screenshots and references.
- Solid edges were observed by MalTrace, dashed edges are documented by the report, and dotted edges are inferred, for example from a text match. An item with no recorded relationship sits under its category, which is not a causal link. Process ancestry comes only from parent PIDs the report lists.
- Drag to pan and scroll to zoom (or use the arrow keys and +/−). **Fit**, **Fullscreen**, the minimap, search, category filters, severity highlighting and **Export SVG/JSON** are in the toolbar and its options. Large categories start collapsed and load 40 items at a time.
- Select a node to see its timestamp, source report, source field, excerpt and relationships.

## V41: explainable similarity and validation

- **Why this similarity result** sits under each comparison. It shows the overall score, a bar for each evidence category, the reasons that raise or lower the score, shared and one-sided findings, and the scoring methodology. Only static and imported behavioral findings are scored. ATT&CK, network, process and file metadata overlap are shown as context and never change the ranking. Similarity is not a probability or a family attribution, and it is separate from severity.
- **Supporting evidence** adds a side-by-side table with availability for each evidence type, and an **Evidence inspector**. Select a finding to see what each report records for it: the excerpt, its source and timestamp, and an evidence class (observed, documented, inferred, synthetic or unavailable). The inspector also lists matching process records and timed events, code addresses, documented screenshots and references. It never invents a missing excerpt. **Export comparison (JSON)** includes the methodology, versions, hashes, evidence and limitations.
- **Integrity:** every imported file records its SHA-256, file name, engine version and ATT&CK version. The original bytes are kept in this browser. **History → Download original** re-checks the hash before downloading.
- **Benchmark results** (link in the Compare header, `#benchmark`) runs the engine on a labeled synthetic dataset in your browser. It shows precision, recall, F1, false positive rate, Top-1/Top-5 retrieval, a confusion matrix, the score distribution, timing and reproducibility, and exports them as JSON or CSV. These are synthetic results, not real-world accuracy.
- Details: [METHODOLOGY.md](docs/METHODOLOGY.md) (how scores are computed) and [BENCHMARK.md](docs/BENCHMARK.md) (dataset, method and measured results).

## V60: feature freeze and research foundation

MalTrace is a deterministic, evidence-driven malware report analysis and comparison platform; its contribution is explainable, reproducible comparison of malware analysis evidence without LLMs. The V60 feature freeze was lifted on 2026-12-15 ([FEATURE_FREEZE.md](docs/FEATURE_FREEZE.md)); new work serves the analyst described in POSITIONING.md. Read [POSITIONING.md](docs/POSITIONING.md) for the target user and the decision MalTrace supports, [RESEARCH_FOUNDATION.md](docs/RESEARCH_FOUNDATION.md) for the research question and what is and is not established, [COMPARISON_METHODOLOGY.md](docs/COMPARISON_METHODOLOGY.md) for how comparison works and which parts are third-party, [SECURITY_AUDIT_V60.md](docs/SECURITY_AUDIT_V60.md) for the threat model and findings, and [VALIDATION_ROADMAP.md](docs/VALIDATION_ROADMAP.md) for the planned evaluation.

## V56–V59 at a glance

- **Compare** opens with a **Match summary**: shared findings, the differences that lower the score most, related ATT&CK techniques, defensive recommendations from the bundled ATT&CK data, and what the evidence supports or cannot establish. Engine **1.1.0** counts the same ATT&CK technique reported at parent and sub-technique level (T1059 vs T1059.001) as a half match; the 1.0.0 engine is kept as the benchmark baseline. **Overlap of smaller report** sits beside similarity. The ranking shows each reference's evidence coverage.
- **Evidence inspector:** select a finding (Match summary, Compare's Evidence inspector, or Findings in Dynamic analysis) to see its provenance, code excerpt, API calls, processes, network, files, registry, screenshots, ATT&CK reference and guidance in one panel, with links to the other workspaces and Add to case. Links are marked **Documented** (the finding's own source record) or **Text match**.
- **Long timelines** render as you scroll (10,000 events stay responsive). The process graph has **Find by name or PID** and **Fullscreen**.
- **Encyclopedia:** technique filter, **Related profiles**, **Sources and review** with the date and result of an automated source check (`node tools/validate-library.mjs`), and the potential impact of each technique's tactic.

## V54 at a glance

The navigation has four sections: **Compare** (the landing page), **Analysis**, **Encyclopedia** and **Investigations**. The header keeps **Global search**, **Cases**, the **Setup Guide** and the **Settings** gear (V55). Settings has four groups: **General**, **Analysis Setup** (tool paths and remote connections, with one **Check setup**), **Storage & Data** and **About & Diagnostics**; resource limits are automatic, with optional overrides under **Advanced limits**. File pickers accept drag-and-drop, and you can drop reports on Compare, a CAPE JSON report on Dynamic analysis and an executable on Static analysis.

- **Analysis** is one page with two tabs. **Dynamic** (green) combines the former Standard view and the Sandbox workspace; **Static** (red) is the former Expert Workbench.
- **Dynamic analysis** starts or opens a session (a live CAPE run, a demo, an imported CAPE report, a saved report or the benign recording) and investigates it in one workspace: a session overview with the file overview and hash-lookup links, a **Live session** or **Recorded session** label, the sandbox display and screenshots, the process tree, the evidence inspector, and sections for the **API timeline**, **Replay**, **Evidence graph**, **Network and indicators**, **Files and registry**, **Findings**, **Vulnerabilities**, **Compare** (related reports and malware family references) and the **Investigation summary** (with defensive recommendations). Drag the dividers between the process tree, display and inspector, or focus one and use the arrow keys (Home resets); widths are kept in this browser. The report of the latest run or demo follows the workspace.
- **API timeline** is a table (Timestamp, Process, PID, API call, Category, Result) with search, sorting by any column, category and result filters, a sticky header and category colors. Each row has a bookmark icon; select rows to **Bookmark selected** events into the active case. Every bookmark keeps its source field, report and provenance.
- **Threat intelligence** for a report lives in the section it belongs to (file reputation in the file overview, ATT&CK in Findings, observed indicators in Network and indicators, CVE and CVSS in Vulnerabilities, related malware in Compare, recommendations in the summary). The cross-report **Threat intelligence workspace** opens from Investigations.
- **Investigations** holds cases (Open cases, Build investigation report), the saved report list with **Open in Compare**, **Open in Analysis** and **Findings and intelligence**, and My library.

## V40 at a glance

V40 introduced the sections below; V54 regrouped them as described above.

The navigation had six sections: **Compare** (the landing page), **Analysis**, **Sandbox**, **Encyclopedia**, **History** and **Settings**. Every workspace is always available; a missing optional tool is reported where it is needed.

- **Analysis** has two presentations of the same evidence. **Standard** (green) summarizes reports and runs CAPE jobs. **Expert** (red, now **Static**) is the static workbench: PE layout, hashes, entropy, imports and exports, hex, strings, assembly, decompiled pseudocode, function navigation, CAPA capability findings and evidence bookmarks. The **Threat intelligence** panel below both presentations organizes bundled ATT&CK data, CVE/CVSS records supplied with a report, indicators observed in the report, and manual hash-lookup links. MalTrace never submits files or hashes on its own.
- **Sandbox** is the investigation workspace for a CAPE report: a large session display (screenshot frame player, fullscreen, or a recorded session video you open locally), a collapsible process tree and graph, an evidence inspector with the source JSON field, a severity assessment, and tabs for the timeline, connections, DNS and HTTP, files, registry, API events, screenshots and metadata. Open a session from **Analysis → Open in Sandbox workspace**, from **History**, or by importing CAPE JSON in Sandbox. **Open synthetic demo session** uses the invented Aurora Case data.
- **Screenshots** show their provenance (captured by CAPE, analyst-supplied file, or illustrative demo image), their capture time, process and timeline event only when the report documents them, and can be compared side by side, viewed fullscreen and included in session exports (metadata and SHA-256, not image bytes). Missing screenshots show **Evidence unavailable**.
- **Compare** keeps similarity, evidence coverage, comparison confidence and severity as separate measures, and adds file metadata, static vs. behavioral findings, missing evidence, process graph and side-by-side screenshot comparisons.
- **History** lists every report in this browser, 25 per page, with links to Compare, Sandbox and Threat intelligence. **My library** (export, print, triage queue) lives here.
- **Settings → Processing Location** replaces the V39 analysis mode selector. Lightweight mode and the Performance Mode switch were removed: animations pause automatically for background tabs, reduced-motion preferences and low available memory. A saved V39 Lightweight preference opens as Local; nothing is hidden.

## Settings (V39, updated for V40)

- Search **Settings** by topic. (Before V55) the six sections were **General**, **Processing Location**, **Dependencies**, **Performance**, **Remote Connections**, and **Cache and Storage**. The processing location is independent of the Standard and Expert presentations and never hides a workspace.
- **Hardware and performance** shows a recommended processing location (this computer or a remote server) without changing your selection. Tune the RAM, core, and disk thresholds here. **Resource monitor** samples system CPU and RAM and the volume holding temporary analysis files. It stops polling while Settings or the browser tab is hidden. Performance Mode reduces decorative motion and slows polling.
- **Dependencies** checks Ghidra, Java, CAPA, and GNU objdump and links to their official sites. Nothing is installed automatically. Save only trusted paths, using the tool configuration code printed in the MalTrace terminal; clear a path to resume detection. Saved paths take precedence over launch environment variables. CAPA reports can be imported without installing CAPA.
- **Analysis queue** shows phase, state, and cancellation for local Assembly, Decompile, and Code Index jobs. The default is one running job, with at most six active jobs and 60 MiB of submitted input across the queue. Resource checks and process-tree cleanup are best effort and do not replace OS isolation.
- **Analysis cache and history** stores completed local analysis outputs, not executable inputs or CAPE/imported reports. Cache hits require matching input, settings, tool identity and versions, and output schema. Partial results or unverified tool versions are not cached. The cache defaults to 64 MiB; clearing it does not affect the browser report library. Server settings and cache are stored under `~/.maltrace-v39` by default (`MALTRACE_DATA_DIR` overrides it).

## Import completed remote reports

In **Settings → Processing Location**, choose **Remote CAPE-compatible server**, then select **Import from a remote connection** in Compare. Add an authorized CAPE-compatible profile in **Remote Connections** and enter its read-only token and the configuration code from the MalTrace terminal. Select **Test connection**, then enter a completed CAPE task ID and choose **Retrieve report**. MalTrace uses only read-only requests, preserves the profile and task as provenance, and labels the sample SHA-256 as supplied by the server. It does not submit or run a sample in Remote mode. Profiles persist; tokens must be reentered after server restart. You can still import external JSON files without a connection.

## Export unified reports

Compare accepts legacy `maltrace/v1`, capa, and CAPE JSON. New exports keep the `maltrace/v1` envelope and add `schemaVersion: 2`, sample and analysis metadata, evidence classifications and references, ATT&CK mappings, and a MalTrace assessment. Select **My library → Print or save selected report as PDF** to open the browser print dialog. In **Expert Workbench**, **Save PE inspection report** creates a static report with the SHA-256 calculated locally. Runtime evidence remains unavailable for that report. See [Configuration](docs/CONFIGURATION.md) for schema and connection details and [CHANGELOG](docs/CHANGELOG.md) for the release summary.

## CAPE screenshot gallery and Live VM (v37)

### Try it without CAPE

On the **Analyze a Windows file** page, choose **Open demo report** and scroll to **VM Screenshots**. Click an image to enlarge it. The demo contains two illustrative images; no VM runs.

### Inspect captured screenshots from your lab

Connect the CAPE lab as described below. The CAPE Windows guest must capture desktop images, and the lab token must be authorized for **Task Screenshots** at `/apiv2/tasks/get/screenshot/<id>/` (CAPE config: `[taskscreenshot]`). Run a benign program you control, confirm its report succeeds in CAPE, and look for its screenshots in MalTrace. The app verifies the SHA-256 of the report before fetching screenshots for the same task ID. The original JSON report is still available if the gallery is empty or unavailable.

Images are retrieved from the CAPE API by the loopback server; the archive and API token are never sent to the browser. Up to 24 eligible numbered PNG or JPEG files are shown in groups of four. The app limits archive/image sizes and only reads those images in memory. Capture order follows the screenshot numbers. No precise event timestamp or process is inferred from them. The gallery is session-only and is separate from the JSON export.

### Enable the real CAPE console

On the separate lab host, first verify a benign interactive session directly in CAPE. CAPE's [interactive desktop guide](https://capev2.readthedocs.io/en/latest/usage/interactive_desktop.html) describes its KVM, VNC and Guacamole prerequisites. Use the lab's authenticated web UI and TLS on the trusted management network; keep the guest network isolated. Do not expose the VNC service directly to your network.

In the CMD window on the MalTrace laptop, configure your existing CAPE API URL and token first (see below), then opt in before launching v37:

```cmd
set "MALTRACE_CAPE_LIVE=1"
node server/server.mjs
```

Check **Enable interactive CAPE console for this run**, then select **Analyze an EXE**. When CAPE reports that the task is running, **Open CAPE console** takes you to the console page for that task on the same CAPE origin. If required, sign into CAPE with an account authorized to access the task. MalTrace makes an interactive request only when the box is checked. Routine analysis and the screenshot gallery do not require interactive mode.

If your lab administrator already permits the console to be framed by `http://127.0.0.1:8765` (or your configured local port), set `MALTRACE_CAPE_EMBED=1` as well before starting MalTrace. **Show in MalTrace** opens CAPE's own console inside an isolated iframe. Actual VM display, input, and session authorization remain with CAPE and Guacamole. If sign-in, browser cookie rules or CAPE frame headers block embedding, use **Open CAPE console** in a separate tab. MalTrace does not change the lab's web security headers or create its own VNC bridge. The embedded view closes when MalTrace receives a status other than running.

## Automatic Code Compare (v36)

1. Start `node server/server.mjs`, open the local URL, and select **Compare → Automatic Code Compare → Open automatic compare demo**. The synthetic reference with similar code ranks first. The runtime-only reference is unscored, and the unrelated reference scores 0%.
2. For real input, configure Ghidra via Setup Guide, then choose up to eight **Reference executables** and one **Sample executable**. Use known benign PE files for the first test. Indexes live in the current tab. Once references are indexed, selecting another sample automatically shows the ranked results and strongest matching assembly. Each file is sent to the loopback server for one static pass; files are not executed. The first index may take several minutes.
3. Import a CAPA, CAPE or MalTrace JSON report containing the sample's exact SHA-256 to attach documented ATT&CK evidence. If a static finding explicitly cites an indexed function entry (for example, append ` · Function RVA: 0x1840` to a MalTrace finding's evidence), the panel shows the indexed function. Otherwise the evidence is shown at report level. Public ATT&CK profiles do not supply reference assembly.

The code rank uses multiset overlap of consecutive triples of normalized assembly instructions. It ignores selected same-width register names and direct call/jump targets and retains other immediate values. Function pairs must clear a 30% triple-overlap threshold; the strongest remaining pair is selected first and each function is used at most once. The displayed score is the sum of pair overlap scores divided by the larger eligible function count. The preview aligns the first 40 instructions per side and can show less than the scoring window. The calculation covers only the same architecture, x86 or x64, up to 72 recognized executable functions and 96 instructions per function. Short functions (under six instructions), truncated functions, recognized thunk entries and a short list of named runtime routines are excluded. Unrecognized shared libraries can still influence the score. Treat results as leads, not a probability of family membership. Report similarity and severity remain separate.

## What changed in v35.1

A JSON import now keeps a valid comparison open, including two public profiles and a selected MITRE reference. Local reports with identical **comparable** findings show exactly 100% weighted similarity. Missing sources still affect coverage; identical comparable findings do not establish a family identification.

CAPE reports containing only process records or timestamped API calls are accepted as context. Without findings to compare, their similarity stays **Not comparable**. Call indices at equal timestamps follow their numeric source order; the display order does not establish causation. Reimporting overlapping evidence lines for one sample hash no longer appends duplicates. The 200-report limit excludes built-in demos.

In Analysis → Static, editing the selected RVA clears the old pseudocode. A reply for an earlier selection cannot replace the current result. This fixes display state; the Ghidra launcher and its analysis timeout are unchanged.

To upgrade, stop the v35 server, start this folder's server and reload the same local address in the same browser profile. Both versions use the same saved-report format and storage key. You can make a backup first using **Compare → My library → Export library**.

## Try the v35 Compare walkthrough

Open **Compare → Import JSON reports** and select `examples/compare-walkthrough.json` from this ZIP. It contains three synthetic reports; no executable, Ghidra or CAPE is needed. In **Comparison setup**, select **Case 35 (synthetic)** as the sample and **File-change reference (synthetic)** as the reference. Choose **Weighted similarity** and **Static + dynamic**.

- **Why this match?** shows the findings behind the score. Expand a finding to see its contribution and the source on each side. In this fixture, file discovery is reported statically; the file-change technique is tagged in dynamic evidence. **Next check** explains what evidence would be needed before calling this harmful impact.
- **Ranking with dynamic evidence** compares the same reference across two evidence filters. With only the three walkthrough reports in your personal collection, File-change moves from **#2 (42%)** on static findings to **#1 (63%)** when dynamic findings are included. Other reports in your library can affect the weights and positions. Tied references share a rank; missing comparable evidence has no rank.
- Switch **Reference library** to **Report vs. public profile · MITRE ATT&CK**, then pick **WannaCry**. The ranking uses all bundled profiles even when only one is bookmarked. Seeing the same technique in two evidence types gives two sources to inspect, but it still counts only once. Catalog frequency is context and does not affect this score.
- **Vulnerability context** lets you select **CVSS 3.1** or **4.0**. In the walkthrough the fictional CVE shows **7.5** and **8.7** respectively. Switching versions changes neither similarity nor malware severity. In Detailed view, open **Record a published rating** to add a sourced CVE rating to a saved sample. **Export library** retains those entries.

### Optional vulnerability data in MalTrace JSON

`maltrace/v1` files can include an optional `vulnerabilities` array. An entry consists of a CVE ID and one or both version-specific ratings. For example (fictional ID and scores):

```json
{"id":"CVE-2099-35001","ratings":{"3.1":{"score":7.5,"source":"Synthetic classroom example"},"4.0":{"score":8.7,"source":"Synthetic classroom example"}}}
```

A rating must have a numeric score from 0.0 to 10.0 with at most one decimal and a nonempty source. It may include a `vector` string with a matching version prefix. MalTrace displays the supplied rating; it does not authenticate the source, calculate the vector's score, convert between versions, or infer a CVE from ATT&CK behavior. Missing versions show **Not reported**. Source and vector are plain text. Consult FIRST's [v3.1 calculator](https://www.first.org/cvss/calculator/3-1) or [v4.0 calculator](https://www.first.org/cvss/calculator/4.0) to verify published metrics independently.

Finding-only library annotations without a run ID or telemetry can still merge by SHA-256. Compatible CVE records in those annotations merge by ID and version; a conflict rejects the affected import file. Reports with a run ID or telemetry remain separate, including their CVE ratings. Existing v34 exports remain readable.

## Configure an existing CAPE lab

MalTrace does not install or run a sandbox on your PC. In demo mode, **Analyze an EXE** stays disabled until CAPE is configured. To enable it, provide the existing lab API in `MALTRACE_CAPE_URL` (a private IP address and a path ending in `/apiv2/`) and a lab token in `MALTRACE_CAPE_TOKEN` in the environment used to start the server.

Use the isolated lab managed by your team. MalTrace requires HTTPS with a trusted certificate for off-host CAPE; HTTP is only allowed on IPv4 loopback. Keep the token out of the browser, source code, and exported reports. MalTrace keeps its dashboard on the loopback address. Refer to the [CAPE REST API documentation](https://capev2.readthedocs.io/en/latest/usage/api.html).

Restart MalTrace and refresh the dashboard. **CAPE configured** means the server has the settings; it does not confirm the API connection. Test the integration first with an ordinary Windows program you control. The packaged app has not been validated against your real CAPE lab.

## Read and keep evidence

- **Analyze an EXE** submits one Windows executable of up to 20 MiB to CAPE. MalTrace waits for the report and checks the SHA-256 against the submitted file before showing results.
- If checking a CAPE job is interrupted, MalTrace retries temporary errors. **Resume checking CAPE** reconnects to the same job without uploading again, including after a reload in the same tab while the local server still knows the job. **Forget this job** only clears the browser's link; it does not cancel CAPE.
- **Download report JSON** saves the received CAPE payload as reserialized JSON, not the exact response bytes. Review the contents before sharing.
- **Compare with built-in profiles** counts matching ATT&CK techniques in selected references. Missing evidence under the current filter is shown separately. A match does not identify the malware family.
- **My library** stores normalized reports in this browser. Save a new analysis explicitly, or import supported MalTrace, capa, or CAPE JSON. If browser storage fails, retry or export the selected report before closing the tab. Report exports include evidence and CVSS ratings, not reviews, OWASP notes, or bookmarks. Imported evidence stays in its original language.
- **Compare with My library** compares finding IDs and evidence types. Static evidence is kept distinct from behavior recorded in a sandbox.

## Compare public malware profiles

In **Compare → Reference library**, choose one of these sources:

- **Report vs. public profile · MITRE ATT&CK** checks ATT&CK technique IDs in a demo, imported, or analyzed report against the bundled public malware profiles (120 in V47). Open **Compare with** to see all 50 profiles ranked by similarity. Selecting one automatically adds it to **References** and opens the comparison in the current view.
- **Public profile vs. public profile** compares two references without uploading anything. Try **WannaCry** and **NotPetya**. **Overview** shows the shared technique IDs; **Detailed** adds the techniques documented on only one side. The profile and technique links open official MITRE pages.
- **My library / demo reports** compares two local reports.

Public profile similarity is the number of shared unique Enterprise ATT&CK technique IDs divided by the number of distinct IDs across the filtered report and the profile. The same ID in both static and dynamic evidence counts once. The list shows **0%** for no overlap and **—** when the report has no mapped evidence. This measures technique overlap only. It does not identify a sample or compare percentage of code reused.

Bookmarks are saved in this browser. Reopen a bookmark from **References** and select **×** to remove it. Scores update when you change the sample or evidence filter; a bookmark only saves the profile, not a score. **Detailed** shows the source mapping beside the report evidence and groups technique IDs found on only one side. From an Encyclopedia profile, **Compare with selected report** adds that profile to References.

The public catalog is an offline snapshot of [MITRE ATT&CK® Enterprise](https://github.com/mitre-attack/attack-stix-data) v20.1. MalTrace uses active, directly documented technique mappings with exact ATT&CK IDs and does not infer a parent technique match from a sub-technique. Public profiles do not contain binaries, code snippets, severity ratings, or run telemetry. A missing mapping does not establish that a behavior could not occur.

The data comes from the official Enterprise and ICS v20.1 STIX snapshots. To regenerate it, obtain those two JSON bundles and run `python tools/build-attack-catalog.py path/to/enterprise-attack-20.1.json path/to/ics-attack-20.1.json`. The generator writes `web/attack-catalog.js`, `web/attack-reports.js` (with both input SHA-256 digests and the release date) and the on-demand `web/attack-library.js`. Curated selections and summaries are in `tools/profile-editorial.txt`; `--total` (default 120) adds the best-documented remaining malware families (at least 20 technique mappings). License and attribution are in `MITRE-ATTACK-LICENSE.txt`.

## Static analysis (former Expert Workbench)

- **Open executable** loads PE32 or PE32+ bytes for read-only inspection in the browser. It does not submit or execute the file. Up to 20 MiB. Select any valid section offset or the entry-point offset to inspect its bytes.
- **PE layout** shows the architecture, entry-point RVA, image base, sections and permissions, and a bounded view of the standard import table. Imports are capabilities the loader may make available; they are not evidence of calls at runtime. Delay-loaded and dynamically resolved imports are outside this view.
- **Hex view** uses file offsets, not virtual addresses. Enter a hexadecimal offset to jump or browse 256 bytes at a time.
- **Strings** shows up to 2,500 extracted ASCII and UTF-16LE sequences, with a searchable view and byte offsets. It does not decode encrypted or packed data.
- **Open code listing** shows searchable, paginated text up to 2 MiB. Copy or export assembly or decompiler output from Ghidra to a plain-text file, then open it here. The listing is displayed as text; it is not executed, automatically generated, or verified against a loaded executable. Use Ghidra for disassembly, cross-references, and function navigation.
- With CAPE disconnected, manual local inspection still works. A safe way to try it is with a trusted Windows executable you already have.

## Decode assembly directly in MalTrace

The built-in Assembly view uses **GNU objdump**. It reads a bounded window from a file-backed executable section of an x86 or x64 Windows PE file. The EXE stays in the browser; up to 768 selected bytes are sent to the local Node server, written temporarily for objdump, and removed after decoding. The sample is not executed. No Ghidra or CAPE installation is needed for this feature.

**Windows (x64):**

1. Install [MSYS2](https://www.msys2.org/) from its official site and open its UCRT64 terminal.
2. Run `pacman -S mingw-w64-ucrt-x86_64-binutils`.
3. If the launcher does not find objdump, set its path and start MalTrace in the same CMD window:

   ```cmd
   set "MALTRACE_OBJDUMP=C:\msys64\ucrt64\bin\objdump.exe"
   start-maltrace.bat
   ```

   Adjust the path if you installed MSYS2 elsewhere. Stop the previous MalTrace server before restarting. See the [MSYS2 package files](https://packages.msys2.org/package/mingw-w64-ucrt-x86_64-binutils) for the installed executable location.

**Linux:** MalTrace checks `/usr/bin/objdump` by default. Install your distribution's GNU binutils package if needed, or set `MALTRACE_OBJDUMP` to a trusted absolute path for GNU objdump with x86/x64 support.

Open **Analysis → Static → Open executable**, select an ordinary Windows EXE you control, then choose **View entry point assembly** or the **Assembly** tab. Filter by address, instruction text, or bytes. Select a file offset to inspect the corresponding bytes in Hex view.

The Assembly view reads a limited byte window with Intel syntax. An arbitrary RVA might start in the middle of an instruction, and data embedded in a code section can look like instructions. The addresses are preferred image addresses, not measured runtime addresses. For deeper cross-reference analysis, use Ghidra separately. For runtime behavior, use **Analyze an EXE** with a configured CAPE lab; Assembly is not a live debugger or an instruction runner.

## Decompile a function inside MalTrace

The **Decompile** tab presents Ghidra's assembly and C-like pseudocode for a single function. It supports x86 and x64 Windows PE files up to 20 MiB. Install the [official Ghidra release](https://github.com/NationalSecurityAgency/ghidra/releases) and the JDK required by that release.

If the Windows startup script does not find your Ghidra installation, set the path to its launcher in CMD:

```cmd
set "MALTRACE_GHIDRA_HEADLESS=C:\Tools\Ghidra\support\analyzeHeadless.bat"
start-maltrace.bat
```

Replace the example path with your actual path. If the Windows startup script cannot find a compatible full JDK, set `JAVA_HOME` to the JDK directory in the same CMD window before starting MalTrace. On Linux, use an absolute path to `support/analyzeHeadless` in the same environment used to start Node. On Windows, keep the launcher and temporary folder paths free of CMD special characters. If the tab says **Ghidra launcher configured**, the launcher file was located, but a successful run is required to verify the JDK and Ghidra installation.

Open **Analysis → Static → Open executable → Decompile → Decompile function**. The form defaults to the entry point when that address maps to executable bytes. Use a hex RVA, not a raw file offset or absolute virtual address. You can also select **Open this address in Decompile** from Assembly. If Ghidra did not identify a function at the requested address, choose the entry point or another known function address.

MalTrace sends the selected file only to its local server, analyzes it statically in a temporary Ghidra project, then attempts to remove that project. It never executes the selected file in this flow. Pseudocode is approximate. See VERIFICATION.md for platform and fixture coverage. See VERIFICATION.md for coverage and a Windows checklist. A live debugger is not included.

MalTrace gives Ghidra and objdump an allowlisted environment that excludes the CAPE token. This is not Windows or filesystem isolation: the tools still run with the server user's privileges. Keep untrusted analysis on a separately isolated machine or VM.

## Workspace appearance

Analysis · Dynamic uses a green glow, Analysis · Static uses red, and Compare and Investigations use blue. Use the navigation bar to switch between them. Animation respects reduced-motion settings and pauses automatically in background tabs and when memory is low.

Interface icons: [Phosphor Icons](https://phosphoricons.com/), Regular, core 2.1.1. The selected SVGs are bundled for offline use. See docs/PHOSPHOR-LICENSE.txt.

## Reading an analysis report

Quick summary shows up to three observed highlights. Open Expert details in the same report to review the sample and the available evidence groups, with original JSON field references. Group counts are report entries, not deduplicated events. Up to 40 entries per group are displayed; live CAPE reports can be downloaded as original JSON. The demo is simulated, and an empty summary is not a safety verdict.

Select View evidence from a summary highlight to open the matching category in Expert details. The API call timeline displays up to 80 timed calls from the first 10,000 inspected calls, with original JSON field references. It leaves out untimed calls and does not infer which calls caused a summary finding. Reports without usable timestamps show an explicit empty state.

Connections displays a process tree based on reported PID and parent PID, inspecting up to 60 process records. Click a process for its reported parent and JSON field. Files, services, DNS, and other run-level observations are grouped separately when their entries do not identify a process.

Full report explorer browses every JSON field MalTrace received, including fields without purpose-built cards. It filters keys at the current level, loads 50 fields at a time, and opens original fields from Expert details. The live report download remains available. It does not retrieve separate artifacts or reconstruct missing evidence.

## Complex demo

Choose Analyze → Open complex demo to load Aurora Case without CAPE or an executable. The packaged examples/aurora-cape-demo.json contains the same synthetic report. Use Connections for the branching process tree, Expert details for evidence lists, and Full report explorer for all fields. The case uses reserved example addresses and .invalid names. No actual run or verdict is implied.

Connections opens with a left-to-right process graph derived from reported parent PIDs. Select a node to inspect its parent and jump to the original JSON record. The Process list remains available as a text view. Run-level observations remain separate.

## Compare, network observations, and triage

1. Start the server, select **Compare → Filters and demos → Open network comparison demo**. Compare the three synthetic cases: DNS lookup only, a reported failed connection, and a confirmed connection with independently simulated file impact. No executable runs and no network destinations are contacted.
2. **Overview** shows similarity, comparison confidence, evidence coverage and overlap as tiles, each with a one-line meaning; severity sits below them as a separate line because it rates the report alone. It also shows key overlap and differences, and network outcomes. **Detailed** adds evidence for both sides, how the score was calculated, network source excerpts, process branches and timelines, and an analyst review.
3. Open **Analyst review** to record a status, note, and optional severity (Low, Medium, High, or Critical). A severity override requires a note. The **Triage queue** sorts saved reports by severity and can filter by review status. Review notes live in this browser and are not included in library JSON exports.
4. Select a public profile such as WannaCry to see shared ATT&CK labels and the public source. These profiles do not supply an observed runtime trace, and their names do not affect sample severity.

The automatic pilot rubric labels a reported service creation **Medium**, routine activity from the supported rules **Low**, or gives **Insufficient evidence** when a rule does not apply. High and Critical can be recorded by the analyst after reviewing evidence. A simulated Critical case is shipped solely to demonstrate the UI. Network observations, static imports, and sandbox signature descriptions alone do not prove impact. **Rule strength** describes the basis of the severity rule (shown as "Severity: … · rule strength: …"); it is not a calibrated probability and is unrelated to comparison confidence.

Network data is taken from supported DNS, TCP, UDP, HTTP(S), and per-process socket call records when present. A DNS lookup or packet does not prove a connection succeeded. Supported successful connection calls or an explicit HTTP response are marked confirmed in the report; missing or asynchronous return outcomes remain unconfirmed. Connection success alone does not prove network damage or transfer of sensitive data. Match counts use reported records and may include duplicates. Process edges require reported parent IDs; timelines are relative to the first displayed timed call in each report. Neither view infers causation or assigns network entries to processes unless the source indicates the process.

The library retains a bounded subset of report evidence and path references. Only selected fields of supported network records are copied into excerpts; raw payloads and HTTP headers are not copied. Keep the source report for full evidence. CAPE runs and imported reports with run telemetry are distinct entries even when their SHA-256 matches. The report selector numbers these runs and retains explicit synthetic labels. Imports do not independently verify the supplied hash. The scoring methods are unchanged; the UI calls out evidence types that the local similarity score excludes because only one side supplied them.

## Preview bytes outside executable sections

In **Analysis → Static → PE layout**, select a section RVA to open Assembly, or select a file offset to open Hex view. For a file-backed section without execute permission (such as .rdata), explicitly enable **Allow data preview in non-executable sections** and select **Decode instructions**. The output is labeled as a data preview; it does not establish that the bytes are code. The action to open the address in Decompile is not available for a data preview. The Ghidra integration keeps its executable-section requirement.


### Retest the complex EXE

Use **Analysis → Static → Open executable → Decompile** with the original
`MalTrace-Complex-Test.exe`. Start at RVA **0x74640** (entry point), then try
**0x110080** (application `main.main`). The entry point is Go runtime startup.
These are RVAs, not preferred addresses or raw file offsets.

MalTrace v24 allows up to 120 seconds for Ghidra auto-analysis and 185 seconds
for the whole launcher run. It also allows up to 4 MiB each for launcher stdout
and stderr. In v23 the captured output cap was 512 KiB and the auto-analysis
budget was 35 seconds. A recovered function is still shown if auto-analysis
timed out, with an explicit incomplete-analysis notice. The UI distinguishes
known JDK startup failures, excess diagnostic output, and an analysis timeout.


## Compare: aligned behaviors and code evidence

1. Open **Compare → Filters and demos → Open network comparison demo**. Pair **Confirmed + impact** with **Connection blocked**, **Lookup only**, or **No network data**.
2. **Key differences** separates a different observed outcome, an activity not observed in the available slice, and missing telemetry. For a socket endpoint with a reported port it can show contradictory confirmed/failed outcomes even without timestamps. When a side reported both outcomes for the same endpoint, the network panel retains the individual observations.
3. **Detailed → Behavior alignment** pairs bounded timed API calls in order, using supported API aliases and process role when available. The view reports missing timestamps and provides evidence from each report. An aligned pair does not establish causation. **Evidence coverage** shows separate counts for findings used in the rank and available/paired timed calls. The rank and severity have not been combined with the alignment score.
4. Select **Inspect functions** (in the comparison setup or its Code evidence section) and choose a local executable on each side, plus the function RVA for each. Both must use the same supported x86/x64 architecture. Ghidra runs sequentially on the local server; allow time for both files. The result opens in the Assembly + C viewer; choose **Assembly** or **Decompiled C** for a single view. Click **Show mapped assembly** on a numbered pseudocode line to see Ghidra's associated preferred instruction address where available. Numbers are listing lines, not original source lines. This comparison does not need the two executables to be attached to reports. No live executable code is provided by public profile entries.
5. **Open code comparison demo** works without Ghidra and shows example register renaming and a loop-bound change from 4 to 5. The snippets are illustrative. Real assembly similarity is a bounded heuristic: it normalizes selected register names within each instruction and certain nearby relative control targets while preserving immediate constants. It does not infer equivalence, malware family, or similarity across different architectures. The code result is separate from the report rank. An analysis can be incomplete and large functions can exceed the exported snippet limits.

For the small fixture in MalTrace-Ghidra-Test.zip, load the same EXE on
both sides and compare RVA 0x1020 (mix loop) with 0x1040 (category). To compare
the same function against itself, use 0x1020 for both. The separate network
demo is synthetic and never makes a network connection.


## Malware Encyclopedia

Select **Encyclopedia** and search for a malware name, alias, MITRE software
ID, or platform. All **50 Compare profiles** have a public intelligence report
with background, impact, analyst review guidance, documented techniques,
group and campaign associations where known, and references. The original
**Mirai** article is still available as separate background reading.

On each article, **Documented behavior tree** opens as a left-to-right graph
with the same controls as **Analyze → Connections**. Enable **Graph gestures**
to drag to pan or use the wheel to zoom. Use **+** and **−** to zoom without
enabling gestures, and use **Fit** to see all branches or
**100%** to return to full size. Focus the canvas to pan with the arrow keys.
Select a node to see its description and links below the graph. The optional
**Text view** shows the same branches as an expandable list.
The domain filter can show Enterprise or ICS when both are available.
Techniques assigned to multiple tactics appear in each relevant branch.
Mirai instead groups the existing cited article topics. The visual groups
related behaviors rather than implying execution order or process lineage.
To see a recorded process tree, use **Compare → Detailed → Process branches
and timeline** with a report containing process telemetry.

**Techniques Used** shows searchable active technique and sub-technique
mappings including ICS where available. Each row links to the official MITRE
software mapping and to selected source reports when available. The use
column identifies the documented behavior and includes a defensive evidence
check, with more specific wording where independently summarized. Read the
cited records for the original procedure wording, variant and incident details.
Compare continues to use exact **Enterprise** technique IDs; ICS mappings are
displayed in the reports for additional context.

Open **WannaCry**, select the **ICS** domain to see its two ICS mappings, or
search for **T1543.003** in **All domains**. Under **Groups That Use This
Software**, the report links to the published Lazarus Group association.
Select **Compare MITRE profile**, then **NotPetya**. The matching reports
can also be reopened directly from Compare. Reports work offline; external
reference links open only when selected. These are public intelligence
reports, not CAPE runs or claims about every sample or variant.

## Process graph navigation

In **Analyze → Open complex demo → Connections**, enable **Graph gestures** before
dragging to pan or using the mouse wheel to zoom around the cursor. With gestures
off, the page scrolls normally. The **+** and **−** buttons always zoom. **Fit** shows the full graph;
**100%** restores the original view. A process still opens its evidence on click.
With the graph viewport focused, the arrow keys pan, +/− zoom, and 0 fits.

Product copy, accessibility labels, encyclopedia entries, and the optional setup narration use English. Imported evidence, filenames, and analyst notes are displayed as provided.

When adding a feature, write its user-facing copy in English, including empty
states, validation messages, accessibility labels, narration, and demo labels.


## Technique IDs and defensive response

In Compare, the **Technique IDs and response** section links supported
shared findings to their official MITRE ATT&CK IDs. **Detailed** shows what
evidence or profile mapping supports each side, what to investigate, and a
defensive response. The initial guide covers T1543.003 (Windows Service),
T1486 (Data Encrypted for Impact), T1083 (File and Directory Discovery), and
T1114.001 (Local Email Collection). The evidence-type filter applies to these
shared techniques. Connection activity alone is not classified as command and
control, and a technique match does not identify a malware family.

OWASP Top 10:2025 describes web application risks. The optional **Document a
web application weakness** editor supports A01, A02, and A05, requires a note
for a selected category, and provides a direct reference and remediation
guidance. These are analyst-supplied notes; MalTrace does not infer a web
application weakness from malware behavior. Notes are stored in the same
browser for the selected sample. Select **No category** and save to remove one.
