# MalTrace demo guide (Demo & Validation Suite 2.0)

This guide explains which fixture to use, what it demonstrates, what you should see and how to present it.

For a hands-on walkthrough of V45 saved code indexes (Automatic Code Compare, Static Workbench, Compare **Code similarity**), use `demo-testing/README.md`. That folder holds copies of the benign executables and a matching report file.
Every fixture is harmless:

| Kind | What it is |
|---|---|
| Benign executables | Small C programs that compute values in memory or show a dialog. |
| Synthetic reports | Invented, inert data. Each one is labeled **Synthetic** and contains no real malware observations. |
| Benign recording | A genuine recording of the benign executables on a Windows workstation. It is not a sandbox run. |
| Inert intelligence | Uses only reserved `.example` domains, RFC 5737 documentation IP ranges and fictitious `CVE-2099-*` IDs. Indicators are never contacted. |

## Where the fixtures are

| Path | Contents | Rebuild with |
|---|---|---|
| `fixtures/pe/` | C sources, build script and the built EXEs (x64/x86, debug/release, plus a GUI dialog), with `SHA256SUMS`. See `fixtures/pe/BUILD.md`. | `bash fixtures/pe/build.sh` |
| `fixtures/demo/reports/` | Six synthetic category reports: ransomware, infostealer, remote access, downloader, benign application, unclassified suspicious sample. | `node tools/build-demo-fixtures.mjs` |
| `fixtures/demo/comparison/` | 13 comparison scenarios and `expected-relationships.json`. The expected relationships are written from the scenario design; they are ordinal and contain no percentages. | same |
| `fixtures/demo/graphs/` | CAPE-format evidence graph sessions: small (8 processes), medium (60), large (400 processes, 1,000 files, 1,000 registry keys, 500 DNS lookups). | same |
| `fixtures/demo/replay/` | A 90-second synthetic educational timeline with six screenshot entries. | same |
| `fixtures/demo/performance/` | 100, 1,000 and 10,000 recorded events, and a 200-report library (the library limit). | same |
| `fixtures/demo/errors/` | Malformed JSON, unsupported schema version, duplicate finding IDs, unknown format, missing optional fields, duplicated records, broken evidence references, and a session with broken screenshot and parent references. | same |
| `fixtures/demo/intel/` | A MalTrace intelligence feed and a STIX 2.1 bundle (synthetic). | same |
| `fixtures/demo/benchmark/` | A labeled corpus: positives, negatives, ambiguous cases, benign controls, incomplete reports. | same; evaluate with `node tools/run-demo-benchmark.mjs` |
| `fixtures/screens/` | Six illustrations at 1280×720, 1920×1080, 800×600, 390×844 and 1024×768, each with a visible **SYNTHETIC ILLUSTRATION** banner, plus `invalid-image.png` (not an image). | `node tools/render-demo-screens.cjs` (needs Playwright) |
| `fixtures/recordings/` | The benign recording (`benign-session.json`) and two real dialog screenshots. | `powershell -ExecutionPolicy Bypass -File tools/record-benign-session.ps1` |

`fixtures/demo/manifest.json` lists every generated file with its SHA-256. `node tools/build-demo-fixtures.mjs --check` verifies that the files on disk match the generator. The generator is `demo-fixtures.js`, which the browser also loads, so the Demo Center and the files on disk are the same data.

You can import any fixture yourself:

- Compare files (`reports/`, `comparison/`, `errors/`, `performance/large-library.json`): use **Compare → Import JSON reports**.
- CAPE-format files (`graphs/`, `replay/`, `performance/events-*.json`, `errors/broken-references-session.json`, `fixtures/recordings/benign-session.json`): use **Sandbox → Import CAPE report JSON**.
- Feeds: use **Analysis → Threat intelligence workspace → Sources and lookup**.

## Demo Center

Open **Compare → Demo Center** (`#demo-center`). The demonstrations are grouped as Getting Started, Static Analysis, Behavioral Investigation, Advanced Comparison, Evidence Visualization, Threat Intelligence and Benchmarking. Each card shows:

- its difficulty, dataset type and the features it demonstrates;
- its expected observations;
- two buttons:
  - **Open investigation** imports the fixtures through the normal importers and opens the relevant workspace.
  - **Open comparison** opens the matching comparison: Compare, side-by-side screenshots, side-by-side graphs or the ATT&CK explorer.

  Where a comparison would not be meaningful, the button is disabled and the card says why.

| Demo | Fixture | Expected results |
|---|---|---|
| First comparison | `comparison/scenarios.json` (baseline, close variant) | The close variant ranks first. The explanation lists shared and differing findings. Everything is labeled Synthetic. |
| Benign control | `reports/benign.json`, benign controls A and B | Severity stays Low however similar the two reports are. |
| Invalid and incomplete inputs | `errors/*.json` | Four files are rejected, each with a reason (invalid JSON, unsupported version, duplicate finding ID, unsupported format). Three edge cases are accepted. |
| Benign PE x64 debug / x86 release | `fixtures/pe/bin/fixture-x64-debug.exe`, `fixture-x86-release.exe` | Analysis · Static (former Expert Workbench) shows the PE layout (machine x64 or i386, `.text`), strings, objdump assembly and, if Ghidra is configured, function navigation and decompilation. |
| Recorded benign session | `fixtures/recordings/benign-session.json` | Labeled **Recorded benign session** (not CAPE, not malware). Two real dialog screenshots synchronize with the recorder events. **Verify image hash** matches the hash stored in the recording. |
| Synthetic educational replay | `replay/replay-synthetic.json` + illustrations | The banner says "This is not a live session". Frames are labeled Illustrative. Play, Pause, speed, scrubbing and filters all work. |
| Missing and invalid screenshots | `errors/broken-references-session.json` + `invalid-image.png` | The invalid file shows "Evidence unavailable: this image could not be loaded." A process whose parent is missing is shown at the top level, with no parent invented. |
| Identical / duplicated | scenarios 0, 1, 12 | Identical gives the maximum similarity. Duplicated records give the same per-category result as the identical copy. |
| Partial versus unrelated | scenarios 0, 2, 3, 4 | Order: close variant > partial > unrelated. |
| Common findings | scenarios 7, 8 | Overlap comes only from generic discovery techniques; it is not a family link. |
| Missing evidence | scenarios 0, 9 | Dynamic categories are shown as unavailable, not as a mismatch. |
| Contradictory runs | scenarios 10, 11 | Two runs of one sample hash stay separate, with Critical and Low declared assessments. |
| Small / medium / large graph | `graphs/*.json` | Parents only from documented PIDs. Large groups start collapsed and load 40 at a time. Search, filter, zoom, fit and the minimap respond. |
| 10,000 recorded events | `performance/events-10000.json` | The first 5,000 events are shown, with a "Bounded view" note. |
| IOC correlation | six category reports + `intel/synthetic-feed.json` | Confirmed matches are kept separate from documented feed associations. Indicators are defanged and never links. |
| STIX and CVSS | + `intel/synthetic-stix-bundle.json` | CVE-2099-0101 shows CVSS 3.1 and 4.0, and CVE-2099-0102 shows CVSS 4.0, with ratings labeled synthetic. |
| Benchmark lab | bundled `synthetic-v41-1` | Measured metrics, a reproducibility fingerprint and limitations. Open comparison ranks the demo benchmark corpus against an ambiguous loader. |

## Built-in demo samples (Sample A, B, C, Benign control)

The Compare page starts with four simulated samples. Their evidence is invented and inert: no file exists or ran.

| Sample | Simulated scenario | Evidence |
|---|---|---|
| **Sample A** | Ransomware-like | 15 findings (static and dynamic); a process tree with `cmd.exe → vssadmin.exe`, `attrib`, `icacls` and a service; a timeline; DNS, HTTPS and TCP 445 connection attempts to documentation addresses. |
| **Sample B** | Downloader | 9 findings, a three-process chain, a Run key, HTTP metadata. |
| **Sample C** | Static only | 7 capa-style findings, closest to Sample A. |
| **Benign control** | Text editor | 6 findings, one process. |

Sample A, B and C also carry **simulated code excerpts** (assembly and C pseudocode) on their static findings; they are labeled as written for the demo, not decompiled. Compare **Sample C** with **Sample A** to see the two `encrypt_file` and `grant_all` excerpts side by side under *Why this match?*.

Try **Reference library → Report vs. public profile → WannaCry** with Sample A. It shares 10 of the 16 WannaCry techniques, and the page explains each shared ID while stating that shared techniques do not confirm a family.

## The comparison scenarios and their expected relationships

The relationships in `comparison/expected-relationships.json` were written before any scoring:

- identical ≥ highly similar;
- highly similar > partially similar > unrelated;
- highly similar > common findings only;
- duplicated observations behave the same as identical.

`tests/demo-fixtures.cjs` checks these orderings against the engine. The UI never shows an expected percentage.

## Demo benchmark corpus

`node tools/run-demo-benchmark.mjs` evaluates the engine on 22 synthetic reports:

- four families with four variants each, where variant 4 is static-only (incomplete);
- four benign controls;
- two ambiguous loaders.

The labels were assigned before scoring. Ambiguous reports are excluded from precision and recall and are reported separately. Pairs involving a benign control count as negatives. Measured with engine 1.0.0 at threshold 0.5:

| Metric | Result |
|---|---|
| Precision | 76.0% |
| Recall | 79.2% |
| F1 | 77.6% |
| False positive rate | 3.6% |
| Top-1 | 100% (16/16) |
| Top-5 | 100% |
| Confusion matrix | TP 19, FP 6, FN 5, TN 160 |
| Incomplete pairs | 12 in total: 1 not comparable, 8 above the threshold |
| Time per run | 4–18 ms |
| Fingerprint | `0585a9f9` (identical across three runs) |

Most false positives are benign-control pairs: two benign programs look alike, and the corpus deliberately counts that as "different family". **These numbers describe agreement on invented data. They are not real-world malware classification accuracy.**

## Presentation workflow (lecture or Black Hat Arsenal, about 15 minutes)

1. **Setup (before the talk).**
   - Run `node server/server.mjs` (or `start-maltrace.bat`) and open `http://127.0.0.1:8765/#demo-center`.
   - Optional: configure objdump and Ghidra in Settings for the static demos.
   - Use a fresh browser profile (or a private window) so the library starts empty.
2. **Ground rules (1 min).** Show the Demo Center introduction. Everything is synthetic, benign or a recording of benign programs, and nothing contacts the network.
3. **Compare (3 min).**
   - Open *First comparison*, then *Open comparison*. Walk through the similarity explanation and point out the Synthetic labels.
   - Open *Common findings in unrelated programs* to show why shared techniques are not attribution.
4. **Evidence integrity (2 min).**
   - *Missing evidence*: unavailable data is not a mismatch.
   - *Contradictory runs*: runs stay separate.
   - *Invalid and incomplete inputs*: clear rejections.
5. **Static analysis (2 min).** *Benign PE: x64 debug build* opens Analysis · Static. Show the PE layout, the strings, objdump assembly and, if configured, the Ghidra function list and decompiled `main`.
6. **Behavior and replay (3 min).**
   - *Recorded benign session*: real screenshots with hash verification, then *Open comparison* for side-by-side screenshots and **Print or save as PDF**.
   - *Synthetic educational replay*: point out the "not a live session" banner and the illustration labels.
7. **Graphs (2 min).** Open *Large evidence graph*: search `helper-1.exe`, show the documented parent, filter Files, Expand all, zoom and fit. Then *Open comparison* on the small graph for side-by-side graphs.
8. **Intelligence (2 min).**
   - *IOC correlation*: confirmed matches versus feed associations, with defanged values.
   - *STIX and CVSS*: CVSS 3.1/4.0 kept separate from severity.
   - Open comparison for the ATT&CK explorer.
9. **Validation (1 min).** Open *Benchmark lab* and read the limitations. Optionally run `node tools/run-demo-benchmark.mjs` in a terminal.

## Known limitations

- **Recording.** The benign recording captures the recorder's own file operations, process start and exit times, and PrintWindow screenshots of the fixture's own dialog. It does not hook APIs and it is not a sandbox run. MalTrace cannot verify the "recording" label in an imported file: the label is a declaration by the file.
- **Screenshots of imported recordings.** If you import `benign-session.json` yourself instead of using the Demo Center, its screenshots are listed as documented metadata only, because MalTrace does not read local image folders. The Demo Center loads the images from the local server.
- **Static evidence.** Static analysis of the PE fixtures depends on locally configured tools: objdump for assembly, Ghidra for the code index and decompilation. Without them those views say that the tool is unavailable.
- **Library limit.** The Compare library holds up to 200 reports. The 200-report fixture fills it, so import it into an empty library.
- **Event bound.** Sandbox sessions show up to 5,000 API events. The 10,000-event fixture demonstrates that bound.
- **Benchmark scope.** The demo benchmark corpus is small (22 reports) and synthetic. Its results do not predict performance on real malware.
- **Fullscreen.** Fullscreen is only exercised in headless browser tests, not on a presenter's display.
