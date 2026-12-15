# Roadmap

## Done

- Expert Workbench (V40): Function Explorer. One Ghidra index lists function names, RVAs and instruction counts, with a filter; each row opens Assembly or Decompile, and manual RVA stays available.
- Automatic Code Compare (V40): ranks local reference executables against a sample by indexed assembly similarity (`auto-match.mjs`).
- Reusable code indexes (V45): function indexes are saved in the browser by SHA-256 and shared by Static Workbench, Automatic Code Compare and a separate Code similarity panel in Compare.
- Compare consolidation (V53): one evidence card per matched finding with the shared Assembly + C viewer, function inspection inside the comparison, and MinGW-w64 runtime names excluded from code similarity (validated on the benign fixtures; see METHODOLOGY.md).

- Reliability and performance (V56): windowed rendering for long timelines, a workspace audit with corrupted preferences and large synthetic data, negative tests for missing tools and refused connections.
- Comparison engine 1.1.0 (V57): parent/sub-technique granularity matching with the 1.0.0 baseline kept for every benchmark run, a result-first Match summary with conclusions and defensive guidance, overlap of the smaller report.
- Unified evidence inspector (V58) and process graph find/full screen.
- Source-quality validation of the reference library (V59).

The Connections graph is a dynamic report view. It does not represent static code branches or function calls.

- Security hardening, feature freeze and research foundation (V60).

## Open

New work follows the audience and decision in [POSITIONING.md](POSITIONING.md); the V60 feature freeze was lifted on 2026-12-15 ([FEATURE_FREEZE.md](FEATURE_FREEZE.md)). The evaluation plan is [VALIDATION_ROADMAP.md](VALIDATION_ROADMAP.md).

### Needs real data

- Validate against real CAPE reports, a live CAPE lab and real Ghidra runs. So far, live integrations have been tested only with mocks, fixtures and benign executables.
- Expand and validate severity rules on representative CAPE reports before automatically marking production samples High or Critical.

### Compare

- Evaluate automatic sequence alignment on labeled benign and synthetic reports. Paired timelines and process trees stay available for manual review.
- Evaluate showing known function calls and exporting pseudocode in bulk.
- Code similarity on stripped binaries: runtime functions keep Ghidra's `FUN_…` names and cannot be excluded by name, so two unrelated stripped MinGW fixtures still score 0.532 through runtime code (now flagged as unnamed pairs). Recognizing runtime by content (for example known startup instruction sequences) would need validation on labeled real builds.

### Compare (after V57)

- Granularity credit (0.5) and the drift dataset were designed by us; validate the effect on pairs of real reports from different sandboxes before relying on it.
- Code similarity: optimized versus debug builds of the same source barely align, and the function index stops at 72 functions per file (V57 review, METHODOLOGY.md). Structure-aware features (control flow, call graph) and a higher, sampled index limit are the next candidates; operand normalization alone changed nothing on 12 benign binaries.
- Engine 1.1.0 is about twice as slow as 1.0.0 on the benchmark (tens of milliseconds per 990 pairs); revisit only if libraries grow to thousands of reports.

### Evidence views (after V58)

- Windowed rendering covers the API timeline; other long tables still page (Sandbox tables 200 rows, process graph "Show next N"). Extend `vtWindow` where real reports need it.
- The evidence inspector links records only through a finding's source record or a text match; reports that record richer links (for example CAPE signature call IDs) could be mapped explicitly.

### Reference library

- Linked technique highlighting covers the Encyclopedia page and the Compare detail. It does not yet reach the evidence graph or carry a selection from Compare into the Encyclopedia.
- 12 of the 70 added profiles are "Unclassified" because their ATT&CK description does not state a category; a curated entry in `tools/profile-editorial.txt` would classify them. The V59 validator lists them, along with undated references and profiles without external references.
- The automated source check is not an analyst review: a human review date per profile would need a separate, recorded review process.
- ATT&CK carries no indicators or screenshots; adding them needs a separate, cited source.

### Performance

- `attack-reports.js` (about 400 KB) still loads eagerly. It stays eager for now, because `encyclopedia.js`, `evidence-graph.js`, `intel-workspace.js` and `threat-intel.js` read it synchronously, and loading it over loopback costs little. Revisit if start-up time becomes a problem.
