# Roadmap

## Done

- Expert Workbench (V40): Function Explorer. One Ghidra index lists function names, RVAs and instruction counts, with a filter; each row opens Assembly or Decompile, and manual RVA stays available.
- Automatic Code Compare (V40): ranks local reference executables against a sample by indexed assembly similarity (`auto-match.mjs`).
- Reusable code indexes (V45): function indexes are saved in the browser by SHA-256 and shared by Static Workbench, Automatic Code Compare and a separate Code similarity panel in Compare.
- Compare consolidation (V53): one evidence card per matched finding with the shared Assembly + C viewer, function inspection inside the comparison, and MinGW-w64 runtime names excluded from code similarity (validated on the benign fixtures; see METHODOLOGY.md).

The Connections graph is a dynamic report view. It does not represent static code branches or function calls.

## Open

### Needs real data

- Validate against real CAPE reports, a live CAPE lab and real Ghidra runs. So far, live integrations have been tested only with mocks, fixtures and benign executables.
- Expand and validate severity rules on representative CAPE reports before automatically marking production samples High or Critical.

### Compare

- Evaluate automatic sequence alignment on labeled benign and synthetic reports. Paired timelines and process trees stay available for manual review.
- Evaluate showing known function calls and exporting pseudocode in bulk.
- Code similarity on stripped binaries: runtime functions keep Ghidra's `FUN_…` names and cannot be excluded by name, so two unrelated stripped MinGW fixtures still score 0.532 through runtime code (now flagged as unnamed pairs). Recognizing runtime by content (for example known startup instruction sequences) would need validation on labeled real builds.

### Reference library

- Linked technique highlighting covers the Encyclopedia page and the Compare detail. It does not yet reach the evidence graph or carry a selection from Compare into the Encyclopedia.
- 12 of the 70 added profiles are "Unclassified" because their ATT&CK description does not state a category; a curated entry in `tools/profile-editorial.txt` would classify them.
- ATT&CK carries no indicators or screenshots; adding them needs a separate, cited source.

### Performance

- `attack-reports.js` (about 400 KB) still loads eagerly. It stays eager for now, because `encyclopedia.js`, `evidence-graph.js`, `intel-workspace.js` and `threat-intel.js` read it synchronously, and loading it over loopback costs little. Revisit if start-up time becomes a problem.
