# Roadmap

## Done

- Expert Workbench (V40): Function Explorer. One Ghidra index lists function names, RVAs and instruction counts, with a filter; each row opens Assembly or Decompile, and manual RVA stays available.
- Automatic Code Compare (V40): ranks local reference executables against a sample by indexed assembly similarity (`auto-match.mjs`).
- Reusable code indexes (V45): function indexes are saved in the browser by SHA-256 and shared by Static Workbench, Automatic Code Compare and a separate Code similarity panel in Compare.

The Connections graph is a dynamic report view. It does not represent static code branches or function calls.

## Open

### Needs real data

- Validate against real CAPE reports, a live CAPE lab and real Ghidra runs. So far, live integrations have been tested only with mocks, fixtures and benign executables.
- Expand and validate severity rules on representative CAPE reports before automatically marking production samples High or Critical.

### Compare

- Evaluate automatic sequence alignment on labeled benign and synthetic reports. Paired timelines and process trees stay available for manual review.
- Evaluate showing known function calls and exporting pseudocode in bulk.
- Code similarity: extend the runtime-routine filter in `auto-match.mjs` beyond MSVC CRT names (MinGW `__mingw_*`, `__do_global_*`, `__gcc_*`, …). A V45 check with real Ghidra found MinGW startup code among the top matched pairs. This changes code-similarity scores, so validate it on the benign fixtures first.

### Reference library

- Linked technique highlighting covers the Encyclopedia page and the Compare detail. It does not yet reach the evidence graph or carry a selection from Compare into the Encyclopedia.
- 12 of the 70 added profiles are "Unclassified" because their ATT&CK description does not state a category; a curated entry in `tools/profile-editorial.txt` would classify them.
- ATT&CK carries no indicators or screenshots; adding them needs a separate, cited source.

### Performance

- `attack-reports.js` (about 400 KB) still loads eagerly. It stays eager for now, because `encyclopedia.js`, `evidence-graph.js`, `intel-workspace.js` and `threat-intel.js` read it synchronously, and loading it over loopback costs little. Revisit if start-up time becomes a problem.
