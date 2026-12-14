# Roadmap

## Done

- Expert Workbench (V40): Function Explorer. One Ghidra index lists function names, RVAs and instruction counts, with a filter; each row opens Assembly or Decompile, and manual RVA stays available.
- Automatic Code Compare (V40): ranks local reference executables against a sample by indexed assembly similarity (`auto-match.mjs`).

The Connections graph is a dynamic report view. It does not represent static code branches or function calls.

## Open

### Needs real data

- Validate against real CAPE reports, a live CAPE lab and real Ghidra runs. So far, live integrations have been tested only with mocks, fixtures and benign executables.
- Expand and validate severity rules on representative CAPE reports before automatically marking production samples High or Critical.

### Compare

- Evaluate automatic sequence alignment on labeled benign and synthetic reports. Paired timelines and process trees stay available for manual review.
- Evaluate showing known function calls and exporting pseudocode in bulk.

### Performance

- `attack-reports.js` (about 400 KB) still loads eagerly. It stays eager for now, because `encyclopedia.js`, `evidence-graph.js`, `intel-workspace.js` and `threat-intel.js` read it synchronously, and loading it over loopback costs little. Revisit if start-up time becomes a problem.
