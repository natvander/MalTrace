# Changelog

## V40

- Navigation has six sections: Compare (landing page), Analysis, Sandbox, Encyclopedia, History and Settings. Analysis offers Standard and Expert presentations of the same evidence.
- Removed Lightweight mode and the Performance Mode switch. Settings → Processing Location chooses local or remote retrieval without hiding features; animation load is reduced automatically. V39 preferences migrate.
- Added the Sandbox investigation workspace: session display with frame player, fullscreen and local recorded-session playback, process tree and graph, evidence inspector, severity, and timeline, connections, DNS/HTTP, files, registry, API events, screenshots and metadata tabs.
- Added screenshot evidence management: provenance labels, documented capture time/process/event, timeline synchronization from documented metadata only, side-by-side comparison, analyst-supplied images, thumbnail cache, and screenshot metadata in exports.
- Compare shows evidence coverage and comparison confidence beside similarity and severity, plus file metadata, static vs. behavioral findings, missing evidence, process graph and screenshot comparisons.
- Expert workbench adds hashes, entropy, exports, function navigation, CAPA capability findings and evidence bookmarks.
- Added a threat intelligence panel built from bundled ATT&CK data, supplied CVE/CVSS records and observed indicators, with manual hash-lookup links only.
- Encyclopedia articles state indicators, defensive recommendations and screenshot evidence explicitly and label the behavior tree as an educational diagram.
- Added ARCHITECTURE.md and six browser test suites.

## V39

- Added a persistent analysis mode selector, hardware guidance, optional dependency detection, performance controls and live resource monitoring.
- Added a bounded local task queue, cancellation and timeouts, and a persistent cache for completed static-analysis outputs.
- Added read-only CAPE-compatible connection profiles and completed report retrieval with source tracking and volatile credentials.
- Added unified reports for file import, local PE inspection and remote retrieval, with legacy JSON support and browser PDF printing.
- Grouped Settings into six searchable sections. Retained Compare as the landing page and kept workspace presentation independent of analysis mode.
- Renamed the working application folder to `MalTrace`; updated launcher discovery for the new location.
