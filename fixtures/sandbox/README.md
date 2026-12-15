# Sandbox report fixtures (tests/sandbox-convert.cjs, tests/sandbox-import.cjs)

All three files come from real public sandbox runs, on 2026-12-15, of the benign TESTCASE program `tc-behavior-x64.exe` (SHA-256 `cc6b0031…27d82`, source `TESTCASE(TEMPORARY)/src/tc-behavior.c`). None of them contains malware.

| File | Origin | Changes from the original |
|---|---|---|
| `hybrid-analysis-tc-behavior.excerpt.md` | Hybrid Analysis sample overview, Markdown "first-layer view" | Verbatim excerpt: header, file information, three hash rows, 4 of 14 suspicious and 4 of 76 informative indicators, start of the ATT&CK section, then the DNS Resolutions and Process Tree sections. Section counts are left as in the original. |
| `anyrun-tc-behavior.report.trimmed.html` | ANY.RUN downloadable HTML report, task `b2567881-e07e-4d58-84bc-bf26c7e65bb2` | `<script>`, `<style>`, `<svg>`, `<img>` and inline `data:` images removed (3.6 MB → 0.1 MB); all text and markup kept. Original: `TESTCASE(TEMPORARY)/anyrun report/`. |
| `anyrun-tc-behavior.attack-matrix.txt` | ANY.RUN ATT&CK matrix window (screenshot in `TESTCASE(TEMPORARY)/anyrun report/`) | Transcribed by hand: the UI shows technique names, IDs were looked up by name in the bundled ATT&CK catalog. ANY.RUN's HTML report itself contains no technique IDs. |
