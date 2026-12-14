# MalTrace configuration

Start with `start-maltrace.bat` on Windows or `node server/server.mjs`. The dashboard defaults to `http://127.0.0.1:8765/`. `MALTRACE_PORT` changes the loopback port. Browser preferences and the report library are scoped to the browser profile and dashboard address. Keep the same address to retain your library after moving the application folder.

| Setting | Where to change it |
|---|---|
| Processing location | Settings → Processing Location: this computer or a remote CAPE-compatible server. It never hides a workspace. Recommendations appear in Setup Guide and Settings without changing the selection. V39 Lightweight preferences open as Local. |
| Standard or Expert presentation | The switch at the top of Analysis. The last choice is remembered in the browser (`maltrace.presentation.v1`). |
| Optional tools | Settings → Dependencies. Use the terminal configuration code to save trusted absolute paths. A blank path restores launch environment or PATH detection. Launch overrides: `MALTRACE_GHIDRA_HEADLESS`, `JAVA_HOME`, `MALTRACE_CAPA`, `MALTRACE_OBJDUMP`, `MALTRACE_YARA` (V50). YARA is detected on PATH as `yr` (YARA-X), `yara64` or `yara`. |
| Resources, performance and local queue | Settings → Performance. There is no manual performance profile: animations pause automatically for background tabs, reduced-motion preferences and low available memory. Default polling is 2,500 ms, low-memory warning threshold is 512 MiB, and one job runs at a time with a 190-second queue execution limit. |
| Cache and state directory | Settings → Cache and Storage. `MALTRACE_DATA_DIR` overrides the default `~/.maltrace-v39` directory (V40 keeps this name so existing settings and cache carry over) for settings, connection profiles and local result cache. Avoid sharing an active directory across server instances. |
| Saved code indexes (V45) | Kept in this browser's IndexedDB (`maltrace-code-index`), keyed by executable SHA-256, at most 40 indexes or 16 MiB, oldest removed first. Delete one from Automatic Code Compare → **Saved code indexes**, or clear the site data for the dashboard origin to remove all of them. Clearing the server result cache does not remove them. |
| Code highlighting (V48) | The **Highlighting on/off** switch, the **Show all code / Show matched evidence only** filter and the **Assembly + C** / **Assembly** / **Decompiled C** view in any code viewer. **Assembly + C** (V50 default) shows the Assembly block above the Decompiled C block. They are remembered in this browser (`maltrace.code.highlight.v1`) and apply to every code viewer. Turning highlighting off keeps syntax colors. |
| Existing CAPE sandbox | `MALTRACE_CAPE_URL`, `MALTRACE_CAPE_TOKEN`, and the optional `MALTRACE_CAPE_LIVE` and `MALTRACE_CAPE_EMBED` settings. This configured lab workflow remains separate from read-only profiles. |

## Remote profiles

Use Settings → Remote Connections. The URL must be a literal private RFC 1918 IPv4 address over verified HTTPS with the exact `/apiv2/` base. The supplied certificate must be trusted by Node.js and valid for the IP. Hostnames, public IPs, redirects, URL credentials, and query strings are rejected. `MALTRACE_REMOTE_LOOPBACK=1` explicitly allows IPv4 loopback for local mocks; leave it unset for normal use. The token is sent only to the selected API and held in server memory. It is not stored with the profiles, included in the export, or returned by a dashboard API.

Use a least-privilege CAPE token permitting only task list, task status and completed report reads. The connection test uses `GET tasks/list/?limit=1`. Imports use `GET tasks/view/<id>/` and, for reported tasks, `GET tasks/get/report/<id>/`. MalTrace validates the body and the sample SHA-256 format but cannot verify the reported hash without the original binary. Only CAPE-compatible APIs are supported; other servers can still export JSON for file import.

## Report schema

Exports retain `schema: "maltrace/v1"` for older readers. `schemaVersion: 2` adds:

- `sample`: name, type, architecture, size and the available SHA-256, SHA-1 and MD5 values. The top-level `sha256` remains for existing Compare clients.
- `findings`: existing static or dynamic classification, with `evidenceState` (`observed`, `inferred`, or `unavailable`) and bounded evidence `references`. `unavailable` can also mean the original report did not declare how the evidence was obtained.
- Optional `findings[].code`: a code excerpt that the report supplies for a finding, as `{function?, address? ("0x…"), assembly?, pseudocode?, origin?}`. At least one of `assembly` or `pseudocode` is required, and each is at most 6,000 characters. Compare shows it as text beside the finding, labeled with the report that owns it. MalTrace never generates or infers code for a finding; when no excerpt is supplied, Compare says so.
- `telemetry`: bounded process records and reported parent IDs, network observations, and timeline excerpts. Missing telemetry is not evidence that an action did not happen.
- `attackMappings`, `evidence`, `assessment`, optional `reportedAssessment`, and `analysis`: mapped technique IDs, coverage, severity and confidence, tool versions, timestamps, and remote profile/task provenance when present. Imported assessment and locally evaluated severity are separate. Unknown values stay unknown; timestamps without a zone retain the supplied clock text.
- **Benign recording** (Demo Suite 2.0). A CAPE-shaped JSON file with `recording: {kind: "benign-recording", recorder, recordedAt, note}` opens in the Sandbox with the provenance "Recorded benign session". MalTrace cannot verify that declaration. `demo.synthetic: true` takes precedence over it. The recorder writes this format: see DEMO.md.
- **Intelligence feed** (V44, imported in the threat intelligence workspace). A feed is a JSON file with these fields:
  - `schema: "maltrace/intel-feed-v1"`, plus `name`, `publisher` and `published` (YYYY-MM-DD);
  - `indicators`: `[{type, value, family?, confidence?, firstSeen?, reputation?, references?: [https URLs]}]`, where `type` is one of `SHA-256`, `SHA-1`, `MD5`, `IP address`, `Domain`, `URL`, `File path` or `Registry key`;
  - `families`: `[{name, aliases?, attackId?, references?}]`;
  - `vulnerabilities`: the report `vulnerabilities` format plus `advisories`, `mitigations` and `published`.

  STIX 2.1 bundles are also accepted: `indicator` patterns for file hashes, `ipv4-addr`, `domain-name`, `url` and `windows-registry-key`, with `indicates` relationships to `malware` names. Invalid entries are skipped and counted. Limits: 24 MiB per file, 20 feeds and 20,000 indicators per feed.
- Optional `yara` (V50): YARA rule matches, at most 300, as `[{rule, namespace, source, scope, target?, reference?, description?, meta?, strings?, tool?, rulesSha256?, scannedAt?}]`.
  - `source` is `cape` (read from a CAPE report), `local-scan` (Static Workbench) or `report`; `scope` is `sample`, `dropped file`, `payload`, `process dump` or `process memory`.
  - `strings`: up to 10 `{id ("$name"), offset ("0x…"), data}` per rule; `meta`: up to 12 text values. CAPE's `yara` and `cape_yara` lists are read from `target.file`, `dropped[]`, `procdump[]`, `procmemory[]` and `CAPE.payloads[]`.
  - YARA matches are evidence shown beside the similarity score; they are never scored. A rule that did not match is not evidence of absence.
- **Local YARA scan** (V50, Static Workbench → Layout → YARA scan). Choose your own rule file (UTF-8, at most 1 MiB, no `include` statements) and scan the opened file with the YARA or YARA-X tool configured in Settings. The browser sends `POST /api/yara` (`application/octet-stream`, header `X-MalTrace-Rules-Length`, body = rule bytes followed by the file bytes, file up to 20 MiB) to the local server only. The server copies both into a private temporary directory, runs `yr scan --output-format ndjson -m -s -e --disable-console-logs` or `yara -w -m -s -e`, removes the copies and returns at most 500 rules with up to 20 matched strings each. Results go through the local job queue and result cache. **Save PE inspection report** keeps them with the file's report. Rules are never downloaded.
- `analysis.integrity` (V41, file imports): `reportSha256` (SHA-256 of the imported file as received), `fileName`, `engineVersion`, `referenceVersion` and `originalPreserved`. The original file is kept in the browser's IndexedDB database `maltrace-originals`, up to 128 MiB in total; the oldest copies are evicted first. See METHODOLOGY.md.

Existing report files are still readable. Reimporting an export preserves its declared source metadata but does not reestablish the trust of a live retrieval. The PDF action prints a bounded human-readable view via the browser. JSON remains the exchange format.
