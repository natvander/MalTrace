# Desktop readiness

MalTrace runs as a local web app: one Node.js process on `127.0.0.1` plus a Chromium-based browser tab. It has no installer, no auto-update, no npm dependencies and no build step. This page lists what a single-analyst desktop setup needs, where state is kept, and what has and has not been verified. Commands and settings are in [CONFIGURATION.md](CONFIGURATION.md). Trust boundaries are in [ARCHITECTURE.md](ARCHITECTURE.md).

## Requirements

| Item | Requirement | Notes |
|---|---|---|
| OS | Windows 10 or 11 for `start-maltrace.bat` | The server itself is plain Node.js. Other platforms are not part of release testing. |
| Node.js | 22.2 or later on `PATH` | The launcher refuses older versions. |
| Browser | Current Microsoft Edge or Google Chrome | Release tests use headless Edge. Firefox and Safari are not tested. |
| Optional tools | Ghidra 12.1.3 with a full JDK, objdump, capa, YARA or YARA-X (V50) | Only for local static analysis and local YARA scans. Everything else works without them. |
| Network | None | The app makes no external requests. CAPE and remote profiles are opt-in and restricted (see CONFIGURATION.md). |

## Starting and stopping

- Start: double-click `start-maltrace.bat` (or `node server/server.mjs`), then open `http://127.0.0.1:8765/`. The launcher does not open the browser itself.
- `start-maltrace.bat --check` resolves Node, Ghidra, the JDK and objdump without starting the server.
- Stop: close the console window or press Ctrl+C. No background service or scheduled task is installed.
- Port: set `MALTRACE_PORT` when 8765 is taken. The server binds only to `127.0.0.1` and rejects other `Host` headers, so it cannot be reached from the LAN.
- After updating files, restart the server: static assets are read once at startup.

## Where state is kept

| Location | Contents | Backed up by Settings → Backup |
|---|---|---|
| `MALTRACE_DATA_DIR` (default `~/.maltrace-v39`) `settings.json` | Resource and queue settings, trusted tool paths | Resource settings only. Tool paths are excluded. |
| Same directory | Remote report profiles; bounded Ghidra/objdump result cache (`cacheMiB`, 8–256 MiB) | No |
| Server memory only | CAPE and remote-profile tokens, CAPE session screenshots, the job queue | No. Lost on restart. |
| Browser `localStorage` (`maltrace.*` keys) | Report library, bookmarks, reviews, investigation cases, tab and Replay state, preferences | Presentation, processing mode, Compare view and code highlighting only |
| Browser IndexedDB `maltrace-originals`, `maltrace-screenshots`, `maltrace-code-index`, `maltrace-intel` | Original report bytes, saved PNG/JPEG screenshots, function indexes, local intelligence | No |

Browser data belongs to one browser profile on one origin (`127.0.0.1:<port>`). Changing the port or the browser profile shows an empty library. Clearing site data removes cases, reports and indexes. Export what you need to keep: reports from My library, cases through the report builder (JSON), and settings through Settings → Backup.

V52 keeps originals up to 128 MiB total and 400 files. Screenshots are limited to 64 MiB total, 40 report galleries, 24 MiB and 48 images per gallery, and 6 MiB per image. The oldest records are evicted first; the associated report and source references remain. The browser can also refuse writes or clear site storage. Videos and expired CAPE console sessions stay temporary. Reopening a saved CAPE or remote report without an imported original shows the saved telemetry excerpt.

The settings backup (`maltrace/settings-v1`, at most 32 KiB) never contains credentials, tool paths, remote profiles, reports or cases. Restore validates every field and is refused as a whole if one value is out of range.

## Resource use

Measured on the release machine (Windows 11, headless Edge 1280 px, nothing else running, three runs; see the V49 section of VERIFICATION.md):

| Measurement | Result |
|---|---|
| Server start to first output | 269–281 ms |
| Server resident memory after serving the page | 62–63 MiB |
| Page `load` event | 1.00–1.10 s |
| Compare heading visible after navigation | 2.64–2.76 s |
| JavaScript heap after garbage collection, idle on Compare | 3.2 MiB (5,232 DOM nodes) |
| JavaScript heap after a report export (from `tests/investigation.cjs`) | 10–26 MiB |

- Local analysis runs one job at a time by default (`concurrency` 1–2) with a timeout of at most 190 s. Uploaded executables are limited to 20 MiB.
- The browser process itself and the Ghidra/JDK processes are not included in these figures.

## Packaging status

- MalTrace is not packaged as a native app (no Electron, Tauri or Node single-executable build). Wrapping it would need the same loopback, `Host` and `Sec-Fetch-Site` checks and the CSP in `web/index.html` to stay in force.
- Printing to PDF uses the browser's print dialog. Only Chromium page layout was checked.
- There is no multi-user mode, login, or encryption at rest. Treat the data directory and browser profile like any other analyst workstation data.

## Not verified

- Live CAPE, remote HTTPS servers and real Ghidra output on malware samples.
- Native print dialogs and non-Chromium browsers.
- Behavior when browser storage is evicted under disk pressure. Cases report "Browser storage is full or unavailable" when a save fails and keep changes in memory only.
