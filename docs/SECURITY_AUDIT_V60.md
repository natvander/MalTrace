# Security audit V60

Scope: the MalTrace source tree at V60 (`server/`, `web/`, `tools/`, `ghidra/`), run on Windows 11 with Node.js 24.19.0 and headless Edge. Method: source review, bounded regression tests in temporary data directories, harmless fixtures and loopback mock services. No malware was executed, no external service was contacted, and nothing outside the MalTrace working tree and its temporary directories was touched.

Guidance: OWASP ASVS 4.0.3 requirement IDs are cited where a requirement applies (ASVS 5.0 renumbers them; recheck the mapping before citing 5.0). Passing tests show that the tested controls behave as tested; they do not establish that MalTrace is free of vulnerabilities.

## 1. Threat model

### Architecture and trust boundaries

```
 Analyst's browser (same user)                         Local machine
 ┌──────────────────────────────┐   loopback HTTP    ┌──────────────────────────────┐   spawn (no shell; cmd /c only for
 │ index.html + classic scripts │ ─────────────────▶ │ server/server.mjs 127.0.0.1  │ ─▶ the Ghidra .bat, checked args)
 │ localStorage / IndexedDB     │ ◀───────────────── │ settings + cache in          │     Ghidra · JDK · objdump · YARA
 │ (reports, cases, originals)  │                    │ MALTRACE_DATA_DIR (0600/0700)│
 └──────────────────────────────┘                    └──────────────┬───────────────┘
        ▲ untrusted: imported report JSON,                          │ HTTPS (private IPv4 only)
        │ STIX/feeds, screenshots, settings backups                 ▼
        │                                                   CAPE / CAPE-compatible remote server (untrusted responses)
```

| Boundary | Untrusted input | Main controls |
|---|---|---|
| Other web origins → local server | Cross-site requests, framing, DNS rebinding | Bind to 127.0.0.1; exact `Host` match; `Sec-Fetch-Site` must be `same-origin` or `none`; `Origin` and content type checked on every POST; no CORS headers; V60 `X-Frame-Options: DENY`, `frame-ancestors 'none'` |
| Browser ← report content | CAPE/MalTrace JSON, STIX and MalTrace feeds, settings backups, images | Schema validation and bounds (`report-schema.js`, `intel-workspace.js`, `sandbox-workspace.js`); text-only rendering (no `innerHTML`, `eval` or `new Function` in the frontend); links only for `https://`; indicators defanged; CSP without `unsafe-eval` |
| Server ← uploads | Executables, YARA rules, byte windows | Size limits checked from `Content-Length` and while reading; PE header check; YARA rules UTF-8 ≤ 1 MiB without `include`; temporary directories per job, removed afterwards |
| Server → external tools | Arguments and environment | `spawn` with argument arrays; Windows batch launcher only through `cmd /d /s /c` with every argument checked by `safeCmdArg`; filtered environment; per-job timeout, output cap, process-tree kill |
| Server → CAPE / remote servers | URLs and responses | Remote profiles: HTTPS on private IPv4 in dotted decimal only (loopback only with `MALTRACE_REMOTE_LOOPBACK=1` for mocks); `redirect: 'error'`; bounded reads; responses containing the token are rejected; tokens stay in server memory and are never echoed |
| Local configuration | Tool paths, remote profiles | Changing tool paths or remote profiles needs the configuration code printed in the server terminal |
| Browser storage | Corrupted or hostile stored data | Versioned keys, validation on read, bounded IndexedDB stores; tested with six corruption patterns (V56) |
| Evidence and export | Report originals, screenshots, exports | SHA-256 recorded at import and re-verified before reopening or download; CSV exports escape formula prefixes; JSON exports carry provenance |

Out of scope by design: other processes running as the same OS user (they can read the same files and reach loopback), and the external tools themselves (MalTrace starts them; it does not sandbox them, as `analyzerEnv` notes).

## 2. Confirmed findings

### F1. YARA rule `include` check bypassed by a leading comment

| | |
|---|---|
| Affected | `server/yara.mjs`, `checkYaraRules` (line 23 before the fix) |
| Root cause | The check `/^\s*include\s+"/m` only matched `include` at the start of a line. YARA allows comments between tokens, so `/* note */ include "C:/path/x.yar"` passed. A regex covering comments would have been open to catastrophic backtracking on crafted input. |
| Potential impact | A rule file the analyst chooses to scan could make the local YARA tool read another file the analyst did not choose, including, on Windows, a UNC path (which would open an outbound SMB connection). Whether the installed YARA or YARA-X binary follows such an include was **not** tested; no network or UNC path was used. Requires the analyst to scan a crafted rule file. |
| Severity | Low. CVSS 3.1 `AV:L/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N` = 3.3 (local file delivered to the analyst, user interaction, limited disclosure). |
| Remediation | `hasYaraInclude()`: a linear scanner that, for every `include` token, skips whitespace, block and line comments (jumping to precomputed comment ends) and rejects a following quoted path. A rule string that merely contains such text is also rejected (the safe direction). |
| Verification | `tests/security-v60.cjs`: plain, comment-prefixed, line-comment-separated and tab-separated includes are rejected; ordinary rules, an identifier containing "include" and a trailing comment are accepted; 110,000 repeated `include/*` and 130,000 `include` tokens are checked in about 70 ms. `tests/yara.cjs` still passes. |
| Remaining | Rejects some legitimate rules whose strings contain `include "…"`. Does not inspect what the YARA binary itself does with other directives. |

### F2. No HTTP-level anti-framing or referrer policy

| | |
|---|---|
| Affected | `server/server.mjs`, response headers (request handler) |
| Root cause | The page's CSP is a `<meta>` element, which cannot carry `frame-ancestors`; no `X-Frame-Options` or `Referrer-Policy` header was sent. |
| Potential impact | Clickjacking of the dashboard in a browser that does not send Fetch Metadata. Current Chromium, Firefox and Safari send `Sec-Fetch-Site: cross-site` for a cross-site frame, which the server already rejects (403), so no exploitable path was demonstrated. |
| Severity | Informational (hardening; no CVSS, no demonstrated vulnerability). ASVS V14.4.6, V14.4.7. |
| Remediation | Every response now carries `X-Frame-Options: DENY`, `Content-Security-Policy: frame-ancestors 'none'` and `Referrer-Policy: no-referrer`. The `<meta>` CSP is unchanged. |
| Verification | `tests/security-v60.cjs` checks the headers on the page, a script and an API response. |

No other weakness was confirmed. Two defects found during the V56–V59 cycle were functional, not security issues (see VERIFICATION.md).

## 3. Controls reviewed and verified

| Area (ASVS 4.0.3) | Review result | Verified by |
|---|---|---|
| Cross-site scripting (V5.3.3, V14.4.3) | No HTML sinks in the frontend; all report text is set as text nodes; `href` is assigned only from `https://` values that were validated (`ivUrl`, finding references) or from constants | Source search (`innerHTML`, `insertAdjacentHTML`, `outerHTML`, `document.write`, `eval`, `new Function`: none); `tests/security-v60.cjs` (CSP without `unsafe-eval`) |
| Command injection (V5.3.8) | Argument arrays without a shell; the only `cmd /c` path quotes each argument and rejects `" % ! ? ^ & \| < > ( )` and line breaks; RVAs and addresses are hex-validated before use | Source review; `tests/server-hardening.cjs` (fake Ghidra launcher) |
| Path traversal (V12.3.1) | Static files are served only from exact in-memory maps built at startup; uploads are written to fresh `mkdtemp` directories under fixed names | `tests/security-v60.cjs` (11 traversal and encoding variants: never a file) |
| SSRF (V5.2.6, V12.6.1) | Remote and CAPE URLs: HTTPS, private IPv4 in standard dotted decimal, fixed `/apiv2/` path, redirects refused | `tests/security-v60.cjs` (14 variants: public, link-local, loopback, integer, hex, octal, IPv6, hostname, userinfo, path change, bad port, `file:`, plain HTTP — all rejected because of the URL) |
| CSRF (V13.2.3) | Every POST requires the dashboard `Origin` and a non-simple content type | `tests/security-v60.cjs`, `tests/reliability.cjs` |
| DNS rebinding | Exact `Host` match (`127.0.0.1:<port>`; `localhost` and other ports refused) | `tests/security-v60.cjs` (5 Host variants) |
| Prototype pollution | Server: settings keys must be own keys of fixed tables (`Object.hasOwn`); `__proto__` from `JSON.parse` is an ordinary key and changes nothing. Browser: stored data is validated on read | `tests/security-v60.cjs`; `tests/workspace-audit.cjs` (stored `__proto__` payload) |
| Resource exhaustion (V12.1.1) | Declared and streamed sizes bounded; one analysis at a time with a timeout; bounded queues, caches, IndexedDB budgets; virtualized long tables | `tests/local-services.cjs`, `tests/reliability.cjs`, `tests/security-v60.cjs` (8 KiB settings bound, 30 MiB declared upload refused), `tests/workspace-audit.cjs` |
| Unauthorized local API access | Tool paths and remote profiles need the terminal configuration code | `tests/security-v60.cjs`, `tests/reliability.cjs` |
| Sensitive information exposure | Tokens never returned; responses that contain the token are rejected; errors outside `AppError` become a generic message; analysis errors carry no local paths | `tests/security-v60.cjs`, `tests/reliability.cjs`, `tests/server-hardening.cjs` |
| Unsafe file handling | PE header check; ZIP screenshot archives parsed with bounded sizes and frame counts; images checked by signature and dimensions | `tests/sandbox-artifacts.cjs` |
| Evidence integrity | SHA-256 of report originals and screenshots, re-verified before use | `tests/evidence-persistence.cjs`, `tests/compare-explain.cjs` |
| Dependency security (V14.2.1) | No runtime npm dependencies. Playwright is a test-only tool. Bundled ATT&CK data is checked against recorded SHA-256 digests. Ghidra, the JDK, objdump, CAPA and YARA are installed and updated by the analyst; MalTrace reports their versions but does not patch them | Source review; `start-maltrace.bat --check` |

## 4. Remaining risks and limitations

- The external tools run with the analyst's account and network access; MalTrace does not isolate them. Analyse untrusted files in a dedicated VM.
- Same-user local processes are trusted: they can call the loopback API (the configuration code protects only path and profile changes) and read the data directory.
- The browser stores reports, cases and originals unencrypted in its profile.
- A legitimate YARA rule that contains the text `include "…"` inside a string is refused.
- Not tested: live CAPE, real CAPA, real remote HTTPS servers, browsers without Fetch Metadata, and whether YARA/YARA-X follow includes or UNC paths.
- This audit is a source review plus targeted tests by the developers' own tooling. It is not a penetration test or an independent review.
