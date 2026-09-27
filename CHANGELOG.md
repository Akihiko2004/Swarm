# Changelog

## v0.8.0

**Major feature: `pentest` command — autonomous AI pentest agent.**

New module `pentest_agent.py` adds `PentestMasterAgent`, replacing the
manual command-by-command workflow with a single command that autonomously
runs the full pentest methodology on a target.

### Architecture

Where the previous design used separate, fixed-phase agents
(`ReconAgent` → `CveAgent` → `ExploitAgent` → `ReportAgent`) called in
a predetermined sequence by a thin orchestrator, `PentestMasterAgent` is
a single unified agent with access to **all tools at once** and its own
decision loop. It decides what to do next based on what it has found so
far — adapting to each target rather than following a script.

### Tools available to the master agent

All recon, vuln, and verify tools, plus four new agent-layer tools:
- `record_finding(title, severity, confidence, affected, cve, evidence, remediation)` —
  explicitly records a finding with structured metadata including remediation
  guidance; stages into both `self._full_findings` (for the report) and
  `board.findings` (for the dashboard).
- `request_exploit_approval(cve, description, risk_level)` — asks the
  operator for confirmation before any sandbox run; without approval the
  agent skips exploit verification rather than proceeding unilaterally.
- `finalize_report(executive_summary, conclusion, methodology_notes)` —
  generates a structured Markdown report sorted by severity, with evidence,
  remediation guidance, and a KEV indicator.
- `run_in_sandbox` — same sandboxed Docker verification as before, but now
  gated behind `request_exploit_approval` in the agent's system prompt.

### New `pentest` CLI command

```
(pentest) pentest localhost 3000
(pentest) pentest https://target.ctf.ae
```

The agent runs through the full OWASP Testing Guide–inspired sequence:
recon → enumeration → vuln analysis → (operator-approved) verify → report.
At each step it prints what it is doing in real time (icons, tool names,
key results). It asks the operator before any sandbox run and offers to
save the report to a file at the end.

The previous manual commands (`recon`, `cve`, `exploit`, `webscan`, etc.)
still work for step-by-step control when needed.

## v0.7.1

Three fixes found immediately from real-world testing against OWASP
Juice Shop (Angular SPA on localhost:3000).

- **Fix (false positive flood):** `discover_endpoints` reported 200 for
  every path (`/.env`, `/.git/HEAD`, `/actuator`...) because Angular's
  client-side routing returns `index.html` (same content, same size) for
  all routes that don't match a real server route. Now fetches a baseline
  response for the root URL and filters out any 200 with Content-Type
  `text/html` and size within 5% of baseline — these are SPA catch-all
  redirects, not real endpoints.
- **Fix (findings silently dropped):** `webscan` tool results were
  processed by the agent LLM but never auto-staged into `board.findings`
  — only `cpe_lookup` had an auto-stage hook in `Agent.run()`. Added the
  same hook for `webscan` so JS library CVEs survive even if the agent
  crashes or forgets to include them in its final summary.
- **Fix (JS libs missed in bundled SPAs):** Angular/React/Vite apps
  bundle all JS into hash-named files (`main.abc123.js`) listed in the
  HTML. The filecontent scan already works for those, but when the HTML
  parse misses some, common bundle paths (`/main.js`, `/vendor.js`,
  `/chunk-vendors.js`...) are now also probed directly so version strings
  in bundled files have another chance to be scanned.

## v0.7.0

New module `webscanner.py` — web-application layer scanning to complement
the network/service-level pipeline. Trigger: OWASP Juice Shop (and most
modern web apps) deliberately hide their `Server`/`X-Powered-By` headers
and have no meaningful NVD CPE, so the existing recon→CVE pipeline always
returned zero findings for them. Their real vulnerability surface is
client-side JS libraries (jQuery, Angular, lodash...) and exposed
endpoints — detectable only by inspecting the app itself.

### New: `webscan` command + tool

Three checks per URL, all in one call:

1. **JS library fingerprinting (Retire.js-style)** — fetches the target's
   HTML, collects `<script>` URLs, scans each JS file's content against
   the live [Retire.js DB](https://github.com/RetireJS/retire.js). Detects
   by filename pattern and file content (version string extraction).
   Returns matched lib + version + applicable CVEs/severity. The Retire.js
   DB is cached for 24h.

2. **Security header audit** — checks for missing hardening headers (CSP,
   HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy,
   Permissions-Policy) and leaking info headers (Server, X-Powered-By,
   X-AspNet-Version...).

3. **Passive endpoint discovery** — probes ~30 commonly exposed paths
   (`/.env`, `/.git/HEAD`, `/api-docs`, `/swagger.json`, `/actuator`,
   `/graphql`, `/admin`, `/phpinfo.php`...) and reports any that return
   non-404/non-403 responses.

CLI:
- New `webscan [url]` command — auto-builds URL from current target if
  omitted; renders results as colored rich tables (security headers,
  endpoints, vuln JS libs); stages CVE findings into `board.findings`.
- `recon` now calls `webscan` automatically after `http_probe` confirms
  a live web service.
- `ask` agent can request `webscan` as a tool.

Fixed while writing tests:
- `_parse_version("garbage")` returned `()` instead of `(0,)` when no
  digits were found — comparison against `(0,)` then failed silently.

## v0.6.1

- **Fix:** `validate_host` required a full FQDN (at least one dot, with
  the final label alpha-only, approximating a TLD), rejecting perfectly
  valid single-label hostnames like `localhost`, `printer`, or `dc01` —
  common targets for internal/lab pentesting. Now accepts both
  single-label hostnames and multi-label FQDNs, while still restricting
  to safe characters (alphanumeric, hyphen, dot) and rejecting a leading
  `-` (command-injection guard, unchanged).

## v0.6.0

UI/UX pass on the interactive shell — no functional pipeline changes,
purely presentation and a new export feature.

- **UI:** shell now uses `rich` for colored, formatted output:
  - Startup banner and `(pentest)` prompt are now colored.
  - `status` renders as a bordered dashboard panel, with findings broken
    down by severity (critical/high/medium counts).
  - `findings` renders as a color-coded table (red/yellow/green by CVSS
    band) sorted by severity, instead of raw JSON.
  - `recon`, `cve`, `exploit`, `report`, `run`, and `ask` show a spinner
    while the underlying (often slow, 10-60s) operation runs, so the
    shell no longer looks frozen.
  - `ask` mode's tool-call trace is now dimmed/colored instead of plain
    `[agent -> ...]` text.
- **Feature:** new `export <file>` command (and `export_results` tool for
  `ask` mode) writes the full session (services, findings, verified
  exploits, errors) to a file — Markdown (`.md`, human-readable report
  with a findings table) or JSON (any other extension, machine-readable).
- Added `rich>=13.0` as a dependency.
- Note: the plain-text `_act_*` methods used internally by `ask` mode are
  unchanged (no ANSI/markup) — coloring is applied only at the `do_*`
  command layer, so LLM-facing text stays clean.

## v0.5.1

**Regression from v0.5.0.** Testing against `example.com` (fronted by
Cloudflare) produced 22 "findings" with high CVSS scores — but they were
false positives: CVEs from completely unrelated products (e.g. a Django
CVE) matched via an overly broad keyword search like "cloudflare" or
"proxy" against a banner that isn't a real versioned product (Cloudflare
deliberately hides the real backend). v0.5.0's auto-staging fix applied
to *both* `nvd_lookup` and `cpe_lookup` results — but only `cpe_lookup`
(CPE-based matching) is precise enough to auto-stage safely; `nvd_lookup`
is free-text search and can match irrelevant CVEs when the agent searches
with an overly generic keyword.

- **Fix:** auto-staging of high-severity findings (introduced in v0.5.0)
  now only applies to `cpe_lookup` results, never `nvd_lookup`. The
  crash-survival benefit from v0.5.0 is preserved (CPE-based findings
  still survive a later unrelated agent crash); the false-positive-flood
  risk from broad keyword search is removed.
- Added `CVE_PROMPT` guidance recognizing generic CDN/proxy/WAF banners
  (no specific version, no CPE) as not analyzable by version-based CVE
  lookup at all — the agent should return `[]` and note that the real
  backend is hidden, instead of searching generic terms and reporting
  whatever CVEs happen to match the word "proxy" or similar.
- Added a regression test confirming `nvd_lookup` results never get
  auto-staged into `board.findings`, alongside the existing test
  confirming `cpe_lookup` results do.

## v0.5.0

Confirmed v0.4.1's `cpe_lookup` fix works against a real target: it found
CVE-2024-6387 (regreSSHion, CVSS 8.1, public_exploit: true) correctly.
But the finding never made it into `board.findings` — audit log showed
the agent crashed on a later, unrelated tool call before it could produce
its final JSON summary.

- **Fix (data-loss bug):** `board.findings` was only ever populated from
  a `CveAgent`'s final JSON text output. If anything went wrong *later*
  in that agent's run — even something unrelated to the real finding,
  like a malformed `kev_check` call — the entire run's results were lost,
  discarding CVEs that had already been genuinely found via `cpe_lookup`/
  `nvd_lookup` moments earlier. High-severity results (CVSS >= 7 or
  `public_exploit: true`) are now staged directly into `board.findings`
  as soon as the tool call returns, the same pattern already used for
  `board.services` (v0.3.0) — no longer dependent on the agent finishing
  cleanly.
- **Fix:** `tool_kev_check` was missing the `headers=HEADERS` (custom
  User-Agent) that every other HTTP call in the codebase sets, causing
  CISA's KEV feed request to sometimes get blocked/challenged and return
  a non-JSON response — surfacing as a confusing `Expecting value: line 1
  column 1` error on every call. Added the header and `raise_for_status()`
  for clearer errors on non-200 responses.
- Added a regression test simulating exactly this failure mode (tool
  succeeds with a real finding, then the next LLM call raises) to make
  sure the finding survives.

## v0.4.1

Confirmed via audit log that v0.4.0's CPE fix works correctly — `cpe_lookup`
on a real target's OpenSSH CPE returned 20 real CVE IDs including
CVE-2024-6387 (regreSSHion). Follow-up fixes found while watching the
agent consume that result:

- **Fix (efficiency/reliability):** `cpe_lookup` used to return a bare
  list of CVE IDs, forcing the agent to call `nvd_lookup` separately for
  *each* ID to get CVSS/description — 20 matched CVEs meant 20 extra
  requests, which is slow and risks hitting free-tier rate limits again
  (see v0.3.1). `cpe_lookup` now returns full details (cve, cvss,
  description, public_exploit, references) in one call, using the same
  extraction/ranking logic as `nvd_lookup` (deduplicated into a shared
  `_extract_cve_entries()` helper).
- **Fix (real bug, pre-existing):** the `public_exploit` flag compared
  reference tags case-sensitively against `"exploit"`, but NVD tags this
  as `"Exploit"` (capital E) — the check could never actually match real
  data, so `public_exploit` was always `False` regardless of ground
  truth. Now does a case-insensitive comparison. Caught by a new unit
  test for `cpe_lookup`'s output.
- Added guidance to `CVE_PROMPT` to return an empty array `[]` when no
  candidates are found, instead of a placeholder entry with null fields
  (observed once in the wild — `[{"cve": null, ...}]` — which isn't a
  valid finding and would break downstream consumers expecting real CVE
  IDs).

## v0.4.0

**Detection-quality fix, not just a bug fix.** Real-world testing against
a CTF target running OpenSSH 9.6p1 returned zero CVE candidates despite
that version range being affected by the well-known CVE-2024-6387
("regreSSHion") RCE. Root cause: `nvd_lookup` does plain keyword text
search, which cannot match CVEs described as version *ranges* ("affects
OpenSSH before 9.8p1") since the description text never contains the
literal running version string. NVD's CPE-based matching handles ranges
correctly and is the right tool for this — but the existing `cpe_lookup`
only accepted CPE 2.3-formatted strings, while `nmap` emits CPE 2.2 URI
bindings (`cpe:/a:vendor:product:version`), so every CPE nmap discovered
was rejected as "malformed" and never actually used.

- **Fix:** added `_normalize_cpe()` to convert nmap's CPE 2.2 output into
  proper 13-field CPE 2.3 strings before querying NVD; `cpe_lookup` now
  accepts both formats.
- **Fix:** `CVE_PROMPT` now explicitly instructs the agent to try
  `cpe_lookup` first whenever a CPE is available from recon, using
  `nvd_lookup` as a keyword-based supplement rather than the primary
  method — since keyword search alone systematically misses range-based
  CVEs like regreSSHion.
- Added unit tests for CPE 2.2→2.3 normalization (including a padding
  edge case caught during testing: the first implementation produced a
  12-field string, one field short of the required 13).

## v0.3.2

- **Fix (UX):** `target` rejected anything that wasn't a bare hostname/IP,
  so pasting a full challenge URL (e.g.
  `https://398a07d83d5a1278.chal.ctf.ae`, common for CTF platforms) failed
  with "Invalid hostname" instead of just working. `target` now accepts a
  full URL, strips the scheme/path/query, and — if the URL includes an
  explicit port and no `ports` argument was given — uses that port
  automatically.

## v0.3.1

Confirmed via audit log that CVE analysis was actually working correctly
(genuine zero-result NVD lookups for "nginx 1.28.0" — a recent version
with no matching public CVE, not a bug). The real issue surfaced only
when the agent broadened its search to the bare keyword "nginx", which
returned up to 50 results (including irrelevant CVEs from 2009) and blew
past small free-tier token-per-minute limits on some providers (e.g. Groq
free tier: 8000 TPM for some models), aborting the CVE phase mid-run with
a 413 error.

- **Fix:** `tool_nvd_lookup` now truncates descriptions to 120 chars
  (was 200), keeps only 1 reference per CVE (was 3), and caps the
  returned list to the 15 most relevant entries (sorted by public-exploit
  status then CVSS score) regardless of how many the model requested —
  bounding payload size so broad keyword searches don't blow small
  free-tier token budgets.
- Added guidance to `CVE_PROMPT`: stop after 2-3 specific version-keyword
  attempts with no results instead of broadening to a generic product
  name, since "no CVE found for this exact version" is a valid, common
  outcome — not a reason to keep searching more aggressively.

## v0.3.0

Root cause finally confirmed via the new `result:<tool>` audit logging
from v0.2.1: `nmap_scan` was genuinely returning `{}` against a real
target (some hosts rate-limit/block nmap's version-detection probes
specifically while still answering plain HTTP requests normally), while
`http_probe` was correctly getting a real `200` response with a `Server`
header. The reported `nginx/1.28.0` across multiple runs was real data
from `http_probe`, not model hallucination — but `board.services` only
ever got populated from `nmap_scan` results, so a successful `http_probe`
with a failed `nmap_scan` still left the CVE phase blocked with "chua co
service nao".

- **Fix:** `parse_nmap_xml` used to silently drop any port that nmap
  marked `open` but couldn't identify a service/version for — the port
  simply vanished from the results instead of being recorded as
  "open, service unknown". It now records these ports too.
- **Fix:** a successful `http_probe` (i.e. one that got a real HTTP status
  code back) is now also merged directly into `board.services` for the
  probed port, independent of whether `nmap_scan` found anything. This
  means recon no longer fully depends on nmap's version-detection probes
  succeeding — a plain HTTP response is now enough to unblock the CVE
  phase.
- Added a regression test reproducing the exact real-world scenario
  (`nmap_scan` → `{}`, `http_probe` → real 200 + Server header) to make
  sure `board.services` ends up populated either way.

## v0.2.1

- **Debug/observability:** `audit.jsonl` previously only logged tool *call*
  parameters, never the *result* a tool returned. This made it impossible
  to tell whether `nmap_scan` genuinely failed/returned unexpected data, or
  whether the merge-into-`board.services` logic itself was broken, when
  `board.services` stays empty after a recon that appears to succeed in the
  agent's text summary. Every tool call's result (truncated to 400 chars)
  is now logged as `result:<tool_name>`.

## v0.2.0

Batch of fixes found while debugging real usage against an HTB-style
non-standard-port target with Gemini/Groq as the LLM provider.

- **Fix (critical):** `board.services` and `board.web_tech` were never
  actually populated. `Blackboard.set_services()`/`add_web_tech()` existed
  but nothing called them — `nmap_scan`/`http_probe` results were only ever
  visible to the LLM mid-conversation, never persisted. This meant the CVE
  phase always saw an empty service list even right after a successful
  recon. Now `Agent.run()` automatically merges `nmap_scan` results into
  `board.services` and `http_probe` results into `board.web_tech` as soon
  as the tool call returns.
- **Fix:** `Blackboard.to_context()` never exposed the user-specified
  `ports` field to the agent, so `ReconAgent` had no way to know which port
  to scan and guessed common web ports (80/443/8080/8443) instead — missing
  non-standard ports (e.g. CTF/HTB-style high ports) entirely. Context now
  includes `target_ports`, and `RECON_PROMPT` requires the agent to use it
  verbatim when set.
- **Fix:** assistant messages were re-sent via `msg.model_dump()`, which
  includes newer OpenAI SDK fields (e.g. `annotations`) that stricter
  providers like Groq reject with `400: property 'annotations' is
  unsupported`. Messages are now sanitized to `role`/`content`/`tool_calls`
  only before being appended back to the conversation.
- **Fix:** removed `tool_choice="required"` (introduced to stop models from
  refusing to call tools) — it broke Gemini's OpenAI-compatible endpoint
  with a `400: Value is not a struct: null` error regardless of model
  version. Tool-calling compliance is now driven entirely by the
  `AUTH_CONTEXT` block prepended to every agent's system prompt.
- **Feature:** LLM provider is now configurable via `LLM_API_KEY` /
  `LLM_BASE_URL` / `LLM_MODEL` env vars (falls back to `OPENAI_API_KEY` +
  OpenAI defaults), so Gemini, Groq, or any other OpenAI-compatible
  endpoint can be used without code changes.
- **Fix:** `self._llm = OpenAI()` in `cli.py`'s `__init__` crashed the
  shell on startup if no API key was set, even before running any command.
  Now uses the shared lazy `core.get_client()`.
- Added `version` command and version string in the shell's startup
  banner so it's easy to confirm which build is actually running.

## v0.1.0

Initial release: Blackboard-based multi-agent pipeline (Recon → CVE →
Exploit-verify → Report), Docker sandbox for exploit verification,
destructive-payload guard, one-shot CLI (`pentest-swarm`) and interactive
shell with natural-language agent mode (`pentest-agent`).
