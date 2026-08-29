# pentest-swarm

A multi-agent authorized pentest framework: recon → CVE analysis → sandboxed
exploit verification → report, orchestrated by LLM agents on a shared
blackboard, with both a one-shot CLI and an interactive natural-language
agent shell.

> ⚠️ **For authorized security testing only.** Only point this at systems you
> have explicit, written permission to test. See [SECURITY.md](SECURITY.md).

## Features

- **Multi-agent pipeline** — `ReconAgent` → `CveAgent` (parallel per service)
  → `ExploitAgent` (sandboxed verification) → `ReportAgent`, coordinated
  through a thread-safe `Blackboard`.
- **Sandboxed exploit verification** — PoC checks run inside a locked-down
  Docker container (`--read-only`, `--cap-drop ALL`, no privileged mode,
  isolated network per run) and are additionally screened by a
  destructive-payload guard before execution.
- **Re-plan loop** — if recon or CVE analysis comes back empty, the
  orchestrator automatically retries before giving up.
- **CISA KEV + NVD integration** — findings are cross-checked against the
  Known Exploited Vulnerabilities catalog, with rate-limited NVD lookups.
- **Two ways to drive it:**
  - `pentest-swarm` — one-shot CLI, runs the full pipeline and prints JSON.
  - `pentest-agent` — interactive shell with both explicit commands
    (`target`, `recon`, `cve`, `exploit`, `report`, `run`, `status`) **and**
    a natural-language `ask` command backed by LLM function-calling.
- **Audit trail** — every tool call and agent action is logged to
  `audit.jsonl`.

## Architecture

```
                 ┌───────────────┐
                 │  Orchestrator │
                 └───────┬───────┘
                         │
        ┌────────────────┼─────────────────┐
        ▼                ▼                  ▼
 ┌─────────────┐  ┌──────────────┐  ┌────────────────┐   ┌──────────────┐
 │ ReconAgent  │─▶│  CveAgent ×N │─▶│  ExploitAgent   │──▶│ ReportAgent  │
 │ (nmap, http)│  │ (NVD, KEV,   │  │ (Docker sandbox,│   │ (summary +   │
 │             │  │  ExploitDB)  │  │  guard-checked) │   │  remediation)│
 └─────────────┘  └──────────────┘  └────────────────┘   └──────────────┘
        │                │                  │                    │
        └────────────────┴────── Blackboard (shared, thread-safe)┘
```

## Installation

```bash
git clone https://github.com/<your-username>/pentest-swarm.git
cd pentest-swarm
pip install -e .
```

Requires:
- Python ≥ 3.10
- `nmap` and `searchsploit` on `PATH`
- Docker daemon running (only needed for exploit-verification)
- `OPENAI_API_KEY` environment variable set

```bash
export OPENAI_API_KEY="sk-..."
```

## Usage

### One-shot pipeline

```bash
pentest-swarm 10.10.10.5 --ports 80,443,22 --ack I-HAVE-AUTHORIZATION
pentest-swarm 10.10.10.5 --exploit --ack I-HAVE-AUTHORIZATION   # + sandbox verify
```

### Interactive shell

```bash
pentest-agent
```

```
(pentest) ack I-HAVE-AUTHORIZATION
(pentest) target 10.10.10.5 80,443,22
(pentest) recon
(pentest) cve
(pentest) findings
(pentest) exploit_mode on
(pentest) exploit
(pentest) report findings.txt
```

### Natural-language agent mode

```
(pentest) ask quét host 10.10.10.5 cổng 80,443,22 rồi phân tích CVE giúp em
    [agent -> set_target({'host': '10.10.10.5', 'ports': '80,443,22'})]
    [agent -> run_recon({})]
    [agent -> run_cve({})]
Đã quét xong host 10.10.10.5, phát hiện 3 service...
```

The agent can only call the same fixed set of actions available as CLI
commands (`set_target`, `run_recon`, `run_cve`, `run_exploit`, `run_report`,
`run_full_pipeline`, `get_status`, `get_findings`) — it cannot invent new
capabilities or bypass the authorization gate, guard checks, or sandbox.

## Project layout

```
src/pentest_swarm/
  core.py   # Blackboard, agents, tools, Orchestrator, DockerSandbox, guard
  cli.py    # interactive shell + natural-language agent (ask)
docs/
  ARCHITECTURE.md
tests/
```

## Limitations / known trade-offs

- The `--ack` flag is a self-declared confirmation, not a real authorization
  check — it does not replace a signed pentest authorization document.
- Target/CVE/sandbox data is sent to the OpenAI API for agent reasoning;
  consider a private/self-hosted model if testing under NDA.
- The destructive-payload guard is pattern-based and can be evaded by a
  sufficiently obfuscated script — it is a safety net, not a sandbox
  replacement (the Docker isolation is the real boundary).

## License

MIT — see [LICENSE](LICENSE).
