# Security & Responsible Use

This tool actively scans hosts, fingerprints services, queries vulnerability
databases, and can execute proof-of-concept checks inside a sandboxed
container against a target.

**Only use it against systems you own or have explicit, written authorization
to test.** Unauthorized scanning or exploitation of systems you do not own is
illegal in most jurisdictions.

## Design safeguards (not a substitute for real authorization)

- `--ack` / `ack` requires typing an explicit confirmation phrase before any
  target can be set. This is a self-declared acknowledgment, not a
  verification of legal authorization.
- Exploit verification runs inside an isolated Docker container
  (`--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges`,
  per-run network) rather than against the host system.
- A pattern-based guard (`guard_script`) rejects scripts containing
  destructive actions (filesystem wipes, reverse shells, account
  manipulation, out-of-scope network calls, etc.) before they reach the
  sandbox. This is a best-effort safety net, not a hard security boundary —
  do not rely on it alone.
- All tool calls and agent actions are written to `audit.jsonl` for
  after-the-fact review.

## Reporting a vulnerability in this project

If you find a security issue in the framework itself (not in a target you're
testing with it), please open a private security advisory on GitHub rather
than a public issue.
