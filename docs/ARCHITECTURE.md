# Architecture

## Blackboard

`Blackboard` is the shared state object all agents read from and write to.
Every mutator (`add_finding`, `add_verified`, `add_error`, `set_services`,
`add_web_tech`) is guarded by a `threading.Lock`, since `CveAgent` instances
run concurrently (one per discovered service, up to 4 at a time via
`ThreadPoolExecutor`).

Each parallel `CveAgent` actually operates on its own **sub-blackboard**
(a fresh `Blackboard` seeded with a read-only snapshot of existing findings),
and results are merged back into the main board through the thread-safe
`add_finding()`, which also deduplicates by CVE ID.

## Agent loop

`Agent.run()` implements a standard OpenAI function-calling loop: send
system prompt + current blackboard snapshot, let the model call tools,
feed results back, repeat until the model returns plain text or
`max_iterations` (10) is hit. Each concrete agent (`ReconAgent`, `CveAgent`,
`ExploitAgent`, `ReportAgent`) only has access to its own tool subset via
`AGENT_TOOLS`, so e.g. a `CveAgent` cannot invoke sandbox execution.

## Target resolution (`_current_target`)

`guard_script()` and `render_script()` need to know which host is currently
authorized, without every function needing an explicit parameter threaded
through the whole call stack. This is done via `threading.local()`
(`_TargetHolder`), set at the start of `Orchestrator.run()` (or by the CLI's
`target_context()` context manager) and cleared in a `finally` block. Using
thread-local rather than a plain global means multiple orchestrator runs on
different threads won't clobber each other's target.

## Exploit verification

`DockerSandbox` runs a candidate PoC script inside an isolated, resource
limited container:

- `--read-only` root filesystem, `/tmp` as tmpfs only
- `--cap-drop ALL`, `--security-opt no-new-privileges`
- `--memory 256m`, `--cpus 0.5`, `--pids-limit 50`
- A fresh bridge network created and torn down per run

Before anything reaches Docker, `guard_script()` rejects scripts matching
known destructive patterns (filesystem wipes, fork bombs, reverse shells,
account manipulation, out-of-scope network calls, obvious obfuscation blobs)
and requires the script to reference the target only via the `TARGET_HOST`
placeholder (substituted at render time, never hardcoded).

This is defense in depth, not defense in one layer: the guard catches
obviously bad scripts, and the container isolation limits blast radius if a
script slips through.

## Orchestrator flow

```
recon
  │
  ├─ no services found + retries left → retry recon
  ▼
cve (parallel per service)
  │
  ├─ no findings + retries left → back to recon
  ▼
exploit (optional, only if requested)
  │
  ├─ skipped if sandbox can't reach target
  ▼
report
```

`MAX_REPLAN_CYCLES` bounds the retry loop so a persistently unresponsive
target doesn't loop forever.

## CLI layers

- `core.py` — library + one-shot `pentest-swarm` CLI (argparse), no
  interactive state.
- `cli.py` — interactive shell (`pentest-agent`), keeps a `Blackboard` alive
  across commands. All state-changing operations are implemented once as
  `_act_*` methods returning strings; both the `do_*` command handlers and
  the natural-language `ask` agent call the same `_act_*` functions, so the
  LLM-driven agent has exactly the same capabilities (and restrictions) as
  the explicit commands — no privileged shortcut.
