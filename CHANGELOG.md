# Changelog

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
