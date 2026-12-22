# 2-Minute Walkthrough Script — `cms-hipaa-hook-guard`

Target length: **1:50 – 2:00** (unlisted YouTube / Loom screen capture).
Setup: Terminal open inside `cms-hipaa-hook-guard` repo root with the virtual environment active, and a temp audit log/keypair so nothing echoes personal files:

```bash
D=$(mktemp -d); python3 receipt.py keygen --priv $D/key --pub $D/pub
export HOOK_GUARD_KEY_PATH=$D/key HOOK_GUARD_RECEIPT_LOG=$D/audit.jsonl
```

---

### 0:00 – 0:25 · Problem & Architecture (`README.md`)
> "A coding agent can send a member identifier to an outside host in one tool call, before any human sees it. Checking that call with another LLM just stacks probability on top of probability.
> This repo, `cms-hipaa-hook-guard`, puts a deterministic check in front of execution, as a Claude Code `PreToolUse` hook. No model sits in the decision."

### 0:25 – 0:55 · Live Block #1: Synthetic PHI Exfiltration (`HIPAA-MIN-NEC-01`)
Show running:
```bash
python3 guard.py < examples/payloads/deny_phi_exfil.json; echo "Exit code: $?"
```
> "When an MCP HTTP tool tries to POST a synthetic Medicare ID plus date of birth to an unapproved webhook, the hook exits `2` before the tool runs, citing `HIPAA-MIN-NEC-01`, which maps to `45 CFR 164.502(b)` and OWASP `LLM02` and `LLM06`. The receipt log records the payload's SHA-256, the host and the detector tags. The identifier itself is not in it."

### 0:55 – 1:25 · Live Block #2 & Agent Grants (`CMS-MKT-SINK-01` & `AGENT-IAM-SCOPE-01`)
Show running:
```bash
python3 guard.py < examples/payloads/deny_unapproved_sink.json; echo "Exit code: $?"
python3 guard.py < examples/payloads/deny_agent_tool.json; echo "Exit code: $?"
```
> "The same check covers Bash. A `curl` to a host that is not on the allowlist is denied, and so is one whose destination is hidden in a variable. And a named subagent can only use the tools its policy entry grants: this one may read, so its Bash call is denied."

### 1:25 – 1:55 · Clean Allow Path & Ed25519 Chain Verification (`CLEAN-ALLOW-01` + `receipt.py verify`)
Show running:
```bash
python3 guard.py < examples/payloads/allow_schema_check.json; echo "Exit code: $?"
python3 receipt.py verify examples/sample.jsonl --pubkey examples/demo_verify_key.b64
pytest -q
```
> "Ordinary work passes, and every ALLOW and DENY here is Ed25519-signed and SHA-256 chained. Change a receipt or remove one from the middle, and verification fails. Two limits, both in the README: a chain alone cannot show that the newest receipts were cut off, and the guard runs as the same user as the agent, so production needs a separate user or a remote signer. Repo and tests are linked below. Thanks."
