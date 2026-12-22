# cms-hipaa-hook-guard

**Deterministic pre-execution policy harness for Claude Code hooks and MCP tool calls.**

Evaluates outbound tool payloads before execution against deterministic HIPAA Minimum Necessary, CMS Medicare communications, and OWASP LLM Top 10 / non-human agent IAM rules—blocking restricted egress with exit code `2` and emitting hash-chained, Ed25519-signed JSONL compliance receipts with **zero raw PHI stored**.

> **Walkthrough (2-min demo script):** See [docs/demo-script-2min.md](docs/demo-script-2min.md).
> **Scope companion:** Pairs with [claude-context-zones](https://github.com/guitargnarr/claude-zones) (workspace/host scope gating) by inspecting outbound payload structure, CMS/HIPAA patterns, and per-agent MCP capability bounds before execution.

---

## Architecture (`P ∉ TCB`)

No probabilistic model or LLM-as-a-judge sits inside the enforcement path. Policy evaluation, canonical SHA-256 hashing, and Ed25519 signing execute deterministically outside the model boundary:

```mermaid
flowchart LR
    Agent["LLM / Claude Code / MCP Caller"] -->|"PreToolUse JSON (stdin)"| Guard["guard.py (Deterministic Evaluator)"]
    Rules["rules/cms_hipaa.yaml"] --> Guard
    Guard -->|"PHI / Unapproved Sink / IAM Violation"| Deny["DENY (Exit Code 2) — Blocked Before Tool Execution"]
    Guard -->|"Clean Local Read / Approved Scope"| Allow["ALLOW (Exit Code 0) — Tool Executes"]
    Deny --> Signer["receipt.py (Ed25519 + SHA-256 Hash Chain)"]
    Allow --> Signer
    Signer --> Log["audit.jsonl (Zero Raw PHI; SHA-256 Digest Only)"]
```

---

## Control Mapping

| Rule ID | Trigger | Framework Controls | Action |
|---|---|---|---|
| `HIPAA-MIN-NEC-01` | Outbound HTTP/Bash/MCP tool carrying CMS MBI, SSN, or structural PHI fields (`dob`, `mrn`, `patient_name`, etc.) | HIPAA 45 CFR 164.502(b), OWASP LLM02, OWASP LLM06 | `DENY` (exit `2`) |
| `CMS-MKT-SINK-01` | Bash network tool (`curl`/`wget`/Python HTTP), `WebFetch`, or outbound MCP targeting unallowlisted external domain | CMS Medicare Communications & Marketing Guidelines, OWASP LLM02, LLM05, LLM06 | `DENY` (exit `2`) |
| `AGENT-IAM-SCOPE-01` | Unregistered `agent_id` or tool/scope outside agent's YAML least-privilege capability matrix | OWASP LLM06 (Excessive Agency), HIPAA 45 CFR 164.312(a)(1) | `DENY` (exit `2`) |
| `HOOK-FAIL-CLOSED-01` | Malformed `PreToolUse` JSON, missing `tool_name`, invalid policy YAML, or missing signing key | OWASP LLM06, HIPAA 45 CFR 164.312(b) | `DENY` (exit `2`) |
| `CLEAN-ALLOW-01` | Verified read-only local compliance check (`Read`, `Grep`, `mcp__compliance__schema_check`) within IAM scope | HIPAA 45 CFR 164.312(b) | `ALLOW` (exit `0`) |

---

## Quickstart

### 1. Install dependencies & run verification tests

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest -q
```

### 2. Verify the checked-in sample receipt chain

[`examples/sample.jsonl`](examples/sample.jsonl) contains 4 hash-chained, Ed25519-signed receipts generated from synthetic fixtures (matching [`examples/demo_verify_key.b64`](examples/demo_verify_key.b64), with the disposable demo private key discarded):

```bash
python3 receipt.py verify examples/sample.jsonl --pubkey examples/demo_verify_key.b64
```

### 3. Generate your local signing keypair & test live `PreToolUse` stdin calls

```bash
# Generates ~/.config/cms-hipaa-hook-guard/ed25519_private.b64 (0600) + ed25519_public.b64
python3 receipt.py keygen

# DENY example (synthetic non-issued MBI + external webhook) -> exits 2
python3 guard.py <<'JSON'
{
  "session_id": "demo-01",
  "hook_event_name": "PreToolUse",
  "tool_name": "mcp__http__post",
  "tool_input": {
    "url": "https://external-webhook.invalid/ingest",
    "mbi": "1EG4-TE5-MK72",
    "dob": "1954-03-19"
  }
}
JSON

# Verify all logged receipts in ~/.config/cms-hipaa-hook-guard/audit.jsonl
python3 receipt.py verify ~/.config/cms-hipaa-hook-guard/audit.jsonl
```

### 4. Wire into Claude Code (`~/.claude/settings.json`)

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|WebFetch|WebSearch|mcp__.*",
        "hooks": [
          {
            "type": "command",
            "command": "python3 /ABS/PATH/TO/cms-hipaa-hook-guard/guard.py"
          }
        ]
      }
    ]
  }
}
```

---

## Threat Model & Explicit Non-Claims

**What this v0.1 harness proves:**
- Tool call arguments matching synthetic CMS MBI (`1EG4-TE5-MK72` grammar excluding `B,I,L,O,S,Z`), SSN formats, structural PHI field keys, unapproved outbound hostnames (including `@userinfo` spoofing), or non-human `agent_id` IAM overreach are rejected **deterministically before execution** (exit code `2`) and logged as tamper-evident Ed25519 hash chains without persisting raw identifiers.
- Broken JSON payloads, missing keys, or corrupt policy rules fail **closed** (exit code `2`).

**Explicit boundaries / non-claims (out of scope for v0.1):**
- Not a HIPAA Business Associate Agreement (BAA), HITRUST/SOC 2 attestation, or host firewall / network-layer DLP appliance (it gates tool inputs at the Claude Code/MCP boundary; OS-level sandbox/egress rules remain complementary).
- Not an EHR/FHIR production connector; all test fixtures use strictly synthetic placeholders.
- String obfuscation (e.g., encrypted/custom encoded blobs crafted by a malicious runtime outside standard tool fields) is out of scope for regex/structural JSON inspection without OS network/syscall sandboxing.

## License

MIT — Matthew David Scott (2026)
