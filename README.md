# cms-hipaa-hook-guard

**A Claude Code / MCP pre-execution hook that blocks synthetic PHI exfiltration, unapproved egress and agent privilege overreach before the tool runs, and writes an Ed25519-signed, hash-chained receipt for every decision. Rules map to HIPAA, CMS and the OWASP LLM Top 10.**

![A tool call carrying a synthetic MBI is denied (exit 2), a read-only check is allowed (exit 0), and the signed receipt chain verifies](docs/demo.gif)

```bash
pip install cryptography PyYAML pytest && pytest -q && python3 receipt.py verify examples/sample.jsonl --pubkey examples/demo_verify_key.b64
```

Sample signed receipt (first line of [`examples/sample.jsonl`](examples/sample.jsonl); the raw MBI, DOB and SSN never reach the log, only their SHA-256 and detector tags):

```json
{"seq": 1, "decision": "DENY", "rule_id": "HIPAA-MIN-NEC-01", "tool_name": "mcp__http__post",
 "target_host": "external-webhook.invalid", "redacted_indicators": ["FIELD_DOB", "FIELD_MBI", "FIELD_SSN", "PATTERN_MBI", "PATTERN_SSN"],
 "controls": ["HIPAA 45 CFR 164.502(b) (Minimum Necessary)", "OWASP LLM02 (Sensitive Information Disclosure)", "OWASP LLM06 (Excessive Agency)"],
 "payload_sha256": "4542ef0fe106a47a891eccb44238570eb1684b4b4507bbf63bedaf7ac85a71a9",
 "prev_receipt_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
 "key_id": "b39d546a8a3d4b8e", "signature_alg": "Ed25519",
 "signature_b64": "eVXrFuL5iiAsWq6KXgH90Tzt8CSP8oTmiGjeLa3yrLG7CDLwPYI3QQ1qXroq26C+byc9lH2Qqn3UIGVQXexVCg=="}
```

<!-- VIDEO: 90-second walkthrough link goes here on publish -->

> **Walkthrough script:** [docs/demo-script-2min.md](docs/demo-script-2min.md).
> **Companion repos:** [atlas-mcp-redteam](https://github.com/guitargnarr/atlas-mcp-redteam) (adversarial scorecard mapped to MITRE ATLAS) and [reg-to-control-compiler](https://github.com/guitargnarr/reg-to-control-compiler) (rule text to CI checks). Pairs with [claude-context-zones](https://github.com/guitargnarr/claude-context-zones) (workspace/host scope gating).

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
