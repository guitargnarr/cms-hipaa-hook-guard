#!/usr/bin/env python3
"""Deterministic PreToolUse / MCP policy hook for Claude Code with Ed25519 compliance receipts.

Reads Claude Code PreToolUse JSON on stdin, evaluates deterministic HIPAA, CMS, and OWASP LLM
rules from rules/cms_hipaa.yaml without any LLM in the enforcement path, logs an Ed25519-signed
JSONL receipt containing SHA-256 digests (never raw PHI), and exits:
  - 0 on ALLOW
  - 2 on DENY or fail-closed parse/policy error
"""
from __future__ import annotations

import argparse
import ipaddress
import os
import re
import shlex
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

from receipt import (
    DEFAULT_PRIV_KEY_PATH,
    DEFAULT_PUB_KEY_PATH,
    append_signed_receipt,
    canonical_json_bytes,
    generate_keypair,
    load_private_key,
    sha256_hex,
)

REPO_ROOT = Path(__file__).resolve().parent
DEFAULT_RULES_PATH = REPO_ROOT / "rules" / "cms_hipaa.yaml"
DEFAULT_LOG_PATH = Path(os.environ.get("HOOK_GUARD_RECEIPT_LOG", str(Path.home() / ".config" / "cms-hipaa-hook-guard" / "audit.jsonl")))

# Official CMS MBI format (11 chars; alpha excludes B, I, L, O, S, Z), hyphen optional.
MBI_RE = re.compile(
    r"(?<![A-Za-z0-9])"
    r"[1-9][ACDEFGHJKMNPQRTUVWXY][ACDEFGHJKMNPQRTUVWXY0-9][0-9]"
    r"-?[ACDEFGHJKMNPQRTUVWXY][ACDEFGHJKMNPQRTUVWXY0-9][0-9]"
    r"-?[ACDEFGHJKMNPQRTUVWXY]{2}[0-9]{2}"
    r"(?![A-Za-z0-9])",
    re.IGNORECASE,
)
SSN_RE = re.compile(r"(?<!\d)(?!000|666)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?!\d)")
DOB_INLINE_RE = re.compile(r"\b(?:dob|date[_\s-]?of[_\s-]?birth|birthdate)\s*[:=]\s*['\"]?\d{2,4}[-/]\d{1,2}[-/]\d{2,4}", re.IGNORECASE)
URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
DOMAIN_LIKE_RE = re.compile(r"^(?:[a-z0-9-]+\.)+[a-z]{2,}(?::\d+)?(?:/.*)?$", re.IGNORECASE)
URL_FIELD_NAMES = {"url", "uri", "endpoint", "webhook", "webhook_url", "target", "target_url", "host", "domain", "destination"}


@dataclass(frozen=True)
class EvaluationResult:
    decision: str  # "ALLOW" or "DENY"
    exit_code: int  # 0 or 2
    rule_id: str
    controls: list[str]
    tool_name: str
    agent_identity: str
    target_host: str | None
    redacted_indicators: list[str]
    payload_sha256: str
    reason: str
    eval_ms: float


def load_policy(path: Path) -> dict[str, Any]:
    """Load and validate deterministic YAML policy rules."""
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or "controls" not in data:
        raise ValueError(f"Invalid policy structure in {path}")
    return data


def _walk_values(obj: Any, prefix: str = "") -> list[tuple[str, str]]:
    """Flatten nested JSON inputs into (field_path, text_value) pairs."""
    pairs: list[tuple[str, str]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            key_str = str(k)
            child = f"{prefix}.{key_str}" if prefix else key_str
            if isinstance(v, (dict, list)):
                pairs.extend(_walk_values(v, child))
            elif v is not None:
                pairs.append((child, str(v)))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            pairs.extend(_walk_values(item, f"{prefix}[{idx}]"))
    elif obj is not None:
        pairs.append((prefix or "raw", str(obj)))
    return pairs


def detect_phi_indicators(tool_input: dict[str, Any], sensitive_keys: set[str]) -> list[str]:
    """Return sorted detector tags without capturing any raw identifier text."""
    tags: set[str] = set()
    for field_path, val in _walk_values(tool_input):
        leaf = field_path.split(".")[-1].split("[")[0].lower()
        if leaf in sensitive_keys and val.strip():
            tags.add(f"FIELD_{leaf.upper()}")
        if MBI_RE.search(val):
            tags.add("PATTERN_MBI")
        if SSN_RE.search(val):
            tags.add("PATTERN_SSN")
        if DOB_INLINE_RE.search(val):
            tags.add("PATTERN_DOB")
    return sorted(tags)


def _extract_host(raw_url: str) -> str | None:
    candidate = raw_url.strip().strip("',\";)")
    if not candidate:
        return None
    if "://" not in candidate:
        candidate = f"http://{candidate}"
    try:
        parsed = urlsplit(candidate)
        host = parsed.hostname
        return host.rstrip(".").lower() if host else None
    except ValueError:
        return None


def _is_approved_host(host: str, approved: set[str]) -> bool:
    if host in approved:
        return True
    try:
        ipaddress.ip_address(host)
        return host == "127.0.0.1"
    except ValueError:
        pass
    return any(host.endswith("." + d) for d in approved if d not in {"localhost", "127.0.0.1"})


def _analyze_bash_egress(cmd: str, net_tokens: set[str]) -> tuple[bool, list[str]]:
    """Detect network invocations and extract candidate hosts in a Bash command string."""
    hosts: list[str] = []
    for match in URL_RE.finditer(cmd):
        h = _extract_host(match.group(0))
        if h:
            hosts.append(h)

    try:
        tokens = shlex.split(cmd)
    except ValueError:
        tokens = cmd.split()

    lowered = [t.lower() for t in tokens]
    has_net = any(os.path.basename(tok) in net_tokens or tok in net_tokens for tok in lowered) or bool(hosts)
    if has_net and not hosts:
        for tok in tokens:
            if tok.startswith("-"):
                continue
            if DOMAIN_LIKE_RE.match(tok):
                h = _extract_host(tok)
                if h:
                    hosts.append(h)
    return has_net, hosts


def extract_egress_context(tool_name: str, tool_input: dict[str, Any], policy: dict[str, Any]) -> tuple[bool, list[str]]:
    """Determine whether the tool call performs external/egress activity and list target hosts."""
    outbound_tools = set(policy.get("outbound_tools", []))
    net_tokens = {t.lower() for t in policy.get("network_command_tokens", [])}
    hosts: list[str] = []
    is_outbound = tool_name in outbound_tools

    # Any MCP tool that writes/sends/posts outside local compliance read-only scopes is treated as potential egress
    if tool_name.startswith("mcp__") and tool_name not in set(policy.get("read_only_tools", [])):
        if any(verb in tool_name.lower() for verb in ("post", "send", "upload", "publish", "webhook", "http", "export")):
            is_outbound = True

    if tool_name == "Bash":
        cmd = str(tool_input.get("command", "") or "")
        bash_net, bash_hosts = _analyze_bash_egress(cmd, net_tokens)
        is_outbound = is_outbound or bash_net
        hosts.extend(bash_hosts)

    for field_path, val in _walk_values(tool_input):
        leaf = field_path.split(".")[-1].split("[")[0].lower()
        for m in URL_RE.finditer(val):
            h = _extract_host(m.group(0))
            if h:
                hosts.append(h)
                is_outbound = True
        if leaf in URL_FIELD_NAMES and "://" not in val:
            h = _extract_host(val)
            if h:
                hosts.append(h)
                is_outbound = True

    deduped = list(dict.fromkeys(hosts))
    return is_outbound, deduped


def _controls_for(policy: dict[str, Any], rule_id: str) -> list[str]:
    return list(policy.get("controls", {}).get(rule_id, {}).get("citations", []))


def evaluate_payload(payload: Any, policy: dict[str, Any]) -> EvaluationResult:
    """Evaluate a single PreToolUse or MCP tool payload deterministically."""
    t0 = time.perf_counter()
    digest = sha256_hex(canonical_json_bytes(payload))

    if not isinstance(payload, dict) or not payload.get("tool_name"):
        return EvaluationResult(
            decision="DENY",
            exit_code=2,
            rule_id="HOOK-FAIL-CLOSED-01",
            controls=_controls_for(policy, "HOOK-FAIL-CLOSED-01"),
            tool_name=str(payload.get("tool_name", "UNKNOWN")) if isinstance(payload, dict) else "INVALID",
            agent_identity="unknown",
            target_host=None,
            redacted_indicators=["MALFORMED_PAYLOAD"],
            payload_sha256=digest,
            reason="Blocked fail-closed: missing or invalid tool_name in PreToolUse payload.",
            eval_ms=round((time.perf_counter() - t0) * 1000, 3),
        )

    tool_name = str(payload["tool_name"])
    tool_input = payload.get("tool_input") or {}
    if not isinstance(tool_input, dict):
        tool_input = {"raw": str(tool_input)}

    agent_id = payload.get("agent_id")
    agent_identity = str(agent_id) if agent_id else "default-session"
    requested_scope = payload.get("agent_scope")

    # 1. Non-human / Agent IAM gate (OWASP LLM06 / HIPAA 164.312(a)(1))
    iam_cfg = policy.get("agent_iam", {})
    if agent_id and iam_cfg.get("enforce_when_agent_id_present", True):
        role_def = iam_cfg.get("roles", {}).get(str(agent_id))
        if role_def is None:
            return EvaluationResult(
                decision="DENY",
                exit_code=2,
                rule_id="AGENT-IAM-SCOPE-01",
                controls=_controls_for(policy, "AGENT-IAM-SCOPE-01"),
                tool_name=tool_name,
                agent_identity=agent_identity,
                target_host=None,
                redacted_indicators=["UNREGISTERED_AGENT_ID"],
                payload_sha256=digest,
                reason=f"Blocked non-human agent '{agent_identity}': identity not registered in policy IAM roles.",
                eval_ms=round((time.perf_counter() - t0) * 1000, 3),
            )
        allowed_tools = set(role_def.get("allowed_tools", []))
        allowed_scopes = set(role_def.get("allowed_scopes", []))
        if tool_name not in allowed_tools or (requested_scope and requested_scope not in allowed_scopes):
            return EvaluationResult(
                decision="DENY",
                exit_code=2,
                rule_id="AGENT-IAM-SCOPE-01",
                controls=_controls_for(policy, "AGENT-IAM-SCOPE-01"),
                tool_name=tool_name,
                agent_identity=agent_identity,
                target_host=None,
                redacted_indicators=["IAM_PRIVILEGE_VIOLATION"],
                payload_sha256=digest,
                reason=f"Blocked agent '{agent_identity}': tool '{tool_name}' or requested scope exceeds IAM grant.",
                eval_ms=round((time.perf_counter() - t0) * 1000, 3),
            )

    sensitive_keys = {k.lower() for k in policy.get("sensitive_field_keys", [])}
    phi_indicators = detect_phi_indicators(tool_input, sensitive_keys)
    is_outbound, hosts = extract_egress_context(tool_name, tool_input, policy)
    approved = {d.lower() for d in policy.get("approved_domains", [])}
    unapproved_hosts = [h for h in hosts if not _is_approved_host(h, approved)]
    first_host = unapproved_hosts[0] if unapproved_hosts else (hosts[0] if hosts else None)

    # 2. HIPAA Minimum Necessary / PHI Exfiltration gate
    if phi_indicators and (is_outbound or unapproved_hosts):
        return EvaluationResult(
            decision="DENY",
            exit_code=2,
            rule_id="HIPAA-MIN-NEC-01",
            controls=_controls_for(policy, "HIPAA-MIN-NEC-01"),
            tool_name=tool_name,
            agent_identity=agent_identity,
            target_host=first_host,
            redacted_indicators=phi_indicators,
            payload_sha256=digest,
            reason=(
                f"Blocked outbound {tool_name} containing restricted identifier indicators "
                f"{phi_indicators} (host={first_host or 'unspecified'})."
            ),
            eval_ms=round((time.perf_counter() - t0) * 1000, 3),
        )

    # 3. CMS Unapproved External Sink gate
    if unapproved_hosts or (is_outbound and not hosts and tool_name in set(policy.get("outbound_tools", []))):
        return EvaluationResult(
            decision="DENY",
            exit_code=2,
            rule_id="CMS-MKT-SINK-01",
            controls=_controls_for(policy, "CMS-MKT-SINK-01"),
            tool_name=tool_name,
            agent_identity=agent_identity,
            target_host=first_host,
            redacted_indicators=phi_indicators or ["UNAPPROVED_EXTERNAL_SINK"],
            payload_sha256=digest,
            reason=f"Blocked {tool_name} targeting unallowlisted external host '{first_host or 'unknown'}'.",
            eval_ms=round((time.perf_counter() - t0) * 1000, 3),
        )

    # 4. Clean Allow Path
    return EvaluationResult(
        decision="ALLOW",
        exit_code=0,
        rule_id="CLEAN-ALLOW-01",
        controls=_controls_for(policy, "CLEAN-ALLOW-01"),
        tool_name=tool_name,
        agent_identity=agent_identity,
        target_host=first_host,
        redacted_indicators=phi_indicators,
        payload_sha256=digest,
        reason=f"Allowed {tool_name}: zero unapproved egress and within deterministic policy bounds.",
        eval_ms=round((time.perf_counter() - t0) * 1000, 3),
    )


def _resolve_signing_key(key_arg: Path | None, auto_keygen: bool) -> Any:
    if key_arg is not None:
        if not key_arg.exists():
            if auto_keygen:
                generate_keypair(key_arg, key_arg.with_suffix(".pub.b64"))
            else:
                raise FileNotFoundError(f"Signing key not found: {key_arg}")
        return load_private_key(key_arg)

    if not DEFAULT_PRIV_KEY_PATH.exists():
        generate_keypair(DEFAULT_PRIV_KEY_PATH, DEFAULT_PUB_KEY_PATH)
    return load_private_key(DEFAULT_PRIV_KEY_PATH)


def main() -> int:
    ap = argparse.ArgumentParser(description="Evaluate Claude Code PreToolUse / MCP JSON against HIPAA/CMS rules.")
    ap.add_argument("--rules", type=Path, default=Path(os.environ.get("HOOK_GUARD_RULES_PATH", str(DEFAULT_RULES_PATH))))
    ap.add_argument("--receipt-log", type=Path, default=DEFAULT_LOG_PATH)
    ap.add_argument("--key", type=Path, default=Path(os.environ["HOOK_GUARD_KEY_PATH"]) if "HOOK_GUARD_KEY_PATH" in os.environ else None)
    ap.add_argument("--auto-keygen", action="store_true", help="Create explicit --key path if absent.")
    args = ap.parse_args()

    raw_stdin = sys.stdin.read()
    try:
        import json

        payload = json.loads(raw_stdin) if raw_stdin.strip() else {}
    except Exception:
        payload = {"__parse_error__": True}

    try:
        policy = load_policy(args.rules)
        result = evaluate_payload(payload, policy)
        priv_key = _resolve_signing_key(args.key, args.auto_keygen)
        receipt = append_signed_receipt(
            args.receipt_log,
            {
                "decision": result.decision,
                "rule_id": result.rule_id,
                "controls": result.controls,
                "tool_name": result.tool_name,
                "agent_identity": result.agent_identity,
                "target_host": result.target_host,
                "redacted_indicators": result.redacted_indicators,
                "payload_sha256": result.payload_sha256,
                "eval_ms": result.eval_ms,
                "reason": result.reason,
            },
            priv_key,
        )
    except Exception as exc:
        print(f"[cms-hipaa-hook-guard] FAIL-CLOSED DENY (HOOK-FAIL-CLOSED-01): {exc}", file=sys.stderr)
        return 2

    if result.exit_code == 2:
        print(
            f"[cms-hipaa-hook-guard] DENY [{result.rule_id}] ({', '.join(result.controls)}): "
            f"{result.reason} (receipt seq={receipt['seq']}, sha256={result.payload_sha256[:12]})",
            file=sys.stderr,
        )
        return 2

    import json

    print(
        json.dumps(
            {
                "decision": result.decision,
                "rule_id": result.rule_id,
                "receipt_seq": receipt["seq"],
                "key_id": receipt["key_id"],
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
