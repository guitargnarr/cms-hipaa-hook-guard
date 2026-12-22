#!/usr/bin/env python3
"""Deterministic PreToolUse / MCP policy hook for Claude Code with Ed25519 compliance receipts.

Reads Claude Code PreToolUse JSON on stdin, evaluates the rules in rules/cms_hipaa.yaml without any
LLM in the enforcement path, logs an Ed25519-signed JSONL receipt holding a SHA-256 digest of the
payload instead of the payload, and exits:
  - 0 on ALLOW
  - 2 on DENY, and on any error at all, a missing dependency included

Claude Code lets the tool run when a hook exits with any code except 2, so nothing here may exit 1.
"""
from __future__ import annotations

import sys

try:
    import argparse
    import fnmatch
    import ipaddress
    import json
    import os
    import re
    import time
    from dataclasses import dataclass
    from pathlib import Path
    from typing import Any
    from urllib.parse import unquote

    import yaml

    from receipt import (
        DEFAULT_KEY_DIR,
        DEFAULT_PRIV_KEY_PATH,
        append_signed_receipt,
        canonical_json_bytes,
        generate_keypair,
        load_private_key,
        sha256_hex,
    )
    from shell_scan import URL_RE, Scan, Scanner, Word, host_of, program_name
except BaseException as exc:
    print(
        f"[cms-hipaa-hook-guard] FAIL-CLOSED DENY (HOOK-FAIL-CLOSED-01): cannot load ({type(exc).__name__}: {exc}). "
        f"Run the hook with the interpreter that has cryptography and PyYAML installed; this one is {sys.executable}.",
        file=sys.stderr,
    )
    raise SystemExit(2) from None

REPO_ROOT = Path(__file__).resolve().parent
DEFAULT_RULES_PATH = REPO_ROOT / "rules" / "cms_hipaa.yaml"
DEFAULT_LOG_PATH = Path(os.environ.get("HOOK_GUARD_RECEIPT_LOG", str(DEFAULT_KEY_DIR / "audit.jsonl")))

# CMS MBI format (11 characters; letters exclude B, I, L, O, S, Z), with hyphens, spaces or neither.
MBI_RE = re.compile(
    r"(?<![A-Za-z0-9])"
    r"[1-9][ACDEFGHJKMNPQRTUVWXY][ACDEFGHJKMNPQRTUVWXY0-9][0-9]"
    r"[- ]?[ACDEFGHJKMNPQRTUVWXY][ACDEFGHJKMNPQRTUVWXY0-9][0-9]"
    r"[- ]?[ACDEFGHJKMNPQRTUVWXY]{2}[0-9]{2}"
    r"(?![A-Za-z0-9])",
    re.IGNORECASE,
)
SSN_RE = re.compile(r"(?<!\d)(?!000|666)\d{3}([- ])(?!00)\d{2}\1(?!0000)\d{4}(?!\d)")
DOB_INLINE_RE = re.compile(r"\b(?:dob|date[_\s-]?of[_\s-]?birth|birthdate)\s*[:=]\s*['\"]?\d{2,4}[-/]\d{1,2}[-/]\d{2,4}", re.IGNORECASE)
URL_FIELD_NAMES = {"url", "uri", "endpoint", "webhook", "webhook_url", "target", "target_url", "host", "hostname", "domain", "destination"}
SHELL_TOOLS = {"Bash", "Monitor"}
COMMAND_FIELD_NAMES = {"command", "cmd", "script", "shell"}
# Fields that hold text or a search pattern. They are never treated as a path.
TEXT_FIELD_NAMES = {"content", "new_string", "old_string", "prompt", "description", "body", "text", "query", "new_source", "pattern"}
REQUIRED_POLICY_SECTIONS: dict[str, type] = {
    "outbound_tools": list,
    "network_command_tokens": list,
    "network_subcommands": dict,
    "local_programs": list,
    "approved_domains": list,
    "read_only_tools": list,
    "local_write_tools": list,
    "agent_iam": dict,
    "sensitive_field_keys": list,
    "controls": dict,
}
RULE_IDS = ("HIPAA-MIN-NEC-01", "CMS-MKT-SINK-01", "AGENT-IAM-SCOPE-01", "GUARD-FILES-01", "HOOK-FAIL-CLOSED-01", "CLEAN-ALLOW-01")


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
    if not isinstance(data, dict):
        raise ValueError(f"Invalid policy structure in {path}")
    for section, kind in REQUIRED_POLICY_SECTIONS.items():
        if not isinstance(data.get(section), kind) or not data[section]:
            raise ValueError(f"Policy section '{section}' is missing or empty in {path}")
    if not isinstance(data["agent_iam"].get("roles"), dict):
        raise ValueError(f"Policy section 'agent_iam.roles' is missing in {path}")
    for rule_id in RULE_IDS:
        if not (data["controls"].get(rule_id) or {}).get("citations"):
            raise ValueError(f"Policy control '{rule_id}' is missing in {path}")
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


def _field_name(raw: str) -> str:
    """patientName, patient-name and "Patient Name" all read as patient_name."""
    snake = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", raw)
    return re.sub(r"[^a-z0-9]+", "_", snake.lower()).strip("_")


def _inline_field_re(sensitive_keys: set[str]) -> re.Pattern[str]:
    """Match `mrn=A100`, `"mrn": "A100"` and the like inside a longer string."""
    names = "|".join(re.escape(k).replace("_", "[_ -]?") for k in sorted(sensitive_keys, key=len, reverse=True))
    not_a_value = r"(?:str|string|int|integer|number|text|none|null|true|false|bool|date|optional|required)\b"
    return re.compile(rf"(?<![a-z0-9])({names})[\\\"']*\s*[:=]\s*[\\\"']*(?!{not_a_value})[a-z0-9]", re.IGNORECASE)


def detect_phi_indicators(tool_input: dict[str, Any], sensitive_keys: set[str]) -> list[str]:
    """Return sorted detector tags without capturing any raw identifier text."""
    tags: set[str] = set()
    inline_re = _inline_field_re(sensitive_keys)
    for field_path, val in _walk_values(tool_input):
        if val.strip():
            for part in re.split(r"[.\[]", field_path):
                if _field_name(part) in sensitive_keys:
                    tags.add(f"FIELD_{_field_name(part).upper()}")
        for text in {field_path, val, unquote(val)}:
            if MBI_RE.search(text):
                tags.add("PATTERN_MBI")
            if SSN_RE.search(text):
                tags.add("PATTERN_SSN")
            if DOB_INLINE_RE.search(text):
                tags.add("PATTERN_DOB")
            for match in inline_re.finditer(text):
                tags.add(f"FIELD_{_field_name(match.group(1)).upper()}")
    return sorted(tags)


def _scrub(text: str | None) -> str | None:
    """Remove identifiers from a string that goes into a receipt or an error message."""
    if text is None:
        return None
    for pattern in (MBI_RE, SSN_RE, DOB_INLINE_RE):
        text = pattern.sub("[REDACTED]", text)
    return text


def _is_approved_host(host: str, approved: set[str]) -> bool:
    if host in approved:
        return True
    try:
        ipaddress.ip_address(host)
        return False
    except ValueError:
        return any(host.endswith("." + d) for d in approved if d not in {"localhost", "127.0.0.1"})


@dataclass(frozen=True)
class GuardPaths:
    """Files the agent must not reach: secrets and receipts, then the policy, code and hook wiring."""

    secrets: tuple[Path, ...]
    config: tuple[Path, ...]

    @classmethod
    def build(cls, key: Path | None = None, log: Path | None = None, rules: Path | None = None) -> GuardPaths:
        code = [REPO_ROOT / name for name in ("guard.py", "receipt.py", "shell_scan.py")]
        settings = [Path.home() / ".claude" / name for name in ("settings.json", "settings.local.json")]
        return cls(
            secrets=(DEFAULT_KEY_DIR, key or DEFAULT_PRIV_KEY_PATH, log or DEFAULT_LOG_PATH),
            config=(DEFAULT_RULES_PATH, rules or DEFAULT_RULES_PATH, *code, *settings),
        )


# Programs that act on a whole directory tree when given its parent.
_TREE_CHANGERS = {"rm", "mv", "chmod", "chown", "chflags", "ln", "shred"}
_TREE_READERS = {"cp", "ditto", "tar", "zip", "7z", "cpio", "pax", "rsync", "scp", "rg"}
# Programs that print or store their arguments as text, so a sentence naming a path is not access.
_PRINTS_TEXT = {"echo", "printf", "git", "grep", "egrep", "fgrep", "rg"}


class _PathCheck:
    def __init__(self, paths: GuardPaths, cwd: str) -> None:
        self.cwd = cwd if os.path.isabs(cwd) else os.getcwd()
        project = [os.path.join(self.cwd, ".claude", name) for name in ("settings.json", "settings.local.json")]
        self.secrets = {form for p in paths.secrets for form in self._forms(str(p))}
        self.guarded = self.secrets | {form for p in [*map(str, paths.config), *project] for form in self._forms(p)}
        home = str(Path.home()).lower() + os.sep
        self.fragments = {p for p in self.guarded if p.count(os.sep) > 2}
        self.fragments |= {p.removeprefix(home) for p in self.guarded if p.startswith(home) and p.removeprefix(home).count(os.sep)}
        self.names = {os.path.basename(p) for p in self.secrets} | {os.path.basename(str(p)).lower() for p in paths.config[:-2]}

    @staticmethod
    def _forms(path: str) -> set[str]:
        """The path as written and with links followed, lowercased because macOS ignores case."""
        full = os.path.abspath(os.path.expanduser(path))
        return {full.lower(), os.path.realpath(full).lower()}

    def _joined(self, text: str) -> str:
        return os.path.join(self.cwd, os.path.expanduser(re.sub(r"^\$\{?HOME\}?(?=/|$)", "~", text)))

    def _candidates(self, text: str) -> set[str]:
        return self._forms(self._joined(text)) if text and "\x00" not in text and len(text) < 4096 else set()

    def inside(self, text: str) -> bool:
        """True if text names a guarded file or directory, or a glob that could match one."""
        for cand in self._candidates(re.sub(r"\{[^{}]*,[^{}]*\}", "*", text)):
            if any(cand == p or cand.startswith(p + os.sep) for p in self.guarded):
                return True
            if re.search(r"/\.claude/settings(\.local)?\.json$", cand):  # hook wiring of any project
                return True
            if re.search(r"[*?\[]", cand):
                pattern = cand.split(os.sep)
                for p in self.guarded:
                    parts = p.split(os.sep)
                    if len(pattern) >= len(parts) and all(fnmatch.fnmatchcase(a, b) for a, b in zip(parts, pattern, strict=False)):
                        return True
        return False

    def above_secrets(self, text: str) -> bool:
        return any(p.startswith(cand.rstrip(os.sep) + os.sep) for cand in self._candidates(text) for p in self.secrets)

    def above_guarded(self, text: str) -> bool:
        return os.path.basename(text.rstrip(os.sep)) == ".claude" or any(p.startswith(cand.rstrip(os.sep) + os.sep) for cand in self._candidates(text) for p in self.guarded)

    def mentions(self, text: str) -> bool:
        low = text.lower()
        return any(fragment in low for fragment in self.fragments)

    def _word(self, word: Word, prints_text: bool) -> bool:
        pieces = {word.text, *re.split(r"[=@]", word.text)[1:], re.sub(r"^-[A-Za-z]@?", "", word.text)}
        if any(self.inside(p) for p in pieces if p):
            return True
        if word.expansions - {"HOME"} and any(name in re.split(r"[/=@]", word.text.lower()) for name in self.names):
            return True
        return not prints_text and self.mentions(word.text)

    def shell(self, scan: Scan) -> bool:
        if any(self.mentions(code) for code in scan.code):
            return True
        chained = any(w.text == "xargs" for c in scan.commands for w in c.words[:1])
        for cmd in scan.commands:
            names = [program_name(w.text) for w in cmd.words]
            prints_text = bool(names) and names[0] in _PRINTS_TEXT
            outer_cwd = self.cwd
            if names[:1] == ["git"] and len(cmd.words) > 2 and cmd.words[1].text == "-C":
                self.cwd = self._joined(cmd.words[2].text)
            if any(self._word(w, prints_text) for w in cmd.words) or any(self._word(w, False) for w in cmd.redirects):
                return True
            operands = [w.text for w in cmd.words[1:] if not w.text.startswith("-")]
            flags = "".join(w.text for w in cmd.words if w.text.startswith("-"))
            start = next((i for i, name in enumerate(names) if name in _TREE_CHANGERS | _TREE_READERS), None)
            if start is not None:
                above = self.above_secrets if names[start] in _TREE_READERS else self.above_guarded
                if any(above(w.text) for w in cmd.words[start + 1 :] if not w.text.startswith("-")):
                    return True
            if "grep" in names and re.search("[rR]|--(?:dereference-)?recursive", flags) and any(self.above_secrets(o) for o in operands[1:] or ["."]):
                return True
            if "find" in names and (chained or re.search(r"-(?:exec|ok|delete)", flags)) and any(self.above_secrets(o) for o in operands[:1]):
                return True
            self.cwd = outer_cwd
            if names[:1] in (["cd"], ["pushd"]):
                self.cwd = self._joined(operands[0] if operands else "~")
        return False

    def tool(self, tool_name: str, tool_input: dict[str, Any]) -> bool:
        for field_path, val in _walk_values(tool_input):
            leaf = _field_name(field_path.split(".")[-1].split("[")[0])
            if leaf not in TEXT_FIELD_NAMES and self.inside(re.sub(r"(?i)^file:/*(?=/)", "", val)):
                return True
        return tool_name == "Grep" and self.above_secrets(str(tool_input.get("path") or "."))


def _scan_shell(command: str, policy: dict[str, Any]) -> Scan:
    subcommands = {str(k): [str(s) for s in v] for k, v in policy["network_subcommands"].items()}
    return Scanner({str(t).lower() for t in policy["network_command_tokens"]}, subcommands, {str(p) for p in policy["local_programs"]}).scan(command)


def extract_egress_context(tool_name: str, tool_input: dict[str, Any], policy: dict[str, Any]) -> tuple[bool, list[str], list[str], list[Scan]]:
    """Return (sends data out, hosts named, reasons a destination cannot be read, shell scans)."""
    if tool_name in SHELL_TOOLS:
        scan = _scan_shell(tool_input.get("command") or "", policy)
        hosts, unresolved = list(scan.hosts), list(scan.unresolved)
        for field_path, val in _walk_values({k: v for k, v in tool_input.items() if k not in {"command", "description"}}):
            for match in URL_RE.finditer(val):
                host = host_of(match.group(0))
                hosts.append(host) if host else unresolved.append(f"the URL in {field_path} has no plain host name")
        return scan.outbound or bool(hosts or unresolved), hosts, unresolved, [scan]
    if tool_name in {*policy["read_only_tools"], *policy["local_write_tools"]}:
        return False, [], [], []
    if tool_name == "WebFetch":
        host = host_of(str(tool_input.get("url", "")))
        return True, [host] if host else [], [] if host else ["the URL has no plain host name"], []
    if tool_name == "WebSearch":
        return True, [], ["a web search sends the query to a search provider"], []

    is_outbound = tool_name in policy["outbound_tools"] or tool_name.startswith("mcp__")
    hosts, unresolved, scans = [], [], []
    for field_path, val in _walk_values(tool_input):
        leaf = _field_name(field_path.split(".")[-1].split("[")[0])
        for match in URL_RE.finditer(val):
            if match.group(0).lower().startswith("file:"):
                continue
            host = host_of(match.group(0).rstrip(".,;:)]}"))
            hosts.append(host) if host else unresolved.append("a URL has no plain host name")
        if leaf in URL_FIELD_NAMES and "://" not in val and not re.match(r"\s*(?:\.{0,2}/|~)", val):
            host = host_of(val)
            hosts.append(host) if host else unresolved.append(f"the {leaf} field is not a plain host name")
        if leaf in COMMAND_FIELD_NAMES and tool_name.startswith("mcp__"):
            scans.append(_scan_shell(val, policy))
            hosts.extend(scans[-1].hosts)
            unresolved.extend(scans[-1].unresolved)
    if tool_name in policy["outbound_tools"] and not hosts and not unresolved:
        unresolved.append("the tool sends data out and names no host")
    return is_outbound or bool(hosts or unresolved), hosts, unresolved, scans


def evaluate_payload(payload: Any, policy: dict[str, Any], guard_paths: GuardPaths | None = None) -> EvaluationResult:
    """Evaluate a single PreToolUse or MCP tool payload deterministically."""
    t0 = time.perf_counter()
    digest = sha256_hex(canonical_json_bytes(payload))
    fields = payload if isinstance(payload, dict) else {}
    tool_name = fields.get("tool_name")
    tool_label = tool_name if isinstance(tool_name, str) and tool_name else "INVALID"
    agent_type = fields.get("agent_type")
    # agent_type is the agent's name. agent_id is an opaque id that is new for every subagent.
    identity = str(agent_type) if agent_type else ("unnamed-agent" if fields.get("agent_id") else "default-session")

    def result(decision: str, rule_id: str, reason: str, indicators: list[str], host: str | None = None) -> EvaluationResult:
        return EvaluationResult(
            decision=decision,
            exit_code=0 if decision == "ALLOW" else 2,
            rule_id=rule_id,
            controls=list(policy["controls"][rule_id]["citations"]),
            tool_name=str(_scrub(tool_label)),
            agent_identity=str(_scrub(identity)),
            target_host=_scrub(host),
            redacted_indicators=indicators,
            payload_sha256=digest,
            reason=str(_scrub(reason)),
            eval_ms=round((time.perf_counter() - t0) * 1000, 3),
        )

    tool_input = fields.get("tool_input", {})
    if tool_input is None:
        tool_input = {}
    malformed = not isinstance(tool_name, str) or not tool_name or not isinstance(tool_input, dict)
    if not malformed and tool_name in SHELL_TOOLS:
        malformed = not isinstance(tool_input.get("command", ""), str)
    if malformed:
        reason = "Blocked fail-closed: the PreToolUse payload has no valid tool_name and tool_input."
        return result("DENY", "HOOK-FAIL-CLOSED-01", reason, ["MALFORMED_PAYLOAD"])

    # 1. Agent matrix. The main conversation carries neither field and is not covered.
    iam = policy["agent_iam"]
    if (agent_type or fields.get("agent_id")) and iam.get("enforce_when_agent_type_present", True):
        role = iam["roles"].get(identity)
        if not isinstance(role, dict):
            reason = f"Blocked agent '{identity}': agent_type not registered in the policy roles."
            return result("DENY", "AGENT-IAM-SCOPE-01", reason, ["UNREGISTERED_AGENT_TYPE"])
        if tool_name not in (role.get("allowed_tools") or []):
            reason = f"Blocked agent '{identity}': tool '{tool_name}' is not in its grant."
            return result("DENY", "AGENT-IAM-SCOPE-01", reason, ["IAM_PRIVILEGE_VIOLATION"])

    if tool_name == "PowerShell":
        reason = "Blocked PowerShell: this guard reads POSIX shell only, so it cannot check the command."
        return result("DENY", "CMS-MKT-SINK-01", reason, ["UNRESOLVED_DESTINATION"])

    is_outbound, hosts, unresolved, scans = extract_egress_context(tool_name, tool_input, policy)

    # 2. The guard's own key, receipts, policy, code and hook settings.
    check = _PathCheck(guard_paths or GuardPaths.build(), str(fields.get("cwd") or os.getcwd()))
    if any(check.shell(scan) for scan in scans) or (tool_name not in SHELL_TOOLS and check.tool(tool_name, tool_input)):
        reason = f"Blocked {tool_name}: it names the guard's key, receipts, policy, code or hook settings."
        return result("DENY", "GUARD-FILES-01", reason, ["GUARD_FILE_ACCESS"])

    sensitive_keys = {_field_name(str(k)) for k in policy["sensitive_field_keys"]}
    seen = {**tool_input, "_words": [w.text for scan in scans for c in scan.commands for w in c.words]} if scans else tool_input
    phi_indicators = detect_phi_indicators(seen, sensitive_keys)
    approved = {str(d).lower() for d in policy["approved_domains"]}
    unapproved_hosts = [h for h in hosts if not _is_approved_host(h, approved)]
    first_host = unapproved_hosts[0] if unapproved_hosts else (hosts[0] if hosts else None)

    # 3. Identifiers may not leave, even to an approved host.
    if phi_indicators and is_outbound:
        reason = f"Blocked outbound {tool_name} containing restricted identifier indicators {phi_indicators} (host={first_host or 'unspecified'})."
        return result("DENY", "HIPAA-MIN-NEC-01", reason, phi_indicators, first_host)

    # 4. Destinations off the allowlist, and destinations the command does not show.
    if unapproved_hosts:
        reason = f"Blocked {tool_name} targeting unallowlisted external host '{first_host}'."
        return result("DENY", "CMS-MKT-SINK-01", reason, ["UNAPPROVED_EXTERNAL_SINK"], first_host)
    if unresolved:
        reason = f"Blocked {tool_name}: cannot confirm an approved destination ({unresolved[0]})."
        return result("DENY", "CMS-MKT-SINK-01", reason, ["UNRESOLVED_DESTINATION"])

    # 5. Clean allow path
    reason = f"Allowed {tool_name}: no rule matched."
    return result("ALLOW", "CLEAN-ALLOW-01", reason, phi_indicators, first_host)


def _resolve_signing_key(key_path: Path, auto_keygen: bool) -> Any:
    if not key_path.exists():
        if not auto_keygen:
            raise FileNotFoundError(f"signing key not found: {key_path} (create it once with: receipt.py keygen)")
        generate_keypair(key_path, key_path.with_suffix(".pub.b64"))
    return load_private_key(key_path)


def main() -> int:
    ap = argparse.ArgumentParser(description="Evaluate Claude Code PreToolUse / MCP JSON against HIPAA/CMS rules.")
    ap.add_argument("--rules", type=Path, default=Path(os.environ.get("HOOK_GUARD_RULES_PATH", str(DEFAULT_RULES_PATH))))
    ap.add_argument("--receipt-log", type=Path, default=DEFAULT_LOG_PATH)
    ap.add_argument("--key", type=Path, default=Path(os.environ.get("HOOK_GUARD_KEY_PATH", str(DEFAULT_PRIV_KEY_PATH))))
    ap.add_argument("--auto-keygen", action="store_true", help="Create the --key file if absent. For demos only.")
    args = ap.parse_args()

    raw_stdin = sys.stdin.buffer.read()
    try:
        payload = json.loads(raw_stdin)
    except (ValueError, RecursionError):
        payload = {"unparsed_stdin_sha256": sha256_hex(raw_stdin)}

    policy = load_policy(args.rules)
    result = evaluate_payload(payload, policy, GuardPaths.build(args.key, args.receipt_log, args.rules))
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

    if result.exit_code == 2:
        print(
            f"[cms-hipaa-hook-guard] DENY [{result.rule_id}] ({', '.join(result.controls)}): "
            f"{result.reason} (receipt seq={receipt['seq']}, sha256={result.payload_sha256[:12]})",
            file=sys.stderr,
        )
        return 2

    # Plain text on purpose. Claude Code validates JSON on stdout and counts an unknown field value as a failed hook.
    print(f"[cms-hipaa-hook-guard] ALLOW [{result.rule_id}] {result.tool_name} (receipt seq={receipt['seq']}, key_id={receipt['key_id']})")
    return 0


if __name__ == "__main__":
    try:
        code = main()
    except SystemExit:
        raise
    except BaseException as exc:
        print(f"[cms-hipaa-hook-guard] FAIL-CLOSED DENY (HOOK-FAIL-CLOSED-01): {type(exc).__name__}: {exc}", file=sys.stderr)
        code = 2
    raise SystemExit(code)
