#!/usr/bin/env python3
"""Ed25519 receipt signer, hash-chain verifier, and CLI for cms-hipaa-hook-guard.

All receipts exclude raw PHI/PII payloads, storing only SHA-256 payload digests,
structural indicator tags, control citations, and Ed25519 signatures chained via
prev_receipt_sha256.
"""
from __future__ import annotations

import argparse
import base64
import fcntl
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

GENESIS_HASH = "0" * 64
DEFAULT_KEY_DIR = Path.home() / ".config" / "cms-hipaa-hook-guard"
DEFAULT_PRIV_KEY_PATH = DEFAULT_KEY_DIR / "ed25519_private.b64"
DEFAULT_PUB_KEY_PATH = DEFAULT_KEY_DIR / "ed25519_public.b64"


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize obj deterministically as UTF-8 canonical JSON."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    """Return lowercase SHA-256 hex digest."""
    return hashlib.sha256(data).hexdigest()


def public_key_id(pub_bytes: bytes) -> str:
    """Return stable 16-hex key identifier derived from raw 32-byte Ed25519 public key."""
    return sha256_hex(pub_bytes)[:16]


def generate_keypair(priv_path: Path, pub_path: Path) -> tuple[bytes, bytes]:
    """Generate a new Ed25519 keypair and persist raw base64 keys with restrictive private permissions."""
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    priv_raw = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_raw = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    priv_path.parent.mkdir(parents=True, exist_ok=True)
    pub_path.parent.mkdir(parents=True, exist_ok=True)
    with open(os.open(priv_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as fh:
        os.chmod(priv_path, 0o600)
        fh.write(base64.b64encode(priv_raw).decode("ascii") + "\n")
    pub_path.write_text(base64.b64encode(pub_raw).decode("ascii") + "\n", encoding="utf-8")
    return priv_raw, pub_raw


def load_private_key(path: Path) -> Ed25519PrivateKey:
    """Load a raw base64 (or PEM) Ed25519 private key."""
    raw_text = path.read_bytes().strip()
    if raw_text.startswith(b"-----BEGIN"):
        loaded = serialization.load_pem_private_key(raw_text, password=None)
        if not isinstance(loaded, Ed25519PrivateKey):
            raise ValueError("PEM key is not an Ed25519 private key")
        return loaded
    raw = base64.b64decode(raw_text, validate=True)
    return Ed25519PrivateKey.from_private_bytes(raw)


def load_public_key_bytes(path: Path) -> bytes:
    """Load raw 32-byte Ed25519 public key from base64 or PEM file."""
    raw_text = path.read_bytes().strip()
    if raw_text.startswith(b"-----BEGIN"):
        loaded = serialization.load_pem_public_key(raw_text)
        if not isinstance(loaded, Ed25519PublicKey):
            raise ValueError("PEM key is not an Ed25519 public key")
        return loaded.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    raw = base64.b64decode(raw_text, validate=True)
    if len(raw) != 32:
        raise ValueError(f"Expected 32-byte Ed25519 public key, got {len(raw)} bytes")
    return raw


def sign_receipt_body(body: dict[str, Any], priv_key: Ed25519PrivateKey) -> dict[str, Any]:
    """Attach key_id, signature_alg, and Ed25519 signature_b64 over canonical body without mutating input."""
    unsigned = {k: v for k, v in body.items() if k != "signature_b64"}
    pub_raw = priv_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    unsigned["signature_alg"] = "Ed25519"
    unsigned["key_id"] = public_key_id(pub_raw)
    sig = priv_key.sign(canonical_json_bytes(unsigned))
    signed = dict(unsigned)
    signed["signature_b64"] = base64.b64encode(sig).decode("ascii")
    return signed


def verify_receipt(receipt: dict[str, Any], pub_bytes: bytes) -> tuple[bool, str]:
    """Verify Ed25519 signature and key_id for one receipt object."""
    if not isinstance(receipt, dict):
        return False, "receipt is not a JSON object"
    if receipt.get("signature_alg") != "Ed25519":
        return False, f"unexpected signature_alg: {receipt.get('signature_alg')!r}"
    sig_b64 = receipt.get("signature_b64")
    if not isinstance(sig_b64, str) or not sig_b64:
        return False, "missing signature_b64"
    expected_kid = public_key_id(pub_bytes)
    if receipt.get("key_id") != expected_kid:
        return False, f"key_id mismatch: expected {expected_kid}, got {receipt.get('key_id')!r}"
    unsigned = {k: v for k, v in receipt.items() if k != "signature_b64"}
    try:
        sig = base64.b64decode(sig_b64, validate=True)
        pub = Ed25519PublicKey.from_public_bytes(pub_bytes)
        pub.verify(sig, canonical_json_bytes(unsigned))
        return True, "ok"
    except (InvalidSignature, ValueError) as exc:
        return False, f"invalid signature: {exc}"


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Reject a repeated key: a reader would see one value and the signature check another."""
    if len({k for k, _ in pairs}) != len(pairs):
        raise ValueError("duplicate key")
    return dict(pairs)


def verify_chain(lines: list[str], pub_bytes: bytes) -> tuple[bool, list[str]]:
    """Verify signatures, sequence numbers, and SHA-256 hash chain across JSONL lines.

    A log whose newest lines were cut off still verifies: nothing in a chain says how long it was.
    """
    errors: list[str] = []
    expected_prev = GENESIS_HASH
    expected_seq = 1

    non_empty = [(idx + 1, ln) for idx, ln in enumerate(lines) if ln.strip()]
    if not non_empty:
        return False, ["receipt log is empty"]

    for line_no, raw_line in non_empty:
        try:
            rec = json.loads(raw_line, object_pairs_hook=_no_duplicate_keys)
        except ValueError as exc:
            errors.append(f"line {line_no}: invalid JSON ({exc})")
            continue
        if not isinstance(rec, dict):
            errors.append(f"line {line_no}: receipt is not a JSON object")
            continue

        ok, msg = verify_receipt(rec, pub_bytes)
        if not ok:
            errors.append(f"line {line_no}: {msg}")

        if rec.get("seq") != expected_seq:
            errors.append(f"line {line_no}: seq mismatch (expected {expected_seq}, got {rec.get('seq')!r})")
        if rec.get("prev_receipt_sha256") != expected_prev:
            errors.append(
                f"line {line_no}: prev_receipt_sha256 mismatch "
                f"(expected {expected_prev[:12]}..., got {str(rec.get('prev_receipt_sha256'))[:12]}...)"
            )

        expected_prev = sha256_hex(canonical_json_bytes(rec))
        expected_seq += 1

    return len(errors) == 0, errors


def append_signed_receipt(log_path: Path, body: dict[str, Any], priv_key: Ed25519PrivateKey) -> dict[str, Any]:
    """Append a hash-chained, Ed25519-signed receipt under an advisory file lock."""
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with open(log_path, "a+", encoding="utf-8") as fh:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        try:
            fh.seek(0)
            existing = [ln for ln in fh.read().splitlines() if ln.strip()]
            if existing:
                last_obj = json.loads(existing[-1])
                seq = int(last_obj["seq"]) + 1
                prev_hash = sha256_hex(canonical_json_bytes(last_obj))
            else:
                seq = 1
                prev_hash = GENESIS_HASH

            full_body = {
                "receipt_version": "0.1",
                "seq": seq,
                "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "prev_receipt_sha256": prev_hash,
                **body,
            }
            signed = sign_receipt_body(full_body, priv_key)
            fh.write(json.dumps(signed, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n")
            fh.flush()
            return signed
        finally:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


def main() -> int:
    ap = argparse.ArgumentParser(description="Manage Ed25519 keys and verify JSONL compliance receipts.")
    sub = ap.add_subparsers(dest="cmd", required=True)

    kg = sub.add_parser("keygen", help="Generate an Ed25519 signing/verification keypair.")
    kg.add_argument("--priv", type=Path, default=DEFAULT_PRIV_KEY_PATH)
    kg.add_argument("--pub", type=Path, default=DEFAULT_PUB_KEY_PATH)

    vf = sub.add_parser("verify", help="Verify Ed25519 signatures and hash chain for a JSONL receipt log.")
    vf.add_argument("log", type=Path, help="Path to JSONL compliance receipt log.")
    vf.add_argument("--pubkey", type=Path, default=DEFAULT_PUB_KEY_PATH, help="Path to Ed25519 public key.")

    args = ap.parse_args()
    if args.cmd == "keygen":
        if args.priv.exists():
            print(f"FAIL: {args.priv} already exists. A new key would orphan every receipt it signed.", file=sys.stderr)
            return 1
        _, pub_raw = generate_keypair(args.priv, args.pub)
        print(f"generated key_id={public_key_id(pub_raw)} priv={args.priv} pub={args.pub}")
        return 0

    try:
        pub_bytes = load_public_key_bytes(args.pubkey)
        lines = args.log.read_text(encoding="utf-8").splitlines()
    except (OSError, ValueError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1

    ok, errors = verify_chain(lines, pub_bytes)
    n = sum(1 for ln in lines if ln.strip())
    if ok:
        print(f"PASS: verified {n} signed receipt(s) in {args.log} (key_id={public_key_id(pub_bytes)})")
        return 0
    for err in errors:
        print(f"FAIL: {err}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
