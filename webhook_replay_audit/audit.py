"""Audit a log of signed webhook deliveries.

Signature scheme (Stripe-style, common for payment webhooks):
    header  X-Signature: t=<unix seconds>,v1=<hex hmac>
    hmac    HMAC-SHA256(secret, f"{t}.{raw_body}")

Each log line is JSON: {"received_at": ISO-8601, "signature": str|null, "body": str}
The body is a JSON string with "id", "type", "created" (unix seconds), "object_id".
"""
from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from datetime import datetime

TOLERANCE_SECONDS = 300


@dataclass(frozen=True)
class Finding:
    line: int
    code: str
    detail: str


def sign(secret: str, timestamp: int, body: str) -> str:
    mac = hmac.new(secret.encode(), f"{timestamp}.{body}".encode(), hashlib.sha256)
    return f"t={timestamp},v1={mac.hexdigest()}"


def parse_signature(header: str | None) -> tuple[int, str] | None:
    if not header:
        return None
    parts = dict(p.split("=", 1) for p in header.split(",") if "=" in p)
    try:
        return int(parts["t"]), parts["v1"]
    except (KeyError, ValueError):
        return None


def signature_ok(secret: str, header: str | None, body: str) -> bool:
    parsed = parse_signature(header)
    if parsed is None:
        return False
    ts, given = parsed
    expected = sign(secret, ts, body).split("v1=", 1)[1]
    return hmac.compare_digest(expected, given)


def audit(lines: list[dict], secret: str, tolerance: int = TOLERANCE_SECONDS) -> list[Finding]:
    findings: list[Finding] = []
    seen: dict[str, int] = {}
    latest_created: dict[str, tuple[int, int]] = {}
    for n, row in enumerate(lines, start=1):
        body = row.get("body", "")
        header = row.get("signature")
        if not header:
            findings.append(Finding(n, "missing_signature", "no signature header"))
            continue
        parsed = parse_signature(header)
        if parsed is None:
            findings.append(Finding(n, "malformed_signature", "cannot parse t= and v1="))
            continue
        if not signature_ok(secret, header, body):
            findings.append(Finding(n, "bad_signature", "HMAC does not match body"))
            continue
        # From here the signature is valid.
        received = int(datetime.fromisoformat(row["received_at"]).timestamp())
        skew = received - parsed[0]
        if abs(skew) > tolerance:
            findings.append(Finding(n, "stale_timestamp", f"signed {skew}s before receipt (limit {tolerance}s)"))
        try:
            event = json.loads(body)
            event_id = event["id"]
        except (ValueError, KeyError, TypeError):
            findings.append(Finding(n, "unreadable_body", "valid signature but body has no event id"))
            continue
        if event_id in seen:
            findings.append(Finding(n, "duplicate_event", f"{event_id} already delivered on line {seen[event_id]}"))
            continue
        seen[event_id] = n
        obj, created = event.get("object_id"), event.get("created")
        if obj is not None and isinstance(created, int):
            if obj in latest_created and created < latest_created[obj][0]:
                findings.append(
                    Finding(n, "out_of_order", f"{event_id} is older than line {latest_created[obj][1]} for {obj}")
                )
            else:
                latest_created[obj] = (created, n)
    return findings


def naive_accepts(lines: list[dict], secret: str) -> int:
    """How many deliveries a verifier that only checks the HMAC would accept."""
    return sum(1 for r in lines if signature_ok(secret, r.get("signature"), r.get("body", "")))


def load(path: str) -> list[dict]:
    with open(path, encoding="utf-8") as fh:
        return [json.loads(x) for x in fh if x.strip()]


def report(lines: list[dict], findings: list[Finding], secret: str) -> str:
    out = [f"deliveries: {len(lines)}", f"findings: {len(findings)}"]
    flagged = {f.line for f in findings}
    out.append(f"accepted by an HMAC-only check: {naive_accepts(lines, secret)}")
    out.append(f"accepted by this audit: {len(lines) - len(flagged)}")
    for f in findings:
        out.append(f"  line {f.line}: {f.code}: {f.detail}")
    return "\n".join(out)
