import json
import subprocess
import sys
from pathlib import Path

from webhook_replay_audit.audit import audit, naive_accepts, parse_signature, sign, signature_ok

SECRET = "whsec_test"
ROOT = Path(__file__).resolve().parent.parent


def delivery(evt_id="evt_1", obj="o1", created=1000, ts=1000, received=1000, secret=SECRET):
    from datetime import datetime, timezone
    body = json.dumps({"id": evt_id, "object_id": obj, "created": created})
    return {
        "received_at": datetime.fromtimestamp(received, timezone.utc).isoformat(),
        "signature": sign(secret, ts, body),
        "body": body,
    }


def codes(rows):
    return [f.code for f in audit(rows, SECRET)]


def test_clean_log_has_no_findings():
    assert codes([delivery("a", created=1, ts=1, received=1), delivery("b", created=2, ts=2, received=2)]) == []


def test_bad_signature_wrong_secret():
    assert codes([delivery(secret="other")]) == ["bad_signature"]


def test_tampered_body():
    d = delivery()
    d["body"] = d["body"].replace("o1", "o2")
    assert codes([d]) == ["bad_signature"]


def test_missing_and_malformed_signature():
    a, b = delivery(), delivery("evt_2")
    a["signature"] = None
    b["signature"] = "garbage"
    assert codes([a, b]) == ["missing_signature", "malformed_signature"]


def test_stale_timestamp():
    assert codes([delivery(ts=0, received=1000)]) == ["stale_timestamp"]


def test_tolerance_is_configurable():
    rows = [delivery(ts=0, received=1000)]
    assert audit(rows, SECRET, tolerance=2000) == []


def test_duplicate_event():
    assert codes([delivery(), delivery()]) == ["duplicate_event"]


def test_out_of_order_same_object_only():
    late = delivery("b", obj="o1", created=5)
    assert codes([delivery("a", obj="o1", created=10), late]) == ["out_of_order"]
    other = delivery("b", obj="o2", created=5)
    assert codes([delivery("a", obj="o1", created=10), other]) == []


def test_parse_signature():
    assert parse_signature("t=5,v1=ab") == (5, "ab")
    assert parse_signature("v1=ab") is None
    assert parse_signature("t=x,v1=ab") is None
    assert parse_signature(None) is None


def test_signature_ok_roundtrip():
    h = sign(SECRET, 7, "{}")
    assert signature_ok(SECRET, h, "{}")
    assert not signature_ok(SECRET, h, "{ }")


def test_naive_check_accepts_replays():
    rows = [delivery(), delivery()]
    assert naive_accepts(rows, SECRET) == 2
    assert len(audit(rows, SECRET)) == 1


def test_example_file_matches_documented_numbers():
    out = subprocess.run(
        [sys.executable, "-m", "webhook_replay_audit", "examples/deliveries.jsonl",
         "--secret", "whsec_example_not_real"],
        cwd=ROOT, capture_output=True, text=True,
    )
    assert out.returncode == 1
    assert "accepted by an HMAC-only check: 6" in out.stdout
    assert "accepted by this audit: 3" in out.stdout


def test_cli_exit_zero_on_clean_log(tmp_path):
    p = tmp_path / "log.jsonl"
    p.write_text(json.dumps(delivery(ts=1000, received=1000)) + "\n")
    out = subprocess.run(
        [sys.executable, "-m", "webhook_replay_audit", str(p), "--secret", SECRET],
        cwd=ROOT, capture_output=True, text=True,
    )
    assert out.returncode == 0, out.stdout
