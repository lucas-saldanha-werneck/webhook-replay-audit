"""Write examples/deliveries.jsonl: INVENTED example data, secret is a placeholder."""
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from webhook_replay_audit.audit import sign  # noqa: E402

SECRET = "whsec_example_not_real"
T0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)


def ev(i, typ, obj, created):
    return json.dumps({"id": f"evt_{i}", "type": typ, "object_id": obj, "created": created})


def row(offset, body, sig_ts=None, tamper=False):
    ts = int((T0 + timedelta(seconds=sig_ts if sig_ts is not None else offset)).timestamp())
    sig = sign(SECRET, ts, body)
    if tamper:
        body = body.replace("order_1", "order_9")
    return {"received_at": (T0 + timedelta(seconds=offset)).isoformat(), "signature": sig, "body": body}


base = int(T0.timestamp())
e1 = ev(1, "order.created", "order_1", base)
e2 = ev(2, "payment.succeeded", "order_1", base + 5)
e3 = ev(3, "order.shipped", "order_1", base + 9)
rows = [
    row(1, e1),
    row(6, e2),
    row(7, e2),                      # same event delivered twice
    row(10, e3),
    row(12, e1, sig_ts=-4000),       # old signed payload replayed later
    row(14, e2, tamper=True),        # body changed after signing
    {"received_at": (T0 + timedelta(seconds=15)).isoformat(), "signature": None, "body": e3},
    row(20, ev(4, "order.paid", "order_1", base + 2)),  # older event arriving late
]
out = Path(__file__).parent / "deliveries.jsonl"
out.write_text("\n".join(json.dumps(r) for r in rows) + "\n")
print(f"wrote {out} with {len(rows)} deliveries")
