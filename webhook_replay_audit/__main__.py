import argparse
import sys

from .audit import audit, load, report


def main() -> int:
    p = argparse.ArgumentParser(prog="webhook-replay-audit", description=__doc__)
    p.add_argument("log", help="JSONL file of deliveries")
    p.add_argument("--secret", required=True, help="webhook signing secret")
    p.add_argument("--tolerance", type=int, default=300, help="max signature age in seconds")
    a = p.parse_args()
    lines = load(a.log)
    findings = audit(lines, a.secret, a.tolerance)
    print(report(lines, findings, a.secret))
    return 1 if findings else 0


sys.exit(main())
