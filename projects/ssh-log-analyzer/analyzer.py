#!/usr/bin/env python3
"""Flag likely SSH brute-force sources in an OpenSSH auth log."""
import argparse
import re
import sys
from collections import defaultdict

FAILED = re.compile(
    r"sshd(?:-session)?\[\d+\]: Failed password for (?:invalid user )?"
    r"(?P<user>.*) from (?P<ip>\S+) port \d+"
)
ACCEPTED = re.compile(
    r"sshd(?:-session)?\[\d+\]: Accepted \S+ for (?P<user>\S+) from (?P<ip>\S+) port \d+"
)


def analyze(lines, threshold=5):
    """Return suspicious source IPs, most failures first.

    Counts cover the whole file; there is no time window.
    """
    failures = defaultdict(int)
    users = defaultdict(set)
    success_after = set()
    for line in lines:
        if m := FAILED.search(line):
            failures[m["ip"]] += 1
            users[m["ip"]].add(m["user"])
        elif m := ACCEPTED.search(line):
            if failures.get(m["ip"], 0) >= threshold:
                success_after.add(m["ip"])
    return [
        {
            "ip": ip,
            "failures": count,
            "users": sorted(users[ip]),
            "success_after_failures": ip in success_after,
        }
        for ip, count in sorted(failures.items(), key=lambda kv: -kv[1])
        if count >= threshold
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("logfile")
    parser.add_argument("-t", "--threshold", type=int, default=5)
    args = parser.parse_args()
    with open(args.logfile, errors="replace") as handle:
        results = analyze(handle, args.threshold)
    if not results:
        print("No source reached the threshold.")
        return 0
    for r in results:
        flag = "  ** LOGIN SUCCEEDED AFTER FAILURES **" if r["success_after_failures"] else ""
        # repr() stops attacker-chosen usernames from injecting terminal codes
        print(f"{r['ip']}: {r['failures']} failures, users={r['users']!r}{flag}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
