#!/usr/bin/env python3
"""Analyze SSH authentication logs and generic error logs.

Reads auth.log-style files (and plain text logs), then reports:
  * top source IPs with failed SSH logins (brute-force candidates)
  * failed/successful login counts per hour
  * most frequent error messages
Output: human-readable summary, plus optional CSV/JSON export.
No external dependencies — Python 3.9+ standard library only.
"""
import argparse, csv, json, re, sys
from collections import Counter, defaultdict
from pathlib import Path

FAILED = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)")
ACCEPTED = re.compile(r"Accepted (?:password|publickey) for (\S+) from (\d+\.\d+\.\d+\.\d+)")
INVALID = re.compile(r"Invalid user (\S+) from (\d+\.\d+\.\d+\.\d+)")
ERROR = re.compile(r"\b(ERROR|CRITICAL|FATAL)\b[:\s-]*(.*)", re.I)
TIME = re.compile(r"(\d{2}):\d{2}:\d{2}")

def analyze(path):
    failed_ips, failed_users, accepted_ips = Counter(), Counter(), Counter()
    errors, hourly = Counter(), defaultdict(lambda: {"failed": 0, "accepted": 0})
    lines = 0
    for line in Path(path).read_text(errors="replace").splitlines():
        lines += 1
        hour = TIME.search(line)
        hour = hour.group(1) if hour else "??"
        if m := FAILED.search(line):
            failed_users[m.group(1)] += 1; failed_ips[m.group(2)] += 1
            hourly[hour]["failed"] += 1
        elif m := ACCEPTED.search(line):
            accepted_ips[m.group(2)] += 1; hourly[hour]["accepted"] += 1
        elif m := INVALID.search(line):
            failed_users[m.group(1)] += 1; failed_ips[m.group(2)] += 1
            hourly[hour]["failed"] += 1
        if m := ERROR.search(line):
            errors[m.group(2).strip()[:80] or m.group(1)] += 1
    return {"file": str(path), "lines": lines,
            "failed_total": sum(failed_ips.values()),
            "accepted_total": sum(accepted_ips.values()),
            "top_failed_ips": failed_ips.most_common(10),
            "top_failed_users": failed_users.most_common(10),
            "top_errors": errors.most_common(10),
            "hourly": dict(sorted(hourly.items()))}

def report(r):
    out = [f"Log file        : {r['file']}", f"Lines analyzed  : {r['lines']}",
           f"Failed logins   : {r['failed_total']}", f"Accepted logins : {r['accepted_total']}", "",
           "Top IPs by failed SSH logins (brute-force candidates):"]
    out += [f"  {ip:<16} {n}" for ip, n in r["top_failed_ips"]] or ["  (none)"]
    out += ["", "Top targeted usernames:"]
    out += [f"  {u:<16} {n}" for u, n in r["top_failed_users"]] or ["  (none)"]
    out += ["", "Logins per hour (failed / accepted):"]
    out += [f"  {h}:00  {v['failed']:>4} / {v['accepted']}" for h, v in r["hourly"].items()] or ["  (none)"]
    out += ["", "Most frequent error messages:"]
    out += [f"  {n:>4}  {msg}" for msg, n in r["top_errors"]] or ["  (none)"]
    return "\n".join(out)

def main():
    ap = argparse.ArgumentParser(description="Analyze SSH auth logs and error logs.")
    ap.add_argument("logfile")
    ap.add_argument("--json", metavar="FILE", help="also write JSON report")
    ap.add_argument("--csv", metavar="FILE", help="also write top failed IPs as CSV")
    a = ap.parse_args()
    if not Path(a.logfile).is_file():
        sys.exit(f"error: file not found: {a.logfile}")
    r = analyze(a.logfile)
    print(report(r))
    if a.json:
        Path(a.json).write_text(json.dumps(r, indent=2))
        print(f"\nJSON report written to {a.json}")
    if a.csv:
        with open(a.csv, "w", newline="") as f:
            w = csv.writer(f); w.writerow(["ip", "failed_logins"]); w.writerows(r["top_failed_ips"])
        print(f"CSV report written to {a.csv}")

if __name__ == "__main__":
    main()
