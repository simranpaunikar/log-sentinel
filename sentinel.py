#!/usr/bin/env python3
"""
log-sentinel: detect SSH attacks in Linux auth logs.

Detections (mapped to MITRE ATT&CK):
  - Brute force        T1110.001  many failed logins from one IP inside a time window
  - Password spraying  T1110.003  one IP failing against many different usernames
  - Likely compromise  T1078      a successful login from an IP that was brute-forcing
  - Invalid-user scan  T1087      probing for usernames that don't exist

Usage:
  python sentinel.py sample_logs/auth.log
  python sentinel.py auth.log --json findings.json --report report.md
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from dataclasses import dataclass, field, asdict
from datetime import datetime, timedelta

# --- Parsing -----------------------------------------------------------------

LINE_RE = re.compile(
    r"^(?P<ts>\w{3}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+sshd\[\d+\]:\s+(?P<msg>.*)$"
)
FAILED_RE = re.compile(r"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+)")
ACCEPTED_RE = re.compile(r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>[\d.]+)")
INVALID_RE = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>[\d.]+)")


@dataclass
class Event:
    ts: datetime
    kind: str  # "failed" | "accepted" | "invalid"
    user: str
    ip: str


def parse_line(line: str, year: int) -> Event | None:
    m = LINE_RE.match(line.strip())
    if not m:
        return None
    ts = datetime.strptime(f"{year} {m['ts']}", "%Y %b %d %H:%M:%S")
    msg = m["msg"]
    for kind, rx in (("failed", FAILED_RE), ("accepted", ACCEPTED_RE), ("invalid", INVALID_RE)):
        hit = rx.search(msg)
        if hit:
            return Event(ts, kind, hit["user"], hit["ip"])
    return None


def parse_file(path: str, year: int) -> tuple[list[Event], int]:
    events, total = [], 0
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            total += 1
            ev = parse_line(line, year)
            if ev:
                events.append(ev)
    return events, total


# --- Detection ---------------------------------------------------------------

@dataclass
class Finding:
    rule: str
    mitre: str
    severity: str
    ip: str
    first_seen: str
    last_seen: str
    detail: str
    users: list[str] = field(default_factory=list)


def detect(events: list[Event], threshold: int = 10, window_min: int = 5,
           spray_users: int = 5, invalid_users: int = 5) -> list[Finding]:
    findings: list[Finding] = []
    by_ip: dict[str, list[Event]] = defaultdict(list)
    for ev in sorted(events, key=lambda e: e.ts):
        by_ip[ev.ip].append(ev)

    window = timedelta(minutes=window_min)
    for ip, evs in by_ip.items():
        fails = [e for e in evs if e.kind == "failed"]

        # Brute force: sliding window over failed logins
        brute_start = None
        left = 0
        for right in range(len(fails)):
            while fails[right].ts - fails[left].ts > window:
                left += 1
            if right - left + 1 >= threshold:
                brute_start = fails[left]
                break
        if brute_start:
            findings.append(Finding(
                rule="SSH brute force", mitre="T1110.001", severity="HIGH", ip=ip,
                first_seen=fails[0].ts.isoformat(sep=" "), last_seen=fails[-1].ts.isoformat(sep=" "),
                detail=f"{len(fails)} failed logins; >= {threshold} within {window_min} min",
                users=sorted({e.user for e in fails}),
            ))

        # Password spraying: many distinct usernames from one IP
        users = {e.user for e in fails}
        if len(users) >= spray_users:
            findings.append(Finding(
                rule="Password spraying", mitre="T1110.003", severity="HIGH", ip=ip,
                first_seen=fails[0].ts.isoformat(sep=" "), last_seen=fails[-1].ts.isoformat(sep=" "),
                detail=f"failed logins against {len(users)} different accounts",
                users=sorted(users),
            ))

        # Likely compromise: success shortly after a real brute-force burst from the same IP.
        # (An earlier version counted ALL prior failures, which flagged staff typos spread
        #  over days as compromises -- tuned to require a burst inside the window.)
        if brute_start:
            for ok in (e for e in evs if e.kind == "accepted" and e.ts >= brute_start.ts):
                prior = [f for f in fails if ok.ts - window * 6 <= f.ts < ok.ts]
                if len(prior) >= threshold:
                    findings.append(Finding(
                        rule="Successful login after brute force", mitre="T1078", severity="CRITICAL",
                        ip=ip, first_seen=prior[0].ts.isoformat(sep=" "), last_seen=ok.ts.isoformat(sep=" "),
                        detail=f"'{ok.user}' logged in after {len(prior)} failures from the same IP",
                        users=[ok.user],
                    ))
                    break

        # Username enumeration
        invalid = {e.user for e in evs if e.kind == "invalid"}
        if len(invalid) >= invalid_users:
            inv = [e for e in evs if e.kind == "invalid"]
            findings.append(Finding(
                rule="Username enumeration", mitre="T1087", severity="MEDIUM", ip=ip,
                first_seen=inv[0].ts.isoformat(sep=" "), last_seen=inv[-1].ts.isoformat(sep=" "),
                detail=f"probed {len(invalid)} non-existent usernames",
                users=sorted(invalid)[:10],
            ))

    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    return sorted(findings, key=lambda f: (order[f.severity], f.ip))


# --- Reporting ---------------------------------------------------------------

def to_markdown(findings: list[Finding], total_lines: int, events: list[Event], source: str) -> str:
    ips = {e.ip for e in events}
    out = [
        "# log-sentinel report",
        "",
        f"**Source:** `{source}`  ",
        f"**Lines scanned:** {total_lines:,} · **SSH auth events:** {len(events):,} · **Unique IPs:** {len(ips)}  ",
        f"**Findings:** {len(findings)}",
        "",
        "| Severity | Rule | MITRE | Source IP | Window | Detail |",
        "|---|---|---|---|---|---|",
    ]
    for f in findings:
        out.append(f"| {f.severity} | {f.rule} | {f.mitre} | `{f.ip}` | {f.first_seen} → {f.last_seen} | {f.detail} |")
    if not findings:
        out.append("| — | No suspicious activity found | — | — | — | — |")
    out += ["", "## Recommended response", ""]
    if any(f.severity == "CRITICAL" for f in findings):
        out.append("- **Treat accounts in CRITICAL findings as compromised:** disable them, rotate credentials, and review their session activity.")
    if findings:
        out.append("- Block the listed source IPs at the firewall (e.g. `fail2ban`, `iptables`).")
        out.append("- Disable password authentication for SSH and require keys (`PasswordAuthentication no`).")
        out.append("- Disable direct root login (`PermitRootLogin no`).")
    return "\n".join(out) + "\n"


def print_table(findings: list[Finding]) -> None:
    if not findings:
        print("No suspicious activity found.")
        return
    print(f"{'SEVERITY':<9} {'MITRE':<10} {'IP':<16} RULE / DETAIL")
    for f in findings:
        print(f"{f.severity:<9} {f.mitre:<10} {f.ip:<16} {f.rule}: {f.detail}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Detect SSH attacks in Linux auth logs.")
    ap.add_argument("logfile")
    ap.add_argument("--year", type=int, default=datetime.now().year, help="year for syslog timestamps")
    ap.add_argument("--threshold", type=int, default=10, help="failed logins that count as brute force")
    ap.add_argument("--window", type=int, default=5, help="brute-force time window in minutes")
    ap.add_argument("--json", help="write findings as JSON to this path")
    ap.add_argument("--report", help="write a Markdown incident report to this path")
    args = ap.parse_args(argv)

    events, total = parse_file(args.logfile, args.year)
    findings = detect(events, threshold=args.threshold, window_min=args.window)
    print(f"Scanned {total:,} lines, {len(events):,} SSH auth events, {len({e.ip for e in events})} unique IPs\n")
    print_table(findings)

    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump([asdict(f) for f in findings], fh, indent=2)
    if args.report:
        with open(args.report, "w", encoding="utf-8") as fh:
            fh.write(to_markdown(findings, total, events, args.logfile))
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
