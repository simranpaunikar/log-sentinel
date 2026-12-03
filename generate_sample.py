#!/usr/bin/env python3
"""Generate a realistic synthetic auth.log with normal traffic and four planted attacks.

All IPs in the attacks use documentation ranges (RFC 5737), so nothing points at a real host.
"""
import random
from datetime import datetime, timedelta

random.seed(42)
START = datetime(2026, 12, 1, 0, 0, 0)
HOST = "web-01"
STAFF = ["simran", "deploy", "backup", "ops"]
OFFICE_IPS = ["10.0.0.12", "10.0.0.15", "10.0.0.21"]
lines = []


def log(ts, msg):
    pid = random.randint(1000, 65000)
    lines.append((ts, f"{ts.strftime('%b %e %H:%M:%S')} {HOST} sshd[{pid}]: {msg}"))


def noise(ts):
    pid = random.randint(1000, 65000)
    msg = random.choice([
        f"CRON[{pid}]: pam_unix(cron:session): session opened for user root(uid=0)",
        f"systemd-logind[{pid}]: New session {random.randint(1, 900)} of user deploy.",
        f"kernel: [UFW BLOCK] IN=eth0 SRC=10.0.0.{random.randint(2, 250)} PROTO=TCP DPT=23",
    ])
    lines.append((ts, f"{ts.strftime('%b %e %H:%M:%S')} {HOST} {msg}"))


# 48 hours of normal activity: staff logins, the odd typo, background noise
t = START
while t < START + timedelta(hours=48):
    t += timedelta(seconds=random.randint(20, 90))
    r = random.random()
    if r < 0.15:
        user, ip = random.choice(STAFF), random.choice(OFFICE_IPS)
        if random.random() < 0.1:
            log(t, f"Failed password for {user} from {ip} port {random.randint(40000, 60000)} ssh2")
            t += timedelta(seconds=8)
        log(t, f"Accepted publickey for {user} from {ip} port {random.randint(40000, 60000)} ssh2")
    else:
        noise(t)

# Attack 1: brute force against root, never succeeds
t = START + timedelta(hours=3, minutes=12)
for _ in range(60):
    t += timedelta(seconds=random.randint(1, 4))
    log(t, f"Failed password for root from 203.0.113.45 port {random.randint(40000, 60000)} ssh2")

# Attack 2: password spraying across many accounts
t = START + timedelta(hours=9, minutes=40)
for user in ["admin", "test", "oracle", "postgres", "ubuntu", "guest", "ftp", "support"]:
    for _ in range(2):
        t += timedelta(seconds=random.randint(20, 60))
        log(t, f"Failed password for invalid user {user} from 198.51.100.23 port {random.randint(40000, 60000)} ssh2")

# Attack 3: brute force that SUCCEEDS (the one an analyst must catch)
t = START + timedelta(hours=22, minutes=5)
for _ in range(25):
    t += timedelta(seconds=random.randint(2, 6))
    log(t, f"Failed password for backup from 192.0.2.77 port {random.randint(40000, 60000)} ssh2")
t += timedelta(seconds=5)
log(t, f"Accepted password for backup from 192.0.2.77 port {random.randint(40000, 60000)} ssh2")

# Attack 4: username enumeration
t = START + timedelta(hours=30)
for user in ["alice", "bob", "jenkins", "git", "hadoop", "minecraft", "pi"]:
    t += timedelta(seconds=random.randint(5, 15))
    log(t, f"Invalid user {user} from 203.0.113.99 port {random.randint(40000, 60000)}")

lines.sort(key=lambda x: x[0])
with open("sample_logs/auth.log", "w", encoding="utf-8") as fh:
    fh.write("\n".join(line for _, line in lines) + "\n")
print(f"Wrote {len(lines):,} lines to sample_logs/auth.log")
