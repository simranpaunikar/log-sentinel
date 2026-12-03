# log-sentinel report

**Source:** `sample_logs/auth.log`  
**Lines scanned:** 3,281 · **SSH auth events:** 631 · **Unique IPs:** 7  
**Findings:** 5

| Severity | Rule | MITRE | Source IP | Window | Detail |
|---|---|---|---|---|---|
| CRITICAL | Successful login after brute force | T1078 | `192.0.2.77` | 2026-12-01 22:05:06 → 2026-12-01 22:07:01 | 'backup' logged in after 25 failures from the same IP |
| HIGH | SSH brute force | T1110.001 | `192.0.2.77` | 2026-12-01 22:05:06 → 2026-12-01 22:06:56 | 25 failed logins; >= 10 within 5 min |
| HIGH | Password spraying | T1110.003 | `198.51.100.23` | 2026-12-01 09:40:45 → 2026-12-01 09:49:48 | failed logins against 8 different accounts |
| HIGH | SSH brute force | T1110.001 | `203.0.113.45` | 2026-12-01 03:12:03 → 2026-12-01 03:14:29 | 60 failed logins; >= 10 within 5 min |
| MEDIUM | Username enumeration | T1087 | `203.0.113.99` | 2026-12-02 06:00:08 → 2026-12-02 06:01:17 | probed 7 non-existent usernames |

## Recommended response

- **Treat accounts in CRITICAL findings as compromised:** disable them, rotate credentials, and review their session activity.
- Block the listed source IPs at the firewall (e.g. `fail2ban`, `iptables`).
- Disable password authentication for SSH and require keys (`PasswordAuthentication no`).
- Disable direct root login (`PermitRootLogin no`).
