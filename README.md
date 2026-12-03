# log-sentinel 🛡️

**A Python tool that reads Linux SSH logs and flags attacks the way a SOC analyst would, mapped to MITRE ATT&CK.**

On a 3,281-line, 48-hour test log, it detected **all 4 planted attacks**, including a brute force that **succeeded**, with **zero false positives** on normal staff logins.

```
$ python sentinel.py sample_logs/auth.log --year 2026 --report report.md
Scanned 3,281 lines, 631 SSH auth events, 7 unique IPs

SEVERITY  MITRE      IP               RULE / DETAIL
CRITICAL  T1078      192.0.2.77       Successful login after brute force: 'backup' logged in after 25 failures from the same IP
HIGH      T1110.001  192.0.2.77       SSH brute force: 25 failed logins; >= 10 within 5 min
HIGH      T1110.003  198.51.100.23    Password spraying: failed logins against 8 different accounts
HIGH      T1110.001  203.0.113.45     SSH brute force: 60 failed logins; >= 10 within 5 min
MEDIUM    T1087      203.0.113.99     Username enumeration: probed 7 non-existent usernames
```

## What it detects

| Detection | MITRE ATT&CK | Logic |
|---|---|---|
| Successful login after brute force | [T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/) | A login succeeds from an IP that was mid-burst of failures, which is the most important alert |
| SSH brute force | [T1110.001 Password Guessing](https://attack.mitre.org/techniques/T1110/001/) | ≥ 10 failures from one IP inside a 5-minute sliding window |
| Password spraying | [T1110.003 Password Spraying](https://attack.mitre.org/techniques/T1110/003/) | One IP failing against ≥ 5 different usernames |
| Username enumeration | [T1087 Account Discovery](https://attack.mitre.org/techniques/T1087/) | One IP probing ≥ 5 usernames that don't exist |

Thresholds are configurable (`--threshold`, `--window`).

## Run it

```bash
python generate_sample.py                 # builds sample_logs/auth.log (normal traffic + 4 attacks)
python sentinel.py sample_logs/auth.log --year 2026 --json findings.json --report report.md
python -m pytest -q                       # 6 tests
```

No dependencies beyond Python 3.9+ (pytest only for tests). The exit code is `1` when findings exist, so it can run in a cron job or CI pipeline.

Outputs:
- console triage table
- `findings.json`, ready for a SIEM or ticketing system
- `report.md`, an incident summary with recommended response ([example](sample_logs/report.md))

## Tuning a false positive (what I learned)

My first version flagged **3 office IPs as "compromised"**. Over 48 hours, staff had mistyped passwords 10+ times in total before logging in normally. The rule counted *all* earlier failures, not failures in a burst.

I changed it to require a real brute-force burst inside the time window, and added a regression test (`test_typos_over_days_are_not_a_compromise`). Result: 3 false positives → 0, with every real attack still caught. Alert fatigue is a real SOC problem, so this was the most useful part of the project.

## Design notes

- Sample data uses RFC 5737 documentation IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), so nothing points at a real host.
- Parsing uses regex over standard OpenSSH `sshd` syslog lines (Debian/Ubuntu `/var/log/auth.log` format).
- Next steps: GeoIP enrichment, a `journalctl` input mode, and a Sigma-rule export.

## Author

Simran Paunikar, final-year BSc Cyber Security & IT Forensics, University of Limerick
