from datetime import datetime

from sentinel import detect, parse_line

YEAR = 2026


def mk(lines):
    return [e for e in (parse_line(l, YEAR) for l in lines) if e]


def test_parses_failed_accepted_invalid():
    evs = mk([
        "Dec  1 03:12:01 web-01 sshd[123]: Failed password for root from 203.0.113.45 port 50000 ssh2",
        "Dec  1 03:12:02 web-01 sshd[124]: Failed password for invalid user admin from 198.51.100.23 port 50001 ssh2",
        "Dec  1 03:12:03 web-01 sshd[125]: Accepted publickey for simran from 10.0.0.12 port 50002 ssh2",
        "Dec  1 03:12:04 web-01 sshd[126]: Invalid user pi from 203.0.113.99 port 50003",
        "Dec  1 03:12:05 web-01 CRON[127]: session opened for user root",
    ])
    assert [e.kind for e in evs] == ["failed", "failed", "accepted", "invalid"]
    assert evs[1].user == "admin" and evs[1].ip == "198.51.100.23"
    assert evs[0].ts == datetime(2026, 12, 1, 3, 12, 1)


def test_brute_force_and_compromise():
    lines = [f"Dec  1 03:12:{i:02d} web-01 sshd[1]: Failed password for backup from 192.0.2.77 port 1 ssh2"
             for i in range(12)]
    lines.append("Dec  1 03:13:00 web-01 sshd[1]: Accepted password for backup from 192.0.2.77 port 1 ssh2")
    rules = {f.rule for f in detect(mk(lines))}
    assert "SSH brute force" in rules
    assert "Successful login after brute force" in rules


def test_slow_failures_are_not_brute_force():
    # 12 failures spread one per hour: below the 10-in-5-minutes threshold
    lines = [f"Dec  1 {h:02d}:00:00 web-01 sshd[1]: Failed password for ops from 10.0.0.15 port 1 ssh2"
             for h in range(12)]
    assert not [f for f in detect(mk(lines)) if f.rule == "SSH brute force"]


def test_typos_over_days_are_not_a_compromise():
    # Regression test for a false positive: 10 typos across 10 days, then a normal login
    lines = [f"Dec {d:>2} 09:00:00 web-01 sshd[1]: Failed password for simran from 10.0.0.12 port 1 ssh2"
             for d in range(1, 11)]
    lines.append("Dec 11 09:00:05 web-01 sshd[1]: Accepted publickey for simran from 10.0.0.12 port 1 ssh2")
    assert detect(mk(lines)) == []


def test_password_spraying():
    users = ["admin", "test", "oracle", "postgres", "ubuntu"]
    lines = [f"Dec  1 09:40:{i:02d} web-01 sshd[1]: Failed password for invalid user {u} from 198.51.100.23 port 1 ssh2"
             for i, u in enumerate(users)]
    assert any(f.rule == "Password spraying" for f in detect(mk(lines)))


def test_normal_staff_login_is_clean():
    lines = [
        "Dec  1 09:00:00 web-01 sshd[1]: Failed password for simran from 10.0.0.12 port 1 ssh2",
        "Dec  1 09:00:08 web-01 sshd[1]: Accepted publickey for simran from 10.0.0.12 port 1 ssh2",
    ]
    assert detect(mk(lines)) == []
