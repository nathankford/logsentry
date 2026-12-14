from logsentry import detect, parse


def line(second, result="Failed", user="root"):
    return (f"Dec 14 09:00:{second:02d} host sshd[1]: {result} password for "
            f"{user} from 203.0.113.7 port 22 ssh2")


def severities(lines):
    return [a[0] for a in detect([parse(x) for x in lines])]


def test_below_threshold_is_quiet():
    assert severities([line(i) for i in range(4)]) == []


def test_success_after_brute_force_is_critical():
    lines = [line(i) for i in range(5)] + [line(9, "Accepted")]
    assert severities(lines) == ["CRITICAL", "HIGH"]


def test_crafted_username_cannot_spoof_the_ip():
    event = parse(line(1, user="invalid user x from 198.51.100.1 port 1 ssh2"))
    assert event["ip"] == "203.0.113.7"


def test_unrelated_lines_are_ignored():
    assert parse("Dec 14 09:00:00 host cron[1]: session opened") is None
