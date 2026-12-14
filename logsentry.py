"""Find suspicious SSH logins in a Linux auth log."""
import argparse
import ipaddress
import json
import re
import sys
from collections import defaultdict
from datetime import datetime, timedelta

# Anchored to the sshd tag and the end of the line, because usernames are
# chosen by the attacker and could contain text that imitates a log entry.
LINE = re.compile(
    r"^(?P<time>\d{4}-\d\d-\d\dT\S+|[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d) \S+ "
    r"sshd(?:-session)?\[\d+\]: (?P<result>Failed|Accepted) \S+ for "
    r"(?P<invalid>invalid user )?(?P<user>.*) from (?P<ip>\S+) port \d+ ssh2(?::.*)?$"
)


def parse(line):
    """Return a login event, or None for any other line."""
    m = LINE.match(line.rstrip())
    if not m:
        return None
    try:
        ipaddress.ip_address(m["ip"])
        if m["time"][0].isdigit():
            time = datetime.fromisoformat(m["time"]).replace(tzinfo=None)
        else:  # syslog omits the year; 2000 is a leap year, so Feb 29 parses
            time = datetime.strptime("2000 " + m["time"], "%Y %b %d %H:%M:%S")
    except ValueError:
        return None
    return {"time": time, "ok": m["result"] == "Accepted", "ip": m["ip"],
            "user": m["user"], "invalid": bool(m["invalid"])}


def detect(events, threshold=5, minutes=10):
    """Return alerts, most severe first."""
    window = timedelta(minutes=minutes)
    by_ip = defaultdict(list)
    for event in sorted(events, key=lambda e: e["time"]):
        by_ip[event["ip"]].append(event)

    alerts = []
    for ip, history in by_ip.items():
        recent, peak, breached = [], 0, set()
        for e in history:
            recent = [t for t in recent if e["time"] - t <= window]
            if not e["ok"]:
                recent.append(e["time"])
                peak = max(peak, len(recent))
            elif len(recent) >= threshold:
                breached.add(e["user"])
        unknown = {e["user"] for e in history if e["invalid"]}
        if breached:
            alerts.append(("CRITICAL", ip, "login succeeded after repeated failures: "
                           + ", ".join(map(repr, sorted(breached)))))
        if peak >= threshold:
            alerts.append(("HIGH", ip, f"{peak} failed logins within {minutes} minutes"))
        if len(unknown) >= 3:
            alerts.append(("MEDIUM", ip, f"tried {len(unknown)} usernames that don't exist"))
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
    return sorted(alerts, key=lambda a: (order[a[0]], a[1]))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("logfile")
    ap.add_argument("--threshold", type=int, default=5)
    ap.add_argument("--minutes", type=int, default=10)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    try:
        with open(args.logfile, encoding="utf-8", errors="replace") as f:
            events = [e for e in map(parse, f) if e]
    except OSError as err:
        sys.exit(f"Cannot read log: {err}")
    alerts = detect(events, args.threshold, args.minutes)
    if args.json:
        print(json.dumps([dict(zip(("severity", "ip", "detail"), a)) for a in alerts], indent=2))
    else:
        print(f"{len(events)} login events, {len(alerts)} alerts")
        for severity, ip, detail in alerts:
            print(f"[{severity}] {ip}: {detail}")


if __name__ == "__main__":
    main()
