# LogSentry

A command line tool that reads a Linux SSH log and flags signs of password attacks.
Python standard library only.

| Severity | Meaning |
|---|---|
| CRITICAL | A login succeeded after repeated failures |
| HIGH | Many failed logins from one IP in a short window |
| MEDIUM | One IP tried several usernames that don't exist |

## Run it
    python logsentry.py sample/auth.log
    python logsentry.py sample/auth.log --threshold 10 --minutes 5 --json

## Test it
    pip install -r requirements.txt
    python -m pytest

## Limitations
- Reads OpenSSH login lines only
- Syslog timestamps have no year, so logs spanning New Year are misordered
- Attacks spread across many IPs are not detected

The sample log is made up. Only analyse logs you have permission to read.
