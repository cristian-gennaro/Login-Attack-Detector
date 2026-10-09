#  Login Attack Detector

A tool that reads a computer's login records and automatically spots hacking attempts.

## What it does, in plain words

Every time someone tries to log in to a server, the server writes a line in a log file:
who tried, from where, and whether the password was right or wrong.

Nobody has time to read thousands of these lines. This tool reads them for you and
raises an alert when it sees a pattern that looks like an attack.

## How it works

1. **Read**  it opens the login log and pulls out the important parts of each line:
   the time, the username, the attacker's IP address, and whether the login failed or worked.
2. **Check**  it runs those events through three detection rules (below).
3. **Alert**  it prints any attacks it found and saves them to a spreadsheet file (`alerts.csv`).

## What it detects

| Attack | What it looks like | Severity |
|---|---|---|
| **Brute force** | Someone guesses passwords very fast (5+ failures in 60 seconds) | High |
| **Password spraying** | Someone tries many different usernames to find one that exists | High |
| **Possible break-in** | A successful login right after several failures, so the attacker probably got in | Critical |

Each alert is tagged with its **MITRE ATT&CK** code, the standard ID security teams use for attack techniques.

It also avoids false alarms: a normal user who mistypes their password once is **not** flagged.

## Example output

```
Parsed 9 login events

[HIGH] Brute Force from 45.33.12.9 - 5 failed logins in 60s (MITRE T1110.001)
[HIGH] Password Spraying from 45.33.12.9 - 4 different usernames tried (MITRE T1110.003)
[CRITICAL] Possible Compromise from 45.33.12.9 - successful login as 'root' after 5 failures (MITRE T1078)

3 alerts saved to alerts.csv
```

> The included `auth.log` is simulated test data. No real system was attacked.

## How to run it

```bash
python3 -m venv venv
source venv/bin/activate
pip install pandas
python main.py
```

## Project structure

```
detector/
  parser.py   → reads the log file and turns it into a table
  rules.py    → the three attack detection rules
main.py       → runs everything and prints the alerts
auth.log      → sample login data with a simulated attack
```

## Coming next
- Visual dashboard with charts
- Detection of website attacks (SQL injection, scanners)
- Monitoring of failed logins on macOS
