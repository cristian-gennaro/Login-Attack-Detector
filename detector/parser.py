import re
from datetime import datetime

import pandas as pd


FAILED = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\S+)")
ACCEPTED = re.compile(r"Accepted password for (\S+) from (\S+)")


def parse_auth_log(path, year=2026):
    rows = []
    with open(path) as f:
        for line in f:
            if not line.strip():
                continue
            ts = datetime.strptime(f"{year} {line[:15]}", "%Y %b %d %H:%M:%S")
            if m := FAILED.search(line):
                rows.append({"time": ts, "user": m[1], "ip": m[2], "event": "failed"})
            elif m := ACCEPTED.search(line):
                rows.append({"time": ts, "user": m[1], "ip": m[2], "event": "success"})
    return pd.DataFrame(rows)