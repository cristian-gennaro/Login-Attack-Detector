import argparse
import sys
from pathlib import Path

import pandas as pd
from detector.parser import parse_auth_log
from detector import rules

# Read the log file name from the command (default: auth.log)
arg_parser = argparse.ArgumentParser(description="Detect login attacks in an SSH auth log.")
arg_parser.add_argument("logfile", nargs="?", default="auth.log",
                        help="path to the log file to analyze (default: auth.log)")
arg_parser.add_argument("-o", "--output", default="alerts.csv",
                        help="where to save the alerts (default: alerts.csv)")
args = arg_parser.parse_args()

# Stop with a clear message if the file doesn't exist
if not Path(args.logfile).is_file():
    print(f"Error: file '{args.logfile}' not found.")
    sys.exit(1)

df = parse_auth_log(args.logfile)
if df.empty:
    print(f"No login events found in '{args.logfile}'.")
    sys.exit(0)

print(f"Analyzing {args.logfile}: parsed {len(df)} login events\n")

alerts = (rules.brute_force(df)
          + rules.password_spray(df)
          + rules.success_after_failures(df))

if not alerts:
    print("No suspicious activity found.")
else:
    for a in alerts:
        print(f"[{a['severity'].upper()}] {a['rule']} from {a['ip']} - {a['detail']} (MITRE {a['mitre']})")

pd.DataFrame(alerts).to_csv(args.output, index=False)
print(f"\n{len(alerts)} alerts saved to {args.output}")