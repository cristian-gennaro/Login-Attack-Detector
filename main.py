import pandas as pd
from detector.parser import parse_auth_log
from detector import rules

df = parse_auth_log("auth.log")
print(f"Parsed {len(df)} login events\n")

alerts = (rules.brute_force(df)
          + rules.password_spray(df)
          + rules.success_after_failures(df))

for a in alerts:
    print(f"[{a['severity'].upper()}] {a['rule']} from {a['ip']} - {a['detail']} (MITRE {a['mitre']})")

pd.DataFrame(alerts).to_csv("alerts.csv", index=False)
print(f"\n{len(alerts)} alerts saved to alerts.csv")