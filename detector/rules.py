def brute_force(df, threshold=5, window="60s"):
    alerts = []
    failed = df[df.event == "failed"]
    for ip, group in failed.groupby("ip"):
        counts = group.set_index("time").sort_index().rolling(window)["user"].count()
        if counts.max() >= threshold:
            alerts.append({"rule": "Brute Force", "ip": ip, "severity": "high",
                           "mitre": "T1110.001",
                           "detail": f"{int(counts.max())} failed logins in {window}"})
    return alerts

def password_spray(df, min_users=4):
    alerts = []
    failed = df[df.event == "failed"]
    for ip, group in failed.groupby("ip"):
        if group.user.nunique() >= min_users:
            alerts.append({"rule": "Password Spraying", "ip": ip, "severity": "high",
                           "mitre": "T1110.003",
                           "detail": f"{group.user.nunique()} different usernames tried"})
    return alerts

def success_after_failures(df, min_fails=3):
    alerts = []
    for ip, group in df.sort_values("time").groupby("ip"):
        fails = 0
        for _, row in group.iterrows():
            if row.event == "failed":
                fails += 1
            else:
                if fails >= min_fails:
                    alerts.append({"rule": "Possible Compromise", "ip": ip,
                                   "severity": "critical", "mitre": "T1078",
                                   "detail": f"successful login as '{row.user}' after {fails} failures"})
                fails = 0
    return alerts