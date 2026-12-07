"""Builds fake authentication logs (VPN, Microsoft 365 style, SSH) and an IP geo table. Documentation IP ranges only."""
import csv
import json
import random
from datetime import datetime, timedelta, timezone

random.seed(33)
IST = timezone(timedelta(hours=5, minutes=30))
T0 = datetime(2026, 12, 6, 8, 0, 0, tzinfo=IST)
users = ["%s.%s" % (a, b) for a, b in zip(
    "a k m r s p d n t v j h l b c g y e f o z q w u".split(),
    "shah iyer rao gupta nair joshi das khan menon sinha patel mehta bose roy sen jain kaur pillai ghosh verma lal dutt shetty rane".split())]
ev = []


def add(t, source, user, ip, result, ua="Mozilla/5.0", proto="web", reason=""):
    ev.append({"time": t.isoformat(), "source": source, "user": user + "@example.test", "ip": ip, "result": result,
               "user_agent": ua, "protocol": proto, "reason": reason})


# normal day: every user logs in from an Indian home IP, some typos
for u in users:
    ip = "192.0.2.%d" % random.choice([n for n in range(10, 91) if n != 77])
    for k in range(random.randint(2, 4)):
        t = T0 + timedelta(minutes=random.randint(0, 300))
        if random.random() < .12:
            add(t - timedelta(seconds=20), random.choice(["vpn", "m365"]), u, ip, "fail", reason="bad_password")
        add(t, random.choice(["vpn", "m365"]), u, ip, "success")
# S1 classic password spray from one IP, 2 tries per user, one hit
t = T0 + timedelta(hours=1)
for i, u in enumerate(users[:18]):
    for k in range(2):
        add(t + timedelta(minutes=i * 2 + k), "m365", u, "203.0.113.60", "fail", ua="python-requests/2.31", reason="bad_password")
add(t + timedelta(minutes=40), "m365", "m.rao", "203.0.113.60", "success", ua="python-requests/2.31")
add(t + timedelta(minutes=48), "m365", "m.rao", "203.0.113.60", "success", ua="python-requests/2.31", proto="imap")
# S2 distributed low and slow, same /24, same UA
for n in range(11):
    ip = "198.51.100.%d" % (10 + n)
    for k, u in enumerate(random.sample(users, 3)):
        add(T0 + timedelta(hours=2, minutes=n * 7 + k * 3), "vpn", u, ip, "fail", ua="python-httpx/0.27", reason="bad_password")
add(T0 + timedelta(hours=3, minutes=40), "vpn", "d.khan", "198.51.100.17", "success", ua="python-httpx/0.27")
# S3 single-account brute force on SSH
for k in range(40):
    add(T0 + timedelta(hours=2, minutes=30, seconds=k * 9), "ssh", "svc_backup", "192.0.2.77", "fail", ua="libssh2", proto="ssh", reason="bad_password")
# S4 MFA fatigue
t = T0 + timedelta(hours=3)
add(t, "m365", "a.shah", "203.0.113.99", "password_ok")
for k in range(7):
    add(t + timedelta(minutes=1 + k), "m365", "a.shah", "203.0.113.99", "mfa_denied", reason="push_denied")
add(t + timedelta(minutes=9), "m365", "a.shah", "203.0.113.99", "mfa_approved")
# S5 impossible travel
add(T0 + timedelta(hours=1, minutes=5), "vpn", "k.iyer", "192.0.2.33", "success")
add(T0 + timedelta(hours=1, minutes=45), "m365", "k.iyer", "198.51.100.200", "success")
ev.sort(key=lambda e: e["time"])
with open("samples/auth.jsonl", "w") as f:
    f.write("\n".join(json.dumps(e) for e in ev) + "\n")
with open("samples/geo.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["network", "country", "asn", "lat", "lon"])
    w.writerows([["192.0.2.0/24", "IN", "AS64500 HomeISP", 19.07, 72.87], ["203.0.113.0/24", "RU", "AS64511 BulletHost", 55.75, 37.61],
                 ["198.51.100.0/25", "NL", "AS64512 CloudVPS", 52.37, 4.89], ["198.51.100.128/25", "DE", "AS64513 EuroNet", 50.11, 8.68]])
print(len(ev), "events")
