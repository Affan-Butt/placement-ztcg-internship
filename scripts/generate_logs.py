#!/usr/bin/env python3
"""Deterministic synthetic auth/API log generator. All data is fake."""
import argparse, json, random
from datetime import datetime, timedelta, timezone

USERS = {f"user{i:02d}": 1000 + i for i in range(1, 21)}
START = datetime(2026, 1, 1, 9, 0, tzinfo=timezone.utc)

def event(t, ip, user, method, path, status, label):
    return {"ts": t, "src_ip": ip, "user": user, "method": method,
            "path": path, "status": status, "label": label}

def generate(seed, n):
    rng = random.Random(seed)
    at = lambda s: START + timedelta(seconds=s)
    events = []
    # Normal baseline: users read only their own records
    for _ in range(n):
        user, uid = rng.choice(list(USERS.items()))
        path = rng.choice([f"/api/users/{uid}", f"/api/users/{uid}/orders", "/api/products"])
        events.append(event(at(rng.randrange(3600)), f"10.0.0.{uid - 1000}",
                            user, "GET", path, 200, "normal"))
    # Brute force: many failed logins, then one success
    s = 900
    for i in range(26):
        s += rng.randint(1, 4)
        events.append(event(at(s), "203.0.113.50", "user07", "POST",
                            "/api/login", 401 if i < 25 else 200, "auth_attack"))
    # IDOR probe: one user walks other users' IDs
    s = 2100
    for uid in range(1001, 1021):
        if uid == USERS["user03"]:
            continue
        s += rng.randint(2, 6)
        status = 200 if uid in (1009, 1014) else 403
        events.append(event(at(s), "198.51.100.23", "user03", "GET",
                            f"/api/users/{uid}", status, "idor_probe"))
    events.sort(key=lambda e: e["ts"])
    for e in events:
        e["ts"] = e["ts"].strftime("%Y-%m-%dT%H:%M:%SZ")
    return events

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--normal", type=int, default=500)
    p.add_argument("--out", default="logs/auth_api.jsonl")
    a = p.parse_args()
    rows = generate(a.seed, a.normal)
    with open(a.out, "w", newline="\n") as f:
        f.writelines(json.dumps(r) + "\n" for r in rows)
    print(f"Wrote {len(rows)} events to {a.out}")
