# Week 1 Task 1: Security Repo and Secret Scanner Guide

For the Cloud Security & DevSecOps virtual internship

## What you will build

| File | Grading area |
| --- | --- |
| `.gitignore`, `.gitleaks.toml`, `.githooks/pre-commit`, `.github/workflows/secret-scan.yml` | Secret scanning and repo hygiene (35%) |
| `SECURITY.md` | Governance policy (25%) |
| `scripts/generate_logs.py` | Synthetic telemetry (25%) |
| `README.md` and a pull request | PR documentation (15%) |

You need Git, Python 3, a GitHub account and Gitleaks. The commands are for Git Bash (on Windows) or a Linux/macOS terminal. If `python3` is not found, use `python`.

## Step 1: Install Gitleaks and create the repo

1. Install Gitleaks: `winget install gitleaks` on Windows, `brew install gitleaks` on macOS, or download it from the [releases page](https://github.com/gitleaks/gitleaks/releases). Reopen the terminal and run `gitleaks version`.
2. On GitHub, create a **public** repo named `placement-ztcg-internship` and tick **Add a README**.
3. Clone it and make a working branch:

```bash
git clone https://github.com/YOUR_USERNAME/placement-ztcg-internship.git
cd placement-ztcg-internship
git checkout -b week1-security-baseline
mkdir -p scripts logs .githooks .github/workflows
```

## Step 2: Harden .gitignore

Create `.gitignore`:

```gitignore
# Secrets and keys
.env
.env.*
!.env.example
*.pem
*.key
*.p12
*.pfx
credentials*.json

# Generated data and local clutter
logs/
__pycache__/
.venv/
.DS_Store
```

## Step 3: Configure secret scanning

Create `.gitleaks.toml`. The default rules already detect PEM private keys and many API tokens; the two extra rules cover `.env` files and bearer tokens.

```toml
title = "placement-ztcg-internship secret scan"

[extend]
useDefault = true

[[rules]]
id = "env-file"
description = "Committed .env file"
path = '''(^|/)\.env(\.(local|dev|development|prod|production|staging|test))?$'''

[[rules]]
id = "bearer-token"
description = "Hardcoded bearer token"
regex = '''(?i)bearer\s+([a-z0-9._~+/-]{20,}=*)'''
secretGroup = 1
keywords = ["bearer"]
```

Create `.githooks/pre-commit`. It blocks a bad commit on your machine, so the secret never reaches GitHub.

```bash
#!/bin/sh
exec gitleaks git --pre-commit --staged --redact -v -c .gitleaks.toml .
```

Turn it on:

```bash
chmod +x .githooks/pre-commit
git config core.hooksPath .githooks
```

Create `.github/workflows/secret-scan.yml` so GitHub also scans every pull request:

```yaml
name: secret-scan
on:
  pull_request:
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  gitleaks:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - name: Run Gitleaks
        run: |
          V=8.30.1
          curl -sSfL https://github.com/gitleaks/gitleaks/releases/download/v$V/gitleaks_${V}_linux_x64.tar.gz | tar xz -C /tmp gitleaks
          /tmp/gitleaks git --redact -v -c .gitleaks.toml .
```

## Step 4: Write SECURITY.md

```markdown
# Security Policy

## Scope
In scope: code, scripts, configuration and workflows in this repository.
Out of scope: GitHub itself, third-party dependencies and services, social engineering,
denial of service, and any system not owned by the maintainer.

## Supported versions
Only the latest commit on `main`.

## Reporting a vulnerability
Use **Security > Report a vulnerability** on this repository (private reporting).
Do not open a public issue. Include the affected file, steps to reproduce and impact.

## Response targets
| Stage | Target |
|---|---|
| Acknowledge | 3 business days |
| Triage and severity rating | 7 days |
| Fix: critical / high | 14 / 30 days |
| Fix: medium / low | 90 days |

## Coordinated disclosure
Please keep details private until a fix is released or 90 days have passed.
We will agree on a publication date with you and credit you if you wish.

## Safe harbor
Good-faith research within this scope, without accessing others' data, is welcome.

## Leaked secrets
Revoke and rotate the secret first, then clean the Git history.
```

Then enable **Private vulnerability reporting** in the repo’s security settings, so the reporting path really works.

## Step 5: Create the log generator

Create `scripts/generate_logs.py`. It produces normal traffic, a brute-force login attack and an IDOR probe (one user requesting other users’ records). The same seed always gives the same output.

```python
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
```

The two `200` responses in the IDOR probe simulate successful unauthorized access, which gives you something to hunt for later.

## Step 6: Write README.md

````markdown
# placement-ztcg-internship
Security lab: secret scanning, disclosure policy and synthetic SIEM logs.

## Setup
Requires Git, Python 3 and Gitleaks.
```bash
git config core.hooksPath .githooks
```

## Scan for secrets
```bash
gitleaks git -v --redact -c .gitleaks.toml .
```

## Generate logs
```bash
mkdir -p logs
python3 scripts/generate_logs.py --seed 42
```
Expected: 545 events. Labels: normal, auth_attack, idor_probe.

## Branch protection (recommended for main)
- Require a pull request before merging
- Require the `gitleaks` status check to pass
- Block force pushes and branch deletion
- Enable GitHub secret scanning and push protection
````

## Step 7: Verify it works

Run the generator twice and compare. The two hashes must match (on macOS use `shasum -a 256`).

```bash
python3 scripts/generate_logs.py && sha256sum logs/auth_api.jsonl
python3 scripts/generate_logs.py && sha256sum logs/auth_api.jsonl
```

Then prove the hook blocks secrets, using fake values:

```bash
echo "DEMO=1" > .env
echo "Authorization: Bearer $(python3 -c 'import secrets;print(secrets.token_urlsafe(30))')" > leak.txt
git add -f .env leak.txt
git commit -m "this should fail"
```

The commit should be rejected with `env-file` and `bearer-token` findings. Take a screenshot, then clean up:

```bash
git reset -q
rm .env leak.txt
```

## Step 8: Open the pull request

```bash
git add .
git update-index --chmod=+x .githooks/pre-commit
git commit -m "Week 1: secret scanning, security policy, log generator"
git push -u origin week1-security-baseline
```

1. Open a pull request on GitHub. Describe what you added, paste the verification commands and attach your screenshot.
2. Wait for the `gitleaks` check to turn green.
3. Under **Settings > Branches** (or **Rules**), protect `main` as listed in the README.
4. Merge the pull request.

## Step 9: Submit

In the **Work Area** tab, paste your pull request URL and a summary like this. Keep only the claims you have checked yourself.

- Hardened `.gitignore` and added Gitleaks rules for `.env` files and bearer tokens, on top of the default key detection.
- Added a pre-commit hook and a GitHub Actions scan; verified that a commit with fake secrets is rejected.
- Wrote `SECURITY.md` with scope, response targets and private coordinated disclosure.
- Built a seeded log generator (545 events: normal, brute force, IDOR); matching hashes confirm repeatable output.
- Documented reproducible commands and branch protection recommendations in the README.
