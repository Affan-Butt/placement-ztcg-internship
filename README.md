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
