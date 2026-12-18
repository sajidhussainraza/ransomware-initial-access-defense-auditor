<p align="center">
  <img src="assets/banner.svg" alt="Ransomware Initial Access Defense Auditor banner" width="1280">
</p>

<h1 align="center">Ransomware Initial Access Defense Auditor</h1>

<p align="center"><strong>Audit declared defenses against ransomware initial access: phishing-resistant MFA, exposed services, patch latency, macro control and edge-device hardening. Dependency-free Python CLI.</strong></p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green.svg" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/python-3.10%2B-blue.svg" alt="Python 3.10 or newer">
  <img src="https://img.shields.io/badge/dependencies-none-brightgreen.svg" alt="No dependencies">
</p>

## Why this exists

Ransomware starts at the front door. Audit every door. This tool turns a declared access surface posture into a scored,
ranked fix list a reviewer can gate in CI, instead of a spreadsheet nobody
re-reads. Domain: ransomware.

> Only assess systems you own or have permission to assess. This tool only
> reads a JSON file you declare: it never connects to a live system, probes
> a host, or touches the network, and has no network code at all. All
> shipped samples are synthetic.

## Quick start

```bash
python3 ransomware_initial_access_defense_auditor.py examples/sample-hardened.json
python3 ransomware_initial_access_defense_auditor.py examples/sample-exposed.json --format json
python3 ransomware_initial_access_defense_auditor.py examples/sample-critical.json --format csv --output report.csv
python3 ransomware_initial_access_defense_auditor.py examples/sample-exposed.json --fail-below 75
```

Exit codes: 0 on success, 1 when `--fail-below` trips, 2 on usage, file or
validation errors. Expected outputs for every sample are shipped beside the
inputs in `examples/` as `-output.txt`, `-output.json` and `-output.csv`.

## Input format

```json
{
  "organization": "Example Organization",
  "access_surfaces": [
    {"id": "access-surface-1", "criticality": "critical",
     "phishing_resistant_mfa": true, "exposed_services_inventoried": false}
  ]
}
```

Each access surface declares the controls below as true/false (missing counts
as false). `criticality` is one of critical, high, medium, low and weights
that item in the overall score.

## Checks

| Key | Severity | Weight | Finding when absent |
|---|---|---:|---|
| `phishing_resistant_mfa` | critical | 20 | MFA is phishable |
| `exposed_services_inventoried` | critical | 18 | Exposed services not inventoried |
| `patch_latency_measured` | high | 14 | Patch latency not measured |
| `macros_blocked` | high | 12 | Office macros not blocked |
| `email_auth_enforced` | high | 12 | Email authentication not enforced |
| `vpn_hardened` | medium | 10 | VPN not hardened |
| `user_reporting_channel` | medium | 8 | No phishing report channel |
| `access_reviews_done` | low | 6 | Remote access not reviewed |

## Scoring

Per item: earned weight / 100. Overall: criticality-weighted average.
Grades A (90+) to F (below 40); verdicts HARDENED, SUPERVISED, EXPOSED,
UNGUARDED, CRITICAL. See `docs/scoring.md`.

## Tests

```bash
python3 -m unittest discover -s tests
```

## Author

Sajid Hussain Raza, Co-founder and Director, Cyber Legends, Lahore.
https://cyberlegends.org

## License

MIT. See `LICENSE`.
