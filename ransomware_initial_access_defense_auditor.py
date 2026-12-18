#!/usr/bin/env python3
# Ransomware Initial Access Defense Auditor: declared-data audit only. Never connects to a live system.
import argparse, csv, io, json, sys
from pathlib import Path

DESCRIPTION = 'Audit declared defenses against ransomware initial access: phishing-resistant MFA, exposed services, patch latency, macro control and edge-device hardening. Dependency-free Python CLI.'
TITLE = 'Ransomware Initial Access Defense Auditor'
TOOL = 'ransomware-initial-access-defense-auditor'
ITEMS_KEY = 'access_surfaces'
ITEM_LABEL = 'access surface'
# key, severity, weight, title, detail, fix. True means the control is in place.
CHECKS = [('phishing_resistant_mfa', 'critical', 20, 'MFA is phishable', 'Push fatigue and AiTM kits defeat basic MFA.', 'Deploy phishing-resistant MFA for remote and admin access.'), ('exposed_services_inventoried', 'critical', 18, 'Exposed services not inventoried', 'Forgotten VPNs and RDP are ransomware entry points.', 'Inventory and scan every internet-facing service weekly.'), ('patch_latency_measured', 'high', 14, 'Patch latency not measured', 'Edge CVEs are exploited within days of disclosure.', 'Measure and cap patch latency for edge systems.'), ('macros_blocked', 'high', 12, 'Office macros not blocked', 'Macro malware still delivers loaders at scale.', 'Block internet macros and enforce Mark-of-the-Web policy.'), ('email_auth_enforced', 'high', 12, 'Email authentication not enforced', 'Spoofed mail reaches staff without DMARC enforcement.', 'Enforce SPF, DKIM and DMARC at reject.'), ('vpn_hardened', 'medium', 10, 'VPN not hardened', 'Single-factor VPN is a standing invitation.', 'Require MFA, geo-policy and current firmware on VPN.'), ('user_reporting_channel', 'medium', 8, 'No phishing report channel', 'Staff who cannot report cannot warn you early.', 'Provide one-click phishing reporting with feedback.'), ('access_reviews_done', 'low', 6, 'Remote access not reviewed', 'Stale vendor accounts outlive their contracts.', 'Review remote and vendor access quarterly.')]
SEV_ORDER = {"critical":0,"high":1,"medium":2,"low":3}
CRITICALITY = {"critical":3.0,"high":2.0,"medium":1.5,"low":1.0}

def grade_for(s):
    return "A" if s>=90 else "B" if s>=75 else "C" if s>=60 else "D" if s>=40 else "F"

def audit(data):
    if not isinstance(data, dict):
        raise ValueError("input must be a JSON object")
    org = data.get("organization", "Unnamed organization")
    if not isinstance(org, str) or not org.strip():
        raise ValueError("'organization' must be a non-empty string")
    items = data.get(ITEMS_KEY)
    if not isinstance(items, list) or not items:
        raise ValueError(f"'{ITEMS_KEY}' must be a non-empty list")
    findings, details, seen = [], [], set()
    weighted = weight_total = 0.0
    total_w = sum(c[2] for c in CHECKS)
    for i, item in enumerate(items):
        if not isinstance(item, dict):
            raise ValueError(f"{ITEMS_KEY}[{i}] must be an object")
        iid = item.get("id")
        if not isinstance(iid, str) or not iid.strip():
            raise ValueError(f"{ITEMS_KEY}[{i}]: 'id' must be a non-empty string")
        if iid in seen:
            raise ValueError(f"duplicate id: {iid}")
        seen.add(iid)
        crit = item.get("criticality", "medium")
        if crit not in CRITICALITY:
            raise ValueError(f"{iid}: 'criticality' must be one of {sorted(CRITICALITY)}")
        earned = 0.0
        for key, sev, weight, title, detail, fix in CHECKS:
            v = item.get(key, False)
            if not isinstance(v, bool):
                raise ValueError(f"{iid}: '{key}' must be true or false")
            if v:
                earned += weight
            else:
                findings.append({"severity":sev,"subject":iid,"id":key,
                    "title":title,"detail":detail,"fix":fix})
        score = round(100.0*earned/total_w, 1) if total_w else 0.0
        w = CRITICALITY[crit]
        weighted += score*w; weight_total += w
        details.append({"id":iid,"score":score,"label":crit})
    score = round(weighted/weight_total,1) if weight_total else 0.0
    findings.sort(key=lambda f:(SEV_ORDER[f["severity"]],f["subject"],f["id"]))
    verdict = ("HARDENED" if score>=90 else "SUPERVISED" if score>=75 else
               "EXPOSED" if score>=60 else "UNGUARDED" if score>=40 else "CRITICAL")
    return {"tool":TOOL,"version":"1.0.0","title":TITLE,"organization":org,
            "score":score,"grade":grade_for(score),"verdict":verdict,
            "item_count":len(items),"details":details,"findings":findings}

def render_text(r):
    lines=[r["title"],"="*len(r["title"]),f'Organization: {r["organization"]}',
      f'Score: {r["score"]:.1f}/100  Grade: {r["grade"]}  Verdict: {r["verdict"]}',
      f'Items assessed: {r["item_count"]}  Findings: {len(r["findings"])}',""]
    lines.append("Item scores:")
    for d in r["details"]:
        lines.append(f'  - {d["id"]}: {d["score"]:.1f}/100 ({d["label"]})')
    lines.append("")
    if not r["findings"]:
        lines.append("No findings. Declared posture passes every check in this tool.")
    else:
        lines.append("Findings (most severe first):")
        for f in r["findings"]:
            lines.append(f'[{f["severity"].upper()}] {f["subject"]}: {f["title"]}')
            lines.append(f'  {f["detail"]}'); lines.append(f'  Fix: {f["fix"]}')
    lines += ["","Note: declared-data audit only. Verify declarations against the live system before acting."]
    return "\n".join(lines)+"\n"

def render_csv(r):
    out=io.StringIO(); w=csv.writer(out)
    w.writerow(["severity","subject","finding_id","title","detail","fix","score","grade","verdict"])
    if not r["findings"]:
        w.writerow(["pass","","","No findings","","",r["score"],r["grade"],r["verdict"]])
    for f in r["findings"]:
        w.writerow([f["severity"],f["subject"],f["id"],f["title"],f["detail"],f["fix"],r["score"],r["grade"],r["verdict"]])
    return out.getvalue()

def render(r, fmt):
    if fmt=="json": return json.dumps(r, indent=2)+"\n"
    if fmt=="csv": return render_csv(r)
    return render_text(r)

def main(argv=None):
    ap=argparse.ArgumentParser(description=DESCRIPTION)
    ap.add_argument("input", help="Path to declared JSON input")
    ap.add_argument("--format", choices=["text","json","csv"], default="text")
    ap.add_argument("--output", help="Write report to this file instead of stdout")
    ap.add_argument("--fail-below", type=float, default=None, metavar="SCORE",
                    help="Exit 1 if score is below SCORE (CI gate)")
    args=ap.parse_args(argv)
    if args.fail_below is not None and not (0 <= args.fail_below <= 100):
        print("error: --fail-below must be between 0 and 100", file=sys.stderr); return 2
    try:
        data=json.loads(Path(args.input).read_text(encoding="utf-8"))
        report=audit(data)
    except FileNotFoundError:
        print(f"error: input file not found: {args.input}", file=sys.stderr); return 2
    except json.JSONDecodeError as e:
        print(f"error: invalid JSON: {e}", file=sys.stderr); return 2
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr); return 2
    text=render(report, args.format)
    if args.output:
        try: Path(args.output).write_text(text, encoding="utf-8")
        except OSError as e:
            print(f"error: cannot write output: {e}", file=sys.stderr); return 2
    else:
        sys.stdout.write(text)
    if args.fail_below is not None and report["score"] < args.fail_below:
        return 1
    return 0

if __name__=="__main__":
    raise SystemExit(main())
