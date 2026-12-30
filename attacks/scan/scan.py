#!/usr/bin/env python3
"""Known-vulnerability scan of the desktop image: components.json against the NVD, Go modules against OSV.
Sends only names and versions of public software. Takes about four minutes, because the NVD allows few requests.

usage: scan.py > results.txt        A finding is a match by version number. It says nothing about whether we use that code.
"""
import json, sys, time, urllib.error, urllib.parse, urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent


def get(url, data=None):
    for wait in (0, 15, 40):
        time.sleep(wait)
        try:
            q = urllib.request.Request(url, data=data, headers={"User-Agent": "component-scan", "Content-Type": "application/json"})
            return json.load(urllib.request.urlopen(q, timeout=60))
        except (urllib.error.URLError, TimeoutError) as e:
            last = e
    raise last


def severity(cve):
    for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if cve.get("metrics", {}).get(k):
            d = cve["metrics"][k][0]["cvssData"]
            return d["baseScore"], d.get("attackVector", d.get("accessVector", "?"))
    return 0, "not rated"


print("Scan of", time.strftime("%Y-%m-%d"), "\n")
missing, total, failed = [], 0, []
for c in json.loads((HERE / "components.json").read_text())["components"]:
    if not c["cpe"]:
        missing.append(f"{c['name']} {c['version']}")
        continue
    try:
        r = get("https://services.nvd.nist.gov/rest/json/cves/2.0?" + urllib.parse.urlencode({"cpeName": c["cpe"]}) + "&isVulnerable&noRejected")  # not products that only run on it
    except Exception as e:
        failed.append(f"{c['name']}: {e}")
        time.sleep(6.5)
        continue
    found = sorted(((severity(v["cve"]), v["cve"]) for v in r["vulnerabilities"]), key=lambda x: -x[0][0])
    total += len(found)
    print(f"{c['name']} {c['version'][:20]}: {r['totalResults']}", flush=True)
    for (score, vector), v in found:
        text = next((d["value"] for d in v["descriptions"] if d["lang"] == "en"), "")
        print(f"    {v['id']}  {score}  {vector}  {v['published'][:10]}  {' '.join(text.split())[:150]}")
    time.sleep(6.5)
mods = [l.split() for l in (HERE.parents[1] / "third_party/LOCK.txt").read_text().splitlines() if l and not l.startswith("#")]
r = get("https://api.osv.dev/v1/querybatch", json.dumps({"queries": [{"package": {"ecosystem": "Go", "name": m[0]}, "version": m[1]} for m in mods]}).encode())
print("\nGo modules (OSV):")
for m, x in zip(mods, r["results"]):
    ids = [v["id"] for v in x.get("vulns", [])]
    total += len(ids)
    print(f"{m[0]} {m[1]}: {len(ids)} {' '.join(ids)}")
print(f"\nTotal: {total}\nNot scanned, no entry in the NVD's product list: {'; '.join(missing)}\nRequests that failed: {'; '.join(failed) or 'none'}")
sys.exit(1 if failed else 0)
