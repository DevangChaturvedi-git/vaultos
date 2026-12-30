#!/usr/bin/env python3
"""Known-vulnerability scan: Buildroot SBOM components by CPE against the NVD API, Go modules
against OSV. usage: vulnscan.py <sbom-cyclonedx.json> <third_party/LOCK.txt>"""
import json, sys, time, urllib.request, urllib.parse
sbom, lock = sys.argv[1], sys.argv[2]
def get(url, data=None):
    req = urllib.request.Request(url, data=data, headers={"User-Agent": "vaultos-vulnscan", "Content-Type": "application/json"})
    return json.load(urllib.request.urlopen(req, timeout=60))
total = 0
for c in json.load(open(sbom))["components"]:
    cpe = c.get("cpe")
    if not cpe:
        print("%-28s %-14s no CPE (not scanned)" % (c["name"], c.get("version", ""))); continue
    try:
        r = get("https://services.nvd.nist.gov/rest/json/cves/2.0?" + urllib.parse.urlencode({"cpeName": cpe}))
        ids = [v["cve"]["id"] for v in r.get("vulnerabilities", [])]
        total += len(ids)
        print("%-28s %-14s %d CVEs %s" % (c["name"], c.get("version", ""), len(ids), " ".join(ids[:8])))
    except Exception as e:
        print("%-28s %-14s NVD error: %s" % (c["name"], c.get("version", ""), e))
    time.sleep(6.5)  # NVD public rate limit: 5 requests / 30 s
qs = []
for l in open(lock):
    p = l.split()
    if len(p) >= 2 and not l.startswith("#") and p[1].startswith("v"):
        qs.append({"package": {"ecosystem": "Go", "name": p[0]}, "version": p[1]})
r = get("https://api.osv.dev/v1/querybatch", json.dumps({"queries": qs}).encode())
for q, res in zip(qs, r["results"]):
    ids = [v["id"] for v in res.get("vulns", [])]
    total += len(ids)
    print("%-36s %-10s %d advisories %s" % (q["package"]["name"], q["version"], len(ids), " ".join(ids)))
print("TOTAL known issues listed:", total)
