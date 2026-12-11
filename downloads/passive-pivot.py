#!/usr/bin/env python3
"""Passive pivot from suspect domains to the rest of a phishing cluster.

Nothing here connects to the suspect sites. Every lookup goes to a third party:
RDAP (rdap.org), DNS over HTTPS (Cloudflare), certificate transparency
(Cert Spotter) and the public search index of urlscan.io. Raw replies are saved
with a capture time, so each finding can be re-checked after the sites are gone.

Standard library only, Python 3.9+.

    python pivot.py --seed a.example --seed b.example \
        --kit-file assets/css/login.css --kit-hash <sha256> \
        --compare other.example --official bank.example --out ../data
"""
import argparse
import csv
import datetime as dt
import json
import pathlib
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

UA = "passive-pivot/1.0"
RDAP = "https://rdap.org/domain/{}"
DOH = "https://cloudflare-dns.com/dns-query?name={}&type={}"
CT = ("https://api.certspotter.com/v1/issuances?domain={}&include_subdomains=true"
      "&expand=dns_names&expand=issuer")
SCAN = "https://urlscan.io/api/v1/search/?size=100&q={}"
RESULT = "https://urlscan.io/result/{}/"


def now():
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def when(stamp):
    return dt.datetime.fromisoformat(stamp.replace("Z", "+00:00")) if stamp else None


def defang(text):
    return text.replace("http", "hxxp").replace(".", "[.]")


class Fetcher:
    """GET JSON, keep a copy, and never let a failed lookup look like 'nothing found'."""

    def __init__(self, raw_dir, pause=2.0):
        self.raw, self.pause, self.errors = raw_dir, pause, []
        raw_dir.mkdir(parents=True, exist_ok=True)

    def get(self, label, url, accept="application/json"):
        request = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": accept})
        for attempt in (1, 2, 3):
            try:
                with urllib.request.urlopen(request, timeout=60) as reply:
                    body = json.load(reply)
                break
            except urllib.error.HTTPError as err:
                if err.code == 429 and attempt < 3:
                    time.sleep(30 * attempt)
                    continue
                self.errors.append(f"{label}: HTTP {err.code} from {url}")
                return None
            except Exception as err:  # network and JSON errors are reported, not hidden
                if attempt < 3:
                    time.sleep(5)
                    continue
                self.errors.append(f"{label}: {err} from {url}")
                return None
        name = re.sub(r"[^a-z0-9]+", "-", label.lower()).strip("-")[:90]
        (self.raw / f"{name}.json").write_text(
            json.dumps({"captured": now(), "url": url, "body": body}, indent=1), encoding="utf-8")
        time.sleep(self.pause)
        return body


def registration(fetch, domain):
    body = fetch.get(f"rdap {domain}", RDAP.format(domain), "application/rdap+json")
    if body is None:
        return {}
    events = {e["eventAction"]: e["eventDate"] for e in body.get("events", [])}
    registrar, abuse = None, None
    for entity in body.get("entities", []):
        if "registrar" not in entity.get("roles", []):
            continue
        for field in entity.get("vcardArray", [None, []])[1]:
            if field[0] == "fn":
                registrar = field[3]
        for sub in entity.get("entities", []):
            if "abuse" in sub.get("roles", []):
                for field in sub.get("vcardArray", [None, []])[1]:
                    if field[0] == "email":
                        abuse = field[3]
    return {
        "registered": events.get("registration"),
        "registrar": registrar,
        "registrar_abuse": abuse,
        "nameservers": sorted(n["ldhName"].lower() for n in body.get("nameservers", [])),
    }


def addresses(fetch, domain):
    body = fetch.get(f"dns {domain}", DOH.format(domain, "A"), "application/dns-json")
    if body is None:
        return None
    return sorted(a["data"] for a in body.get("Answer", []) if a.get("type") == 1)


def certificates(fetch, domain):
    body = fetch.get(f"ct {domain}", CT.format(domain))
    if body is None:
        return None
    return sorted(
        ({"not_before": c["not_before"], "issuer": c["issuer"].get("friendly_name"),
          "names": c["dns_names"], "sha256": c["cert_sha256"]} for c in body),
        key=lambda c: c["not_before"])


def search(fetch, label, query):
    body = fetch.get(label, SCAN.format(urllib.parse.quote(query)))
    if body is None:
        return None
    return [{"domain": r["page"].get("domain"), "time": r["task"]["time"],
             "title": r["page"].get("title"), "scan": RESULT.format(r["_id"])}
            for r in body.get("results", [])]


def under(domain, parents):
    return any(domain == p or domain.endswith("." + p) for p in parents)


def minutes_apart(a, b):
    return abs((when(a) - when(b)).total_seconds()) / 60 if a and b else None


def cert_gap(a, b):
    """Smallest gap in minutes between any certificate of one domain and any of the other."""
    gaps = [minutes_apart(x["not_before"], y["not_before"])
            for x in (a or []) for y in (b or [])
            # a midnight start is a backdated placeholder, not an issuance time
            if "T00:00:00" not in x["not_before"] and "T00:00:00" not in y["not_before"]]
    return min(gaps) if gaps else None


def compare(a, b, window):
    """Links between two domain records. Cloudflare IPs are shared, so IPs are not a link."""
    links = []
    ra, rb = a["rdap"], b["rdap"]
    gap = minutes_apart(ra.get("registered"), rb.get("registered"))
    if gap is not None and gap <= window:
        links.append(f"registered {gap * 60:.0f} s apart")
    if ra.get("registrar") and ra.get("registrar") == rb.get("registrar"):
        links.append("same registrar")
    if ra.get("nameservers") and ra.get("nameservers") == rb.get("nameservers"):
        links.append("same nameserver pair")
    gap = cert_gap(a["certificates"], b["certificates"])
    if gap is not None and gap <= window:
        links.append(f"certificates {gap * 60:.0f} s apart")
    shared = sorted(set(a["kit"]) & set(b["kit"]))
    if shared:
        links.append(f"{len(shared)} shared kit indicator(s)")
    return links


def confidence(links):
    kit = any("kit" in l for l in links)
    timed = any(l.startswith(("registered", "certificates")) for l in links)
    if kit and timed:
        return "high"
    if kit or (timed and len(links) >= 3):
        return "medium"
    return "not linked"


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--seed", action="append", required=True, help="suspect domain (repeatable)")
    ap.add_argument("--kit-file", action="append", default=[], help="file path unique to the kit")
    ap.add_argument("--kit-hash", action="append", default=[], help="SHA-256 of a kit file")
    ap.add_argument("--copied-hash", action="append", default=[],
                    help="SHA-256 of a file taken from the real site; searched, but never listed as an indicator")
    ap.add_argument("--compare", action="append", default=[], help="lookalike to test against the cluster")
    ap.add_argument("--official", action="append", default=[], help="the brand's real domain; never listed")
    ap.add_argument("--window", type=float, default=60, help="minutes that count as 'same batch'")
    ap.add_argument("--out", default="out", help="output folder")
    args = ap.parse_args()

    out = pathlib.Path(args.out)
    fetch = Fetcher(out / "raw")

    # 1. Kit pivot: which other sites serve the same files?
    kit_hits, official_hits = {}, []
    for kind, values, template in (("file", args.kit_file, 'filename:"{}"'),
                                   ("sha256", args.kit_hash, "hash:{}"),
                                   ("copied", args.copied_hash, "hash:{}")):
        for value in values:
            hits = search(fetch, f"kit {kind} {value[:40]}", template.format(value))
            for hit in hits or []:
                if under(hit["domain"], args.official):
                    official_hits.append({"indicator": f"{kind}:{value}", **hit})
                else:
                    kit_hits.setdefault(hit["domain"], set()).add(f"{kind}:{value}")

    # 2. Infrastructure for seeds, kit hits and comparison domains.
    records = {}
    for domain in dict.fromkeys(args.seed + sorted(kit_hits) + args.compare):
        records[domain] = {
            "role": ("seed" if domain in args.seed else
                     "found by kit pivot" if domain in kit_hits else "comparison"),
            "rdap": registration(fetch, domain),
            "a": addresses(fetch, domain),
            "certificates": certificates(fetch, domain),
            "scans": search(fetch, f"scans {domain}", f"domain:{domain}"),
            "kit": sorted(kit_hits.get(domain, [])),
        }

    # 3. Score each domain against its strongest link to a seed.
    for domain, rec in records.items():
        options = [compare(rec, records[s], args.window) for s in args.seed if s != domain]
        rec["links"] = max(options, key=lambda l: (confidence(l) == "high", len(l)), default=[])
        rec["confidence"] = confidence(rec["links"])

    (out / "results.json").write_text(json.dumps(
        {"run": now(), "arguments": vars(args), "domains": records,
         "official_brand_hits": official_hits, "failed_lookups": fetch.errors},
        indent=1), encoding="utf-8")

    with open(out / "iocs.csv", "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["type", "value", "confidence", "registered_utc", "first_scan_utc", "source"])
        for domain, rec in records.items():
            if rec["confidence"] == "not linked":
                continue
            scans = sorted(rec["scans"] or [], key=lambda s: s["time"])
            writer.writerow(["domain", domain, rec["confidence"], rec["rdap"].get("registered") or "",
                             scans[0]["time"] if scans else "",
                             scans[0]["scan"] if scans else RDAP.format(domain)])
        for value in args.kit_hash:
            writer.writerow(["sha256", value, "high", "", "",
                             "https://urlscan.io/search/#" + urllib.parse.quote(f"hash:{value}")])

    for domain, rec in records.items():
        print(f"{defang(domain):34} {rec['confidence']:11} {rec['role']:18} "
              f"{rec['rdap'].get('registered') or '?':22} {'; '.join(rec['links'])}")
    print(f"\n{len(official_hits)} hit(s) on the brand's own domains (files copied from the real site)")
    if fetch.errors:
        print(f"{len(fetch.errors)} lookup(s) FAILED, so absence of a result proves nothing:", file=sys.stderr)
        for line in fetch.errors:
            print("  " + defang(line), file=sys.stderr)


if __name__ == "__main__":
    main()
