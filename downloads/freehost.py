#!/usr/bin/env python3
"""How much of a public phishing feed sits on free hosting, and which brands it copies.

Nothing here connects to the listed sites. Step 1 reads a feed file you already
downloaded (phishunt.io publishes one under CC0). Step 2 asks urlscan.io's public
search index what it saw when it scanned each host, so the page itself is never
requested from this machine.

Standard library only, Python 3.9+.

    python freehost.py count  feed.txt --out ../data
    python freehost.py verify feed.txt --sample 80 --out ../data
    python freehost.py cluster feed.txt --top 3 --out ../data
"""
import argparse
import collections
import csv
import datetime as dt
import json
import pathlib
import random
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

UA = "freehost-count/1.0"
SCAN = "https://urlscan.io/api/v1/search/?size=20&q={}"
RESULT = "https://urlscan.io/api/v1/result/{}/"
DOM = "https://urlscan.io/dom/{}/"
SCAN_IP = "https://urlscan.io/api/v1/search/?size=100&q={}"

# Shared hosting suffixes: anyone can open a page under these without owning a domain.
PLATFORMS = {
    "blogspot.com": "Blogger (Google)",
    "vercel.app": "Vercel",
    "cpanel.site": "cPanel temporary URL",
    "gitbook.io": "GitBook",
    "weebly.com": "Weebly",
    "pages.dev": "Cloudflare Pages",
    "workers.dev": "Cloudflare Workers",
    "square.site": "Square Online",
    "github.io": "GitHub Pages",
    "onrender.com": "Render",
    "typedream.app": "Typedream",
    "netlify.app": "Netlify",
    "firebaseapp.com": "Firebase Hosting",
    "web.app": "Firebase Hosting",
    "azurewebsites.net": "Azure App Service",
    "bolt.host": "Bolt",
    "eu.org": "eu.org free subdomains",
    "dpdns.org": "DigitalPlat free domains",
    "my.id": "my.id free subdomains",
    "temporary.site": "temporary.site",
    "wixsite.com": "Wix",
    "webflow.io": "Webflow",
    "herokuapp.com": "Heroku",
    "glitch.me": "Glitch",
    "replit.app": "Replit",
    "repl.co": "Replit",
    "framer.app": "Framer",
    "framer.website": "Framer",
    "my.canva.site": "Canva sites",
    "canva.site": "Canva sites",
    "godaddysites.com": "GoDaddy sites",
    "notion.site": "Notion",
    "carrd.co": "Carrd",
    "000webhostapp.com": "000webhost",
    "lovable.app": "Lovable",
    "netlify.com": "Netlify",
    "surge.sh": "Surge",
    "ipfs.dweb.link": "IPFS gateway",
    "r2.dev": "Cloudflare R2",
}

BRANDS = [
    "facebook", "instagram", "whatsapp", "binance", "metamask", "trezor", "ledger", "kucoin",
    "coinbase", "kraken", "trustwallet", "phantom", "netflix", "paypal", "santander", "xfinity",
    "cashapp", "amazon", "microsoft", "office365", "outlook", "icloud", "apple", "google",
    "usps", "dhl", "fedex", "adobe", "linkedin", "telegram", "steam", "roblox", "spotify",
    "wellsfargo", "chase", "bankofamerica", "bradesco", "itau", "nubank", "anthropic",
]


def now():
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def defang(text):
    return text.replace("http", "hxxp").replace(".", "[.]")


def read_feed(path):
    rows = []
    for line in pathlib.Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            rows.append(line)
    return rows


def platform_of(host):
    for suffix in sorted(PLATFORMS, key=len, reverse=True):
        if host == suffix or host.endswith("." + suffix):
            return suffix
    return ""


def brand_of(url):
    low = url.lower()
    for name in BRANDS:
        if name in low:
            return name
    return ""


def classify(url):
    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    suffix = platform_of(host)
    return {
        "url": url,
        "host": host,
        "platform_suffix": suffix,
        "platform": PLATFORMS.get(suffix, ""),
        "brand": brand_of(host + urllib.parse.urlsplit(url).path),
    }


def write_csv(path, rows, fields):
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def cmd_count(args):
    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    rows = [classify(u) for u in read_feed(args.feed)]
    write_csv(out / "feed_classified.csv", rows, ["url", "host", "platform_suffix", "platform", "brand"])
    total = len(rows)
    shared = [r for r in rows if r["platform_suffix"]]
    by_platform = collections.Counter(r["platform"] for r in shared)
    by_brand = collections.Counter(r["brand"] or "(no brand word)" for r in rows)
    brand_on_shared = collections.Counter(r["brand"] or "(no brand word)" for r in shared)
    summary = {
        "captured": now(),
        "urls_in_feed": total,
        "unique_hosts": len({r["host"] for r in rows}),
        "urls_on_shared_hosting": len(shared),
        "share_on_shared_hosting": round(len(shared) / total, 4) if total else 0,
        "by_platform": by_platform.most_common(),
        "by_brand_all": by_brand.most_common(),
        "by_brand_on_shared": brand_on_shared.most_common(),
    }
    (out / "count_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps({k: summary[k] for k in list(summary)[:5]}, indent=2))
    for name, number in by_platform.most_common(15):
        print(f"{number:5d}  {name}")


def get_json(url, tries=3, pause=3, accept="application/json"):
    request = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": accept})
    for attempt in range(1, tries + 1):
        try:
            with urllib.request.urlopen(request, timeout=60) as reply:
                return json.load(reply), None
        except urllib.error.HTTPError as error:
            if error.code == 429:
                time.sleep(pause * attempt * 4)
                continue
            if error.code in (404, 410):
                return None, f"http {error.code}"
            last = f"http {error.code}"
        except Exception as error:  # network trouble must not look like "no data"
            last = type(error).__name__
        time.sleep(pause * attempt)
    return None, last


def cmd_verify(args):
    out = pathlib.Path(args.out)
    raw = out / "raw" / "urlscan"
    raw.mkdir(parents=True, exist_ok=True)
    rows = [classify(u) for u in read_feed(args.feed)]
    shared = [r for r in rows if r["platform_suffix"]]
    random.seed(args.seed)
    picks = random.sample(shared, min(args.sample, len(shared)))
    findings = []
    for number, row in enumerate(picks, 1):
        query = urllib.parse.quote(f'page.domain:"{row["host"]}"')
        data, error = get_json(SCAN.format(query))
        record = {"host": row["host"], "platform": row["platform"], "brand": row["brand"],
                  "lookup_error": error or "", "scans": 0, "latest": "", "status": "",
                  "title": "", "server": "", "domain_age_days": "", "password_field": "", "result_id": ""}
        if data and data.get("results"):
            hits = sorted(data["results"], key=lambda r: r["task"]["time"], reverse=True)
            latest = hits[0]
            record.update({
                "scans": len(hits),
                "latest": latest["task"]["time"],
                "status": latest.get("page", {}).get("status", ""),
                "title": (latest.get("page", {}).get("title") or "")[:100],
                "server": latest.get("page", {}).get("server", ""),
                "domain_age_days": latest.get("page", {}).get("domainAgeDays", ""),
                "result_id": latest["_id"],
            })
            (raw / f"{row['host']}.json").write_text(json.dumps(hits[:5]), encoding="utf-8")
            if args.dom:
                request = urllib.request.Request(DOM.format(latest["_id"]), headers={"User-Agent": UA})
                try:
                    with urllib.request.urlopen(request, timeout=60) as reply:
                        html = reply.read().decode("utf-8", "replace")
                    record["password_field"] = "yes" if re.search(r'type=["\']?password', html, re.I) else "no"
                except Exception as problem:
                    record["password_field"] = f"unread ({type(problem).__name__})"
                time.sleep(args.pause)
        findings.append(record)
        print(f"{number}/{len(picks)} {row['host']} scans={record['scans']} pw={record['password_field']}", flush=True)
        time.sleep(args.pause)
    fields = list(findings[0])
    write_csv(out / "verify_sample.csv", findings, fields)
    (out / "verify_meta.json").write_text(json.dumps({"captured": now(), "sample": len(picks),
                                                       "seed": args.seed}), encoding="utf-8")


def cmd_cluster(args):
    """Pivot from cpanel.site hostnames in the feed to the servers behind them."""
    out = pathlib.Path(args.out)
    raw = out / "raw" / "ip"
    raw.mkdir(parents=True, exist_ok=True)
    rows = [classify(u) for u in read_feed(args.feed)]
    servers = collections.Counter()
    for row in rows:
        found = re.search(r"(\d{1,3}-\d{1,3}-\d{1,3}-\d{1,3})\.cpanel\.site$", row["host"])
        if found:
            servers[found.group(1).replace("-", ".")] += 1
    summary = {"captured": now(), "feed_hosts_per_server": servers.most_common(), "servers": {}}
    for ip, listed in servers.most_common(args.top):
        info = {"hosts_in_feed": listed}
        data, error = get_json(f"https://rdap.org/ip/{ip}")
        if data:
            (raw / f"rdap_{ip}.json").write_text(json.dumps(data), encoding="utf-8")
            info["network"] = data.get("name")
            info["range"] = f'{data.get("startAddress")} - {data.get("endAddress")}'
            for entity in data.get("entities", []):
                if "abuse" in entity.get("roles", []):
                    cards = entity.get("vcardArray", [None, []])[1]
                    info["abuse_contact"] = [c[3] for c in cards if c[0] == "email"][:1]
        else:
            info["rdap_error"] = error
        # Does an arbitrary label under the wildcard resolve to this server?
        probe = f"zz-probe.{ip.replace('.', '-')}.cpanel.site"
        dns, error = get_json(f"https://cloudflare-dns.com/dns-query?name={probe}&type=A",
                              accept="application/dns-json")
        info["wildcard_resolves_to_server"] = bool(dns) and ip in [a["data"] for a in dns.get("Answer", [])]
        time.sleep(args.pause)
        scans, error = get_json(SCAN_IP.format(urllib.parse.quote(f'ip:"{ip}"')))
        if scans:
            (raw / f"urlscan_{ip}.json").write_text(json.dumps(scans), encoding="utf-8")
            latest = {}
            for hit in sorted(scans["results"], key=lambda h: h["task"]["time"]):
                latest[hit["page"]["domain"]] = hit
            statuses = collections.Counter(h["page"].get("status") for h in latest.values())
            info.update({"urlscan_total": scans.get("total"), "urlscan_returned": len(scans["results"]),
                         "distinct_hosts_seen": len(latest),
                         "first_scan": min(h["task"]["time"] for h in scans["results"]),
                         "last_scan": max(h["task"]["time"] for h in scans["results"]),
                         "latest_status": statuses.most_common()})
        else:
            info["urlscan_error"] = error
        summary["servers"][ip] = info
        time.sleep(args.pause)
    (out / "cluster_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)
    count = sub.add_parser("count")
    count.add_argument("feed")
    count.add_argument("--out", default="data")
    verify = sub.add_parser("verify")
    verify.add_argument("feed")
    verify.add_argument("--sample", type=int, default=80)
    verify.add_argument("--seed", type=int, default=7)
    verify.add_argument("--pause", type=float, default=2.5)
    verify.add_argument("--dom", action="store_true", help="also try urlscan's saved copy of the page (needs a logged-in urlscan account; anonymous calls get 403)")
    verify.add_argument("--out", default="data")
    cluster = sub.add_parser("cluster")
    cluster.add_argument("feed")
    cluster.add_argument("--top", type=int, default=3)
    cluster.add_argument("--pause", type=float, default=3.0)
    cluster.add_argument("--out", default="data")
    args = parser.parse_args()
    {"count": cmd_count, "verify": cmd_verify, "cluster": cmd_cluster}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
