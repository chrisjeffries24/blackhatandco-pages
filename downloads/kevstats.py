#!/usr/bin/env python3
"""What gets exploited, and how fast does it reach CISA's list?

Reads CISA's Known Exploited Vulnerabilities (KEV) catalogue, which CISA releases
under CC0, and looks up each CVE's publication date in the CVE Program's official
cvelistV5 repository. Only dates are kept from the CVE records. Nothing here
contacts any vulnerable system or any exploit site.

Standard library only, Python 3.9+.

    python kevstats.py fetch   --out ../data     download the catalogue and CVE publication dates
    python kevstats.py analyse --out ../data     write summary.json and the tables
"""
import argparse
import collections
import concurrent.futures as cf
import csv
import datetime as dt
import json
import pathlib
import statistics
import sys
import time
import urllib.error
import urllib.request

UA = "kev-stats/1.0"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CVE = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{year}/{bucket}xxx/{cve}.json"
LAUNCH_END = dt.date(2021, 12, 31)  # the catalogue began on 2021-11-03 with a backlog of old bugs
STEADY_FROM = dt.date(2023, 1, 1)   # 2022 was still catching up on old bugs, so "steady state" starts here


def now():
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def day(text):
    return dt.date.fromisoformat(text[:10])


def get(url, tries=3):
    request = urllib.request.Request(url, headers={"User-Agent": UA})
    last = ""
    for attempt in range(1, tries + 1):
        try:
            with urllib.request.urlopen(request, timeout=60) as reply:
                return reply.read(), ""
        except urllib.error.HTTPError as error:
            if error.code == 404:
                return None, "http 404"
            last = f"http {error.code}"
        except Exception as error:  # a network problem must never look like "not found"
            last = type(error).__name__
        time.sleep(2 * attempt)
    return None, last


def cve_url(cve):
    _, year, number = cve.split("-")
    return CVE.format(year=year, bucket=int(number) // 1000, cve=cve)


def fetch_one(cve):
    body, error = get(cve_url(cve))
    if body is None:
        return {"cve": cve, "published": "", "state": "", "error": error}
    meta = json.loads(body).get("cveMetadata", {})
    return {"cve": cve, "published": meta.get("datePublished", ""), "state": meta.get("state", ""),
            "error": "", "meta": meta}


def cmd_fetch(args):
    out = pathlib.Path(args.out)
    (out / "raw").mkdir(parents=True, exist_ok=True)
    body, error = get(KEV)
    if body is None:
        sys.exit(f"could not download the catalogue: {error}")
    (out / "raw" / "kev.json").write_bytes(body)
    (out / "raw" / "kev_captured.txt").write_text(now() + "\n")
    catalogue = json.loads(body)
    ids = [v["cveID"] for v in catalogue["vulnerabilities"]]
    print(f"{len(ids)} catalogue entries, version {catalogue['catalogVersion']}", flush=True)
    results = []
    with cf.ThreadPoolExecutor(max_workers=args.workers) as pool:
        for number, row in enumerate(pool.map(fetch_one, ids), 1):
            results.append(row)
            if number % 200 == 0:
                print(number, flush=True)
    metas = {r["cve"]: r.pop("meta") for r in results if "meta" in r}
    (out / "raw" / "cve_metadata.json").write_text(json.dumps(metas), encoding="utf-8")
    with open(out / "cve_dates.csv", "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=["cve", "published", "state", "error"])
        writer.writeheader()
        writer.writerows(results)
    failed = [r for r in results if r["error"]]
    print(f"done: {len(results) - len(failed)} dates, {len(failed)} failed")


def pct(part, whole):
    return round(100 * part / whole, 1) if whole else None


def spread(values):
    values = sorted(values)
    if not values:
        return {}
    pick = lambda p: values[min(len(values) - 1, int(p * len(values)))]
    return {"n": len(values), "median": statistics.median(values), "p25": pick(0.25), "p75": pick(0.75),
            "p90": pick(0.9), "max": values[-1]}


def cmd_analyse(args):
    out = pathlib.Path(args.out)
    catalogue = json.loads((out / "raw" / "kev.json").read_text(encoding="utf-8"))
    published = {}
    for row in csv.DictReader(open(out / "cve_dates.csv", encoding="utf-8")):
        if row["published"]:
            published[row["cve"]] = day(row["published"])
    entries = catalogue["vulnerabilities"]
    total = len(entries)
    summary = {"captured": (out / "raw" / "kev_captured.txt").read_text().strip(),
               "catalogue_version": catalogue["catalogVersion"], "entries": total,
               "cve_dates_found": len(published), "cve_dates_missing": total - len(published)}

    added = [day(e["dateAdded"]) for e in entries]
    summary["first_added"], summary["last_added"] = str(min(added)), str(max(added))
    summary["added_by_year"] = sorted(collections.Counter(d.year for d in added).items())
    summary["launch_backlog_added_by_2021_end"] = sum(1 for d in added if d <= LAUNCH_END)
    months = collections.Counter(d.strftime("%Y-%m") for d in added if d >= dt.date(2025, 12, 1))
    summary["added_by_month_since_2025_12"] = sorted(months.items())

    # lag from CVE publication to catalogue listing, for entries added after the launch backlog
    lags, old = [], []
    by_year = collections.defaultdict(list)
    ransom_lag, other_lag = [], []
    for e in entries:
        cve = e["cveID"]
        when = day(e["dateAdded"])
        if when <= LAUNCH_END or cve not in published:
            continue
        lag = (when - published[cve]).days
        lags.append(lag)
        by_year[when.year].append(lag)
        (ransom_lag if e["knownRansomwareCampaignUse"] == "Known" else other_lag).append(lag)
        if lag >= 365 * 5:
            old.append(cve)
    summary["lag_days"] = spread(lags)
    summary["lag_buckets_pct"] = {
        "listed_before_or_on_publication_day": pct(sum(1 for x in lags if x <= 0), len(lags)),
        "within_7_days": pct(sum(1 for x in lags if x <= 7), len(lags)),
        "within_30_days": pct(sum(1 for x in lags if x <= 30), len(lags)),
        "within_90_days": pct(sum(1 for x in lags if x <= 90), len(lags)),
        "within_365_days": pct(sum(1 for x in lags if x <= 365), len(lags)),
        "five_years_or_more": pct(len(old), len(lags)),
    }
    steady = [(day(e["dateAdded"]) - published[e["cveID"]]).days for e in entries
              if day(e["dateAdded"]) >= STEADY_FROM and e["cveID"] in published]
    summary["steady_state_from"] = str(STEADY_FROM)
    summary["lag_days_steady"] = spread(steady)
    summary["lag_buckets_pct_steady"] = {
        "listed_before_or_on_publication_day": pct(sum(1 for x in steady if x <= 0), len(steady)),
        "within_7_days": pct(sum(1 for x in steady if x <= 7), len(steady)),
        "within_30_days": pct(sum(1 for x in steady if x <= 30), len(steady)),
        "within_90_days": pct(sum(1 for x in steady if x <= 90), len(steady)),
        "within_365_days": pct(sum(1 for x in steady if x <= 365), len(steady)),
        "five_years_or_more": pct(sum(1 for x in steady if x >= 365 * 5), len(steady)),
    }
    summary["lag_counts_steady"] = {"n": len(steady), "on_or_before_publication": sum(1 for x in steady if x <= 0),
        "before_publication": sum(1 for x in steady if x < 0), "within_7": sum(1 for x in steady if x <= 7),
        "within_30": sum(1 for x in steady if x <= 30), "within_90": sum(1 for x in steady if x <= 90),
        "within_365": sum(1 for x in steady if x <= 365), "five_years_or_more": sum(1 for x in steady if x >= 365 * 5)}
    steady_r = [(day(e["dateAdded"]) - published[e["cveID"]]).days for e in entries
                if day(e["dateAdded"]) >= STEADY_FROM and e["knownRansomwareCampaignUse"] == "Known"]
    steady_o = [(day(e["dateAdded"]) - published[e["cveID"]]).days for e in entries
                if day(e["dateAdded"]) >= STEADY_FROM and e["knownRansomwareCampaignUse"] != "Known"]
    summary["lag_steady_ransomware_known"], summary["lag_steady_not_known"] = spread(steady_r), spread(steady_o)
    summary["oldest_by_lag"] = [(e["cveID"], e["vendorProject"], e["product"], e["dateAdded"], str(published[e["cveID"]]))
                                for e in sorted((e for e in entries if day(e["dateAdded"]) > LAUNCH_END and e["cveID"] in published),
                                                key=lambda e: day(e["dateAdded"]) - published[e["cveID"]])[-5:]]
    summary["lag_by_year_added"] = {str(y): spread(v) for y, v in sorted(by_year.items())}
    summary["lag_ransomware_known"] = spread(ransom_lag)
    summary["lag_not_known_ransomware"] = spread(other_lag)
    summary["lag_negative_count"] = sum(1 for x in lags if x < 0)

    vendors = collections.Counter(e["vendorProject"] for e in entries)
    ransom = collections.Counter(e["vendorProject"] for e in entries if e["knownRansomwareCampaignUse"] == "Known")
    products = collections.Counter(f'{e["vendorProject"]} {e["product"]}' for e in entries)
    summary["ransomware_known"] = sum(ransom.values())
    summary["ransomware_known_pct"] = pct(sum(ransom.values()), total)
    summary["distinct_vendors"] = len(vendors)
    summary["top_vendors"] = [(v, n, pct(n, total), ransom.get(v, 0)) for v, n in vendors.most_common(15)]
    summary["top_vendors_share_pct"] = pct(sum(n for _, n in vendors.most_common(10)), total)
    by_year_vendor = collections.defaultdict(collections.Counter)
    for e in entries:
        by_year_vendor[day(e["dateAdded"]).year][e["vendorProject"]] += 1
    summary["microsoft_by_year"] = {str(y): [c["Microsoft"], sum(c.values())] for y, c in sorted(by_year_vendor.items())}
    summary["top_ransomware_vendors"] = ransom.most_common(10)
    summary["top_products"] = products.most_common(15)
    summary["vendors_with_one_entry"] = sum(1 for n in vendors.values() if n == 1)

    cwes = collections.Counter(c for e in entries for c in e.get("cwes", []))
    summary["entries_with_cwe"] = sum(1 for e in entries if e.get("cwes"))
    summary["top_cwes"] = cwes.most_common(10)

    windows = collections.Counter((day(e["dueDate"]) - day(e["dateAdded"])).days for e in entries
                                  if day(e["dateAdded"]) > LAUNCH_END)
    summary["due_window_days"] = windows.most_common(6)
    summary["due_window_by_year"] = {str(y): sorted(collections.Counter(
        (day(e["dueDate"]) - day(e["dateAdded"])).days for e in entries if day(e["dateAdded"]).year == y).items())
        for y in range(2022, 2027)}

    months3 = collections.defaultdict(lambda: [0, 0])
    for e in entries:
        if day(e["dateAdded"]).year == 2026:
            m = months3[e["dateAdded"][:7]]
            m[1] += 1
            m[0] += (day(e["dueDate"]) - day(e["dateAdded"])).days == 3
    summary["three_day_due_by_month_2026"] = {k: v for k, v in sorted(months3.items())}
    summary["first_three_day_due_added"] = min((e["dateAdded"] for e in entries if (day(e["dueDate"]) - day(e["dateAdded"])).days == 3), default=None)
    three = [e for e in entries if (day(e["dueDate"]) - day(e["dateAdded"])).days == 3]
    triage = [e for e in entries if e.get("forensicTriage") == "Yes"]
    summary["three_day_due"] = {"entries": len(three), "with_forensic_triage": sum(1 for e in three if e.get("forensicTriage") == "Yes"),
                                "without_forensic_triage": sum(1 for e in three if e.get("forensicTriage") != "Yes"),
                                "forensic_triage_yes_total": len(triage),
                                "forensic_triage_yes_first_added": min((e["dateAdded"] for e in triage), default=None),
                                "forensic_triage_yes_not_three_day": sum(1 for e in triage if e not in three)}
    pct_r = {}
    for v in ("Microsoft", "Fortinet", "SonicWall", "Ivanti", "Oracle", "QNAP", "Atlassian", "Apple", "Google", "Cisco"):
        total_v = sum(1 for e in entries if e["vendorProject"] == v)
        known_v = sum(1 for e in entries if e["vendorProject"] == v and e["knownRansomwareCampaignUse"] == "Known")
        pct_r[v] = [known_v, total_v]
    summary["ransomware_known_by_vendor"] = pct_r
    summary["ransomware_known_by_year_added"] = {str(y): [sum(1 for e in entries if day(e["dateAdded"]).year == y and e["knownRansomwareCampaignUse"] == "Known"),
                                                         sum(1 for e in entries if day(e["dateAdded"]).year == y)] for y in range(2021, 2027)}
    recent = [e for e in entries if day(e["dateAdded"]) >= dt.date(2026, 9, 11)]
    summary["last_90_days_entries"] = len(recent)
    summary["last_90_days_top_vendors"] = collections.Counter(e["vendorProject"] for e in recent).most_common(8)

    (out / "summary.json").write_text(json.dumps(summary, indent=2, default=str), encoding="utf-8")
    print(json.dumps(summary, indent=2, default=str))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)
    fetch = sub.add_parser("fetch")
    fetch.add_argument("--workers", type=int, default=4)
    fetch.add_argument("--out", default="data")
    analyse = sub.add_parser("analyse")
    analyse.add_argument("--out", default="data")
    args = parser.parse_args()
    {"fetch": cmd_fetch, "analyse": cmd_analyse}[args.cmd](args)


if __name__ == "__main__":
    main()
