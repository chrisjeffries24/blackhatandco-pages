#!/usr/bin/env python3
"""feodohistory.py - how many botnet command-and-control servers did abuse.ch's Feodo Tracker record, and when did the list go quiet?

Reads only abuse.ch's public Feodo Tracker downloads (CC0 under section 3.4 of the abuse.ch terms of use at the time of
the case). Six small files, fetched once. It never contacts any address named in the list.

    python feodohistory.py fetch    --out data        download the files, keep them as received, with headers and SHA-256
    python feodohistory.py analyse  --out data        write data/summary.json and data/monthly.csv

Python 3.9+, standard library only. Output uses only what the files say; nothing is looked up about any address.
"""
import argparse, collections, csv, datetime as dt, hashlib, html, io, json, pathlib, re, statistics, sys, urllib.request

BASE = "https://feodotracker.abuse.ch/"
UA = "feodohistory/1.0 (research; single download of public files)"
FILES = {
    "all_history.csv": BASE + "downloads/ipblocklist_aggressive.csv",   # every record the tracker ever kept
    "last_30_days.csv": BASE + "downloads/ipblocklist.csv",
    "last_30_days.json": BASE + "downloads/ipblocklist.json",
    "recommended.txt": BASE + "downloads/ipblocklist_recommended.txt",
    "faq.html": BASE + "faq/",
    "blocklist_page.html": BASE + "blocklist/",
    "abuse_ch_terms.html": "https://abuse.ch/terms-of-use/",
}
# Takedown announcements we compare against. Dates are those the announcing agencies gave (see the case page).
EVENTS = [
    ("Emotet disrupted (Europol, 27 Jan 2021)", "2021-01-27", ["Emotet"]),
    ("Qakbot disrupted (FBI/DOJ, 29 Aug 2023)", "2023-08-29", ["QakBot"]),
    ("Operation Endgame, first phase (Europol, 27-29 May 2024)", "2024-05-27", ["Pikabot", "BumbleBee"]),
]


def now():
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def text_of(html_bytes):
    t = html_bytes.decode("utf-8", "replace")
    t = re.sub(r"<(script|style).*?</\1>", "", t, flags=re.S)
    return html.unescape(re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", t)))


def cmd_fetch(args):
    out = pathlib.Path(args.out); raw = out / "raw"; raw.mkdir(parents=True, exist_ok=True)
    meta = {}
    for name, url in FILES.items():
        request = urllib.request.Request(url, headers={"User-Agent": UA})
        with urllib.request.urlopen(request, timeout=60) as reply:
            body = reply.read()
            headers = dict(reply.headers)
        (raw / name).write_bytes(body)
        meta[name] = {"url": url, "bytes": len(body), "sha256": hashlib.sha256(body).hexdigest(), "fetched": now(),
                      "last_modified_header": headers.get("Last-Modified"), "date_header": headers.get("Date")}
        print(f"{name}: {len(body)} bytes", flush=True)
    (raw / "capture.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")


def read_csv(path):
    lines = [l for l in path.read_text(encoding="utf-8").splitlines() if l and not l.startswith("#")]
    return list(csv.DictReader(lines))


def date_of(stamp):
    return dt.date.fromisoformat(stamp[:10])


def cmd_analyse(args):
    out = pathlib.Path(args.out); raw = out / "raw"
    meta = json.loads((raw / "capture.json").read_text(encoding="utf-8"))
    rows = read_csv(raw / "all_history.csv")
    recent_csv = read_csv(raw / "last_30_days.csv")
    recent_json = json.loads((raw / "last_30_days.json").read_text(encoding="utf-8"))
    recommended = [l for l in (raw / "recommended.txt").read_text(encoding="utf-8").splitlines() if l and not l.startswith("#")]
    captured = date_of(meta["all_history.csv"]["fetched"])
    faq = text_of((raw / "faq.html").read_bytes())
    terms = text_of((raw / "abuse_ch_terms.html").read_bytes())
    for r in rows:
        r["seen"] = date_of(r["first_seen_utc"])
        r["last"] = date_of(r["last_online"]) if r["last_online"] else None

    summary = {"analysed_at": now(), "captured": meta["all_history.csv"]["fetched"], "records": len(rows),
               "unique_addresses": len({r["dst_ip"] for r in rows}),
               "addresses_listed_more_than_once": sum(1 for n in collections.Counter(r["dst_ip"] for r in rows).values() if n > 1),
               "first_record": min(r["first_seen_utc"] for r in rows), "last_record": max(r["first_seen_utc"] for r in rows),
               "days_since_last_new_record": (captured - max(r["seen"] for r in rows)).days,
               "last_online_latest": max(r["last"] for r in rows if r["last"]).isoformat(),
               "status_counts": dict(collections.Counter(r["c2_status"] for r in rows)),
               "header_last_updated_line": next((l for l in (raw / "all_history.csv").read_text(encoding="utf-8").splitlines() if "Last updated" in l), None),
               "http_last_modified": {n: meta[n]["last_modified_header"] for n in ("all_history.csv", "last_30_days.json", "recommended.txt")},
               "faq_says_datasets_empty": "currently empty" in faq,
               "faq_names_takedowns": [k for k in ("Emotet in 2021", "Operation Endgame in 2024") if k in faq],
               "faq_spamhaus_entry_claim": (re.search(r"approximately ([\d,]+) .{1,3} ([\d,]+) entries", faq).group(0) if re.search(r"approximately ([\d,]+) .{1,3} ([\d,]+) entries", faq) else None),
               "terms_clause_feodo_cc0_found": bool(re.search(r"Feodo Tracker, SSL Blacklist and YARAify are all currently free to use without limitations according to Creative Commons principles \(CC0\)", terms)),
               "terms_last_updated": (lambda m: m.group(1) if m else None)(re.search(r"Last Updated: ([0-9A-Za-z ]+? 20\d\d)", terms))}

    families = sorted({r["malware"] for r in rows})
    by_family = {}
    for f in families:
        fr = [r for r in rows if r["malware"] == f]
        months = collections.Counter(r["seen"].strftime("%Y-%m") for r in fr)
        peak = months.most_common(1)[0]
        life = [(r["last"] - r["seen"]).days for r in fr if r["last"] and r["last"] >= r["seen"]]
        by_family[f] = {"records": len(fr), "share_pct": round(100 * len(fr) / len(rows), 1), "unique_addresses": len({r["dst_ip"] for r in fr}),
                        "first_record": min(r["seen"] for r in fr).isoformat(), "last_record": max(r["seen"] for r in fr).isoformat(),
                        "peak_month": peak[0], "peak_month_records": peak[1],
                        "median_days_first_seen_to_last_online": statistics.median(life) if life else None,
                        "records_per_year": {y: sum(1 for r in fr if r["seen"].year == int(y)) for y in sorted({str(r["seen"].year) for r in rows})}}
    summary["by_family"] = by_family
    summary["records_per_year"] = {y: sum(1 for r in rows if r["seen"].year == int(y)) for y in sorted({str(r["seen"].year) for r in rows})}
    summary["top_ports"] = collections.Counter(r["dst_port"] for r in rows).most_common(6)

    # monthly series, every month from the first record to the capture month, empty months included
    first = min(r["seen"] for r in rows).replace(day=1)
    months, m = [], first
    while m <= captured.replace(day=1):
        months.append(m.strftime("%Y-%m")); m = (m.replace(day=28) + dt.timedelta(days=4)).replace(day=1)
    per = collections.defaultdict(collections.Counter)
    for r in rows:
        per[r["seen"].strftime("%Y-%m")][r["malware"]] += 1
    with (out / "monthly.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh); w.writerow(["month", "total"] + families)
        for mo in months:
            w.writerow([mo, sum(per[mo].values())] + [per[mo][f] for f in families])
    zero = [mo for mo in months if sum(per[mo].values()) == 0]
    summary["months_covered"] = len(months)
    summary["months_with_no_new_record"] = len(zero)
    summary["first_month_with_no_new_record"] = zero[0] if zero else None
    summary["months_with_no_new_record_since_2024_06"] = sum(1 for mo in zero if mo >= "2024-06")
    summary["peak_month"] = max(months, key=lambda mo: sum(per[mo].values()))
    summary["peak_month_records"] = sum(per[summary["peak_month"]].values())
    summary["records_first_seen_2021_to_2023"] = sum(summary["records_per_year"].get(str(y), 0) for y in (2021, 2022, 2023))
    summary["records_first_seen_since_2024"] = sum(v for k, v in summary["records_per_year"].items() if int(k) >= 2024)

    # windows around each announced takedown
    windows = []
    for label, day, fam in EVENTS:
        d0 = dt.date.fromisoformat(day)
        entry = {"event": label, "date": day, "families": fam}
        for span in (30, 90):
            entry[f"before_{span}d"] = sum(1 for r in rows if r["malware"] in fam and d0 - dt.timedelta(days=span) <= r["seen"] < d0)
            entry[f"after_{span}d"] = sum(1 for r in rows if r["malware"] in fam and d0 <= r["seen"] < d0 + dt.timedelta(days=span))
        entry["after_event_total"] = sum(1 for r in rows if r["malware"] in fam and r["seen"] >= d0)
        entry["list_starts"] = summary["first_record"][:10]
        entry["usable_before_window"] = d0 - dt.timedelta(days=90) >= min(r["seen"] for r in rows)
        windows.append(entry)
    summary["takedown_windows"] = windows

    # the current short list
    cur = []
    for r in recent_json:
        cur.append({"address": r["ip_address"], "port": r["port"], "status": r["status"], "malware": r["malware"], "country": r["country"],
                    "network": (r["as_name"] or "").split(" - ")[0].strip(), "first_seen": r["first_seen"][:10], "last_online": r["last_online"]})
    summary["current_list"] = cur
    summary["current_list_records"] = len(cur)
    summary["current_list_online"] = sum(1 for c in cur if c["status"] == "online")
    summary["current_csv_matches_json"] = sorted(r["dst_ip"] for r in recent_csv) == sorted(c["address"] for c in cur)
    summary["recommended_list_entries"] = len(recommended)
    summary["current_list_networks"] = dict(collections.Counter(c["network"] for c in cur))
    summary["current_list_countries"] = dict(collections.Counter(c["country"] for c in cur))
    (out / "summary.json").write_text(json.dumps(summary, indent=2, default=str), encoding="utf-8")
    print(json.dumps({k: v for k, v in summary.items() if k not in ("by_family", "current_list")}, indent=2, default=str))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("fetch", "analyse"):
        p = sub.add_parser(name); p.add_argument("--out", default="data")
    args = ap.parse_args()
    {"fetch": cmd_fetch, "analyse": cmd_analyse}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
