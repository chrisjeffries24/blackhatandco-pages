#!/usr/bin/env python3
"""tagbulletins.py - read Google's quarterly influence-operation takedown bulletins and count what they say.

Google's Threat Analysis Group (TAG) publishes one short bulletin a quarter listing the coordinated influence operation
campaigns it terminated on its platforms. Each entry is one sentence in a fixed pattern: how many assets (YouTube channels,
Ads accounts, blogs, domains), which country the investigation linked the campaign to, the languages used, and who the
content supported or criticised. This script downloads the bulletins once, splits them into entries, and writes the
fields to a table you can count.

    python tagbulletins.py fetch   --out data        download each bulletin once (robots.txt checked, 3 s apart, raw HTML kept locally)
    python tagbulletins.py parse   --out data        write data/entries.csv, data/bulletins.csv and data/summary.json

Python 3.9+. Needs: pip install beautifulsoup4 lxml   (standard library for the rest).
It identifies itself honestly, never follows a link out of the bulletin list, and reads public pages only.
"""
import argparse, collections, csv, datetime as dt, hashlib, json, pathlib, re, sys, time, urllib.error, urllib.parse, urllib.request, urllib.robotparser
from bs4 import BeautifulSoup

UA = "influence-takedown-study/1.0 (research; reads public bulletins; respects robots.txt)"
BASE = "https://blog.google/"
YEARS = range(2020, 2027)


def candidates():
    """Every URL pattern Google has used: 'tag-bulletin-qN-YYYY' (2020-2025) and 'influence-operations-bulletin-qN-2026'."""
    for y in YEARS:
        for q in (1, 2, 3, 4):
            yield f"{y}Q{q}", f"{BASE}threat-analysis-group/tag-bulletin-q{q}-{y}/"
            yield f"{y}Q{q}", f"{BASE}security/influence-operations-bulletin-q{q}-{y}/"


def get(url):
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": UA}), timeout=30) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, ""
    except Exception as e:
        return type(e).__name__, ""


def cmd_fetch(args):
    out = pathlib.Path(args.out); (out / "raw").mkdir(parents=True, exist_ok=True)
    code, body = get(BASE + "robots.txt")
    rp = urllib.robotparser.RobotFileParser(); rp.parse(body.splitlines() if code == 200 else [])
    log, seen = [], set()
    for q, url in candidates():
        if not rp.can_fetch(UA, url):
            log.append({"quarter": q, "url": url, "status": "disallowed by robots.txt"}); continue
        status, html = get(url)
        got = status == 200 and "terminated" in html
        log.append({"quarter": q, "url": url, "status": status, "bytes": len(html), "fetched": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "sha256": hashlib.sha256(html.encode()).hexdigest() if got else None})
        print(q, status, url.rsplit("/", 2)[-2], flush=True)
        if got and q not in seen:
            (out / "raw" / f"{q}.html").write_text(html, encoding="utf-8"); seen.add(q)
        time.sleep(3)
    (out / "capture.json").write_text(json.dumps({"user_agent": UA, "robots_status": code, "requests": log}, indent=1), encoding="utf-8")
    print(f"{len(seen)} bulletins saved")


# ---------- parsing ------------------------------------------------------------------------
COUNTRY_FIX = {"the people’s republic of china": "China", "the people's republic of china": "China", "people’s republic of china": "China", "people's republic of china": "China", "the people’s republic of china (prc)": "China", "the people's republic of china (prc)": "China", "prc": "China", "the prc": "China",
               "china": "China", "the philippines": "Philippines", "the united states": "United States", "the united arab emirates": "United Arab Emirates",
               "the russian federation": "Russia", "the republic of moldova": "Moldova", "the united kingdom": "United Kingdom", "the uk": "United Kingdom",
               "the us": "United States", "the netherlands": "Netherlands", "the democratic republic of the congo": "DR Congo"}
ASSETS = [("youtube_channels", r"([\d,]+) YouTube channels?"), ("ads_accounts", r"([\d,]+) (?:Google )?(?:Ads|advertising) accounts?"), ("blogger_blogs", r"([\d,]+) Blogger blogs?"),
          ("domains_blocked", r"blocked ([\d,]+) domains?"), ("play_developer_accounts", r"([\d,]+) Play (?:developers?|developer accounts?|accounts?|apps?)"), ("gmail_accounts", r"([\d,]+) Gmail accounts?"),
          ("other_assets", r"([\d,]+) (?:AdSense|Google Play|Google News|Workspace|Google Drive)[A-Za-z ]*")]
MONTHS = "January February March April May June July August September October November December".split()


def num(s):
    return int(s.replace(",", ""))


def parse_entry(text):
    t = " ".join(text.split())
    d = {"text_len": len(t), "spam_wording": int(bool(re.search(r"spam", t, re.I))), "mentions_engagement": int(bool(re.search(r"engagement|views|subscribers|followers", t, re.I)))}
    for k, rx in ASSETS:
        d[k] = sum(num(m.group(1)) for m in re.finditer(rx, t, re.I))
    m = re.search(r"linked to (.+?)(?:\.(?=\s|[A-Z]|$)| \(| and was| The |,)", t.replace("U.S.", "US"))
    raw = (m.group(1).strip() if m else "")
    m2 = re.match(r"(?:an? )?(U\.S\.|US|UK|[A-Z][A-Za-z’' ]+?)-based (?:actor|actors|firm|PR firm|consulting firm|company|organization|group)", raw)
    if m2:
        raw = {"U.S.": "United States", "US": "United States", "UK": "United Kingdom"}.get(m2.group(1), m2.group(1))
    m3 = re.match(r"(?:an? )?(?:individual|individuals|entities|entity)(?: [a-z]+)? (?:based|operating) in (?:the )?(.+)", raw)
    if m3:
        raw = {"UK": "United Kingdom", "US": "United States"}.get(m3.group(1), m3.group(1))
    if re.match(r"an? [a-z ]*(?:company|firm|organization)$", raw):
        raw = ""
    raw = re.sub(r"^individuals (?:in|from) ", "", raw)
    places = []
    for part in re.split(r" and ", raw):
        key = part.strip().lower().rstrip(".")
        if not key:
            continue
        places.append(COUNTRY_FIX.get(key, part.strip()[4:] if key.startswith("the ") else part.strip()))
    d["attributed_to"] = places[0] if places else ""
    d["attributed_all"] = ";".join(places)
    if "ongoing investigation" in t.lower():
        d["ongoing"] = 1
    else:
        d["ongoing"] = 0
    m = re.search(r"sharing content in (.+?) that (?:was|were) ", t) or re.search(r"content in (.+?) (?:that|which|about)", t)
    d["languages"] = ";".join(x.strip() for x in re.split(r",\s*(?:and\s+)?|\s+and\s+", m.group(1)) if x.strip()) if m else ""
    m = re.search(r"supportive of (.+?)(?: and critical of (.+?))?\.(?: |$)", t)
    d["supportive_of"] = m.group(1).strip() if m else ""
    d["critical_of"] = (m.group(2) or "").strip() if m else ""
    return d


def parse_bulletin(html):
    soup = BeautifulSoup(html, "lxml")
    art = soup.find("article") or soup
    lines = [l.strip() for l in art.get_text("\n", strip=True).split("\n") if l.strip()]
    published = None
    for l in lines[:30]:
        m = re.match(r"([A-Z][a-z]{2}) (\d{1,2}), (\d{4})$", l)
        if m:
            published = dt.datetime.strptime(l, "%b %d, %Y").date().isoformat(); break
    updated = None
    for l in lines:
        m = re.search(r"last updated on ([A-Z][a-z]+ \d{1,2}, \d{4})", l)
        if m:
            updated = dt.datetime.strptime(m.group(1), "%B %d, %Y").date().isoformat()
    month, entries = None, []
    for l in lines:
        mh = re.fullmatch(r"(" + "|".join(MONTHS) + r")(?: \d{4})?", l)
        if mh:
            month = mh.group(1); continue
        if re.match(r"We (?:also )?(?:terminated|blocked|banned|disabled|removed|suspended)\b", l) and len(l) > 40 and month is not None:
            entries.append((month, l))
    return {"published": published, "updated": updated, "entries": entries, "has_months": any(l in MONTHS for l in lines)}


def cmd_parse(args):
    out = pathlib.Path(args.out)
    cap = json.loads((out / "capture.json").read_text(encoding="utf-8"))
    url_of = {}
    for r in cap["requests"]:
        if r.get("sha256") and r["quarter"] not in url_of:
            url_of[r["quarter"]] = r["url"]
    rows, bul = [], []
    for f in sorted((out / "raw").glob("*.html")):
        q = f.stem
        b = parse_bulletin(f.read_text(encoding="utf-8"))
        bul.append({"quarter": q, "url": url_of.get(q, ""), "published": b["published"], "updated": b["updated"], "entries": len(b["entries"])})
        for i, (month, text) in enumerate(b["entries"], 1):
            d = parse_entry(text)
            d.update({"quarter": q, "year": int(q[:4]), "month": month, "n": i, "url": url_of.get(q, "")})
            rows.append(d)
    cols = ["quarter", "year", "month", "n", "youtube_channels", "ads_accounts", "blogger_blogs", "domains_blocked", "play_developer_accounts", "gmail_accounts", "other_assets",
            "attributed_to", "attributed_all", "ongoing", "languages", "supportive_of", "critical_of", "text_len", "spam_wording", "mentions_engagement", "url"]
    with open(out / "entries.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, cols, extrasaction="ignore"); w.writeheader(); w.writerows(rows)
    with open(out / "bulletins.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, ["quarter", "url", "published", "updated", "entries"]); w.writeheader(); w.writerows(bul)
    print(f"{len(bul)} bulletins, {len(rows)} entries")


def median(xs):
    xs = sorted(xs)
    n = len(xs)
    return None if not n else (xs[n // 2] if n % 2 else (xs[n // 2 - 1] + xs[n // 2]) / 2)


def quarter_end(q):
    y, n = int(q[:4]), int(q[-1])
    return dt.date(y, n * 3, {3: 31, 6: 30, 9: 30, 12: 31}[n * 3])


def cmd_analyze(args):
    """Answer the questions in PREREGISTRATION.md from entries.csv and bulletins.csv. Writes summary.json."""
    out = pathlib.Path(args.out)
    rows = list(csv.DictReader(open(out / "entries.csv", encoding="utf-8")))
    bul = list(csv.DictReader(open(out / "bulletins.csv", encoding="utf-8")))
    for r in rows:
        for k in ("year", "youtube_channels", "ads_accounts", "blogger_blogs", "domains_blocked", "ongoing", "spam_wording", "mentions_engagement"):
            r[k] = int(r[k] or 0)
    S = {"entries": len(rows), "bulletins": len(bul), "youtube_channels": sum(r["youtube_channels"] for r in rows)}
    # Q1 size and skew
    yt = [r for r in rows if r["youtube_channels"] > 0]
    big = sorted(yt, key=lambda r: -r["youtube_channels"])
    S["q1"] = {"entries_with_channels": len(yt), "median": median([r["youtube_channels"] for r in yt]), "mean": round(S["youtube_channels"] / len(yt), 1),
               "top10_share": round(sum(r["youtube_channels"] for r in big[:10]) / S["youtube_channels"], 4),
               "top10": [[r["quarter"], r["attributed_to"], r["youtube_channels"]] for r in big[:10]],
               "entries_under_50": sum(1 for r in yt if r["youtube_channels"] < 50), "entries_over_1000": sum(1 for r in yt if r["youtube_channels"] >= 1000)}
    # Q2 countries
    by = collections.defaultdict(lambda: [0, 0])
    for r in rows:
        c = r["attributed_to"] or "(not stated)"
        by[c][0] += 1; by[c][1] += r["youtube_channels"]
    S["q2"] = {"by_country": sorted(([c, v[0], v[1]] for c, v in by.items()), key=lambda x: -x[2])}
    cr = by["China"][1] + by["Russia"][1]
    S["q2"]["china_russia_share_of_channels"] = round(cr / S["youtube_channels"], 4)
    S["q2"]["china_share"] = round(by["China"][1] / S["youtube_channels"], 4)
    S["q2"]["russia_share"] = round(by["Russia"][1] / S["youtube_channels"], 4)
    S["q2"]["countries_named"] = len([c for c in by if c != "(not stated)"])
    # Q3 specificity per year
    yrs = sorted({r["year"] for r in rows})
    S["q3"] = {str(y): {"entries": sum(1 for r in rows if r["year"] == y), "not_stated": sum(1 for r in rows if r["year"] == y and not r["attributed_to"]),
                        "not_stated_channels": sum(r["youtube_channels"] for r in rows if r["year"] == y and not r["attributed_to"])} for y in yrs}
    # Q4 volume, and without the biggest China entry of each quarter
    S["q4"] = {}
    for y in yrs:
        yr = [r for r in rows if r["year"] == y]
        qs = sorted({r["quarter"] for r in yr})
        drop = 0
        for q in qs:
            cn = [r["youtube_channels"] for r in yr if r["quarter"] == q and r["attributed_to"] == "China"]
            drop += max(cn) if cn else 0
        S["q4"][str(y)] = {"quarters": len(qs), "entries": len(yr), "channels": sum(r["youtube_channels"] for r in yr), "channels_without_biggest_china_entry_per_quarter": sum(r["youtube_channels"] for r in yr) - drop,
                           "domains_blocked": sum(r["domains_blocked"] for r in yr), "ads_accounts": sum(r["ads_accounts"] for r in yr),
                           "median_channels_per_entry": median([r["youtube_channels"] for r in yr if r["youtube_channels"] > 0])}
    # Q5 persistence
    allq = sorted({r["quarter"] for r in rows})
    S["q5"] = {c: sum(1 for q in allq if any(r["quarter"] == q and r["attributed_to"] == c for r in rows)) for c in ("China", "Russia", "Iran", "Azerbaijan", "India", "Turkey")}
    S["q5"]["quarters_total"] = len(allq)
    S["q5"]["ongoing_entries"] = sum(r["ongoing"] for r in rows)
    S["q5"]["ongoing_china_share"] = round(sum(r["ongoing"] for r in rows if r["attributed_to"] == "China") / max(1, sum(r["ongoing"] for r in rows)), 3)
    # Q6 keyword buckets on critical_of
    BUCKETS = {"Ukraine": r"[Uu]krain", "United States": r"U\.?S\.?|United States|America", "West / NATO / EU / Europe / France": r"West|NATO|EU|European|Europe|France|French",
               "A government or politicians (attributed country not Russia or China)": r"government|politician|opposition|president|prime minister|ruling"}
    S["q6"] = {}
    for b, rx in BUCKETS.items():
        hit = [r for r in rows if r["critical_of"] and re.search(rx, r["critical_of"])]
        if b.startswith("A government"):
            hit = [r for r in hit if r["attributed_to"] not in ("Russia", "China", "")]
        S["q6"][b] = {"entries": len(hit), "channels": sum(r["youtube_channels"] for r in hit)}
    S["q6"]["entries_with_critical_of_text"] = sum(1 for r in rows if r["critical_of"])
    # languages
    lc = collections.Counter(l for r in rows for l in set(r["languages"].split(";")) if l)
    S["languages_top"] = lc.most_common(12)
    S["languages_distinct"] = len(lc)
    # Q7 dates as printed on each page
    pub_before_end = [b["quarter"] for b in bul if b["published"] and dt.date.fromisoformat(b["published"]) < quarter_end(b["quarter"])]
    upd_before_pub = [b["quarter"] for b in bul if b["published"] and b["updated"] and b["updated"] < b["published"]]
    upd_after_pub = [(b["quarter"], (dt.date.fromisoformat(b["updated"]) - dt.date.fromisoformat(b["published"])).days) for b in bul if b["published"] and b["updated"] and b["updated"] > b["published"]]
    late = [(b["quarter"], (dt.date.fromisoformat(b["published"]) - quarter_end(b["quarter"])).days) for b in bul if b["published"] and b["quarter"] >= "2025Q1" and dt.date.fromisoformat(b["published"]) >= quarter_end(b["quarter"])]
    S["q7"] = {"published_before_quarter_ended": pub_before_end, "updated_date_earlier_than_published_date": upd_before_pub, "updated_after_publication_days": upd_after_pub,
               "since_2025Q1_days_after_quarter_end": late, "bulletins_without_published_date": [b["quarter"] for b in bul if not b["published"]],
               "latest_published_quarter": max(b["quarter"] for b in bul)}
    # Exploratory (NOT pre-registered; added after reading the entries): what the wording says, and entry-share vs channel-share
    n = len(rows)
    cn = [r for r in rows if r["attributed_to"] == "China"]
    sp = [r for r in rows if r["spam_wording"]]
    S["exploratory"] = {
        "entry_share": {c: [sum(1 for r in rows if r["attributed_to"] == c), round(sum(1 for r in rows if r["attributed_to"] == c) / n, 4)] for c in ("Russia", "China", "Iran", "Azerbaijan", "India")},
        "median_channels_per_entry": {c: median([r["youtube_channels"] for r in rows if r["attributed_to"] == c and r["youtube_channels"] > 0]) for c in ("China", "Russia", "Iran", "Azerbaijan", "India")},
        "spam_wording": {"entries": len(sp), "all_china": all(r["attributed_to"] == "China" for r in sp), "channels": sum(r["youtube_channels"] for r in sp),
                         "share_of_all_channels": round(sum(r["youtube_channels"] for r in sp) / S["youtube_channels"], 4), "quarters": sorted({r["quarter"] for r in sp})},
        "china_entries_1000_plus": {"entries": sum(1 for r in cn if r["youtube_channels"] >= 1000), "share_of_china_channels": round(sum(r["youtube_channels"] for r in cn if r["youtube_channels"] >= 1000) / sum(r["youtube_channels"] for r in cn), 4)},
        "entries_mentioning_engagement_views_followers": sum(r["mentions_engagement"] for r in rows),
        "quarters_without_china": [q for q in allq if not any(r["quarter"] == q and r["attributed_to"] == "China" for r in rows)],
        "quarters_without_russia": [q for q in allq if not any(r["quarter"] == q and r["attributed_to"] == "Russia" for r in rows)],
        "not_stated_2020_2025": [sum(1 for r in rows if r["year"] <= 2025 and not r["attributed_to"]), sum(1 for r in rows if r["year"] <= 2025)],
        "not_stated_2026": [sum(1 for r in rows if r["year"] == 2026 and not r["attributed_to"]), sum(1 for r in rows if r["year"] == 2026)],
    }
    (out / "summary.json").write_text(json.dumps(S, indent=1, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(S, indent=1, ensure_ascii=False))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("fetch", "parse", "analyze"):
        p = sub.add_parser(name); p.add_argument("--out", default="data")
    args = ap.parse_args()
    {"fetch": cmd_fetch, "parse": cmd_parse, "analyze": cmd_analyze}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
