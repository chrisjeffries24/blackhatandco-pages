#!/usr/bin/env python3
"""Count SEC Form 8-K Item 1.05 (material cybersecurity incident) filings.

Two steps, both read-only:
  collect  - asks SEC EDGAR full-text search for filings by month and saves the raw answers
  analyse  - reads those answers and writes totals (no company is named, small cells are hidden)

  python scripts/secitems.py collect raw/ --end 2026-12-11
  python scripts/secitems.py analyse raw/ --json data/summary.json
  python scripts/secitems.py probe raw/ --ciks 123,456 --json data/probe.json   (optional completeness check)

The raw answers name companies, so they are not published. Their SHA-256 is in the summary.
Standard library only. Declares a user agent and stays well under the SEC's 10 requests a second.
"""
import argparse, datetime as dt, hashlib, json, os, statistics, sys, time, urllib.parse, urllib.request, collections

UA = "Blackhat-and-Co-research contact@blackhatandco.com"
START = dt.date(2023, 12, 18)          # Item 1.05 mandatory for most companies
SRC_START = dt.date(2024, 6, 15)       # smaller reporting companies
PAUSE = 0.35
HIDE_UNDER = 5

QUERIES = {
    "a": ('"Item 1.05"', "1.05"),
    "b": ('"Material Cybersecurity Incidents"', "1.05"),
    "c": ('"cybersecurity incident"', "other"),   # added after the first totals: items 8.01/7.01 only
    "d": ('cybersecurity', "1.05"),               # added after the first totals: the widest net, to measure what a and b miss
}


def get(url):
    time.sleep(PAUSE)
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept-Encoding": "identity"})
    for attempt in range(4):
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                return json.loads(r.read().decode("utf8"))
        except Exception as e:
            if attempt == 3:
                raise
            time.sleep(2 + attempt * 3)


def windows(end):
    cur = START
    while cur <= end:
        nxt = (cur.replace(day=1) + dt.timedelta(days=32)).replace(day=1)
        yield cur, min(nxt - dt.timedelta(days=1), end)
        cur = nxt


def search(q, a, b):
    hits, frm, total = [], 0, None
    while True:
        qs = urllib.parse.urlencode({"q": q, "forms": "8-K", "dateRange": "custom",
                                     "startdt": a.isoformat(), "enddt": b.isoformat(), "from": frm})
        d = get("https://efts.sec.gov/LATEST/search-index?" + qs)
        h = d["hits"]
        total = h["total"]["value"]
        if not h["hits"]:
            break
        hits += [x["_source"] | {"_id": x["_id"]} for x in h["hits"]]
        frm = len(hits)
        if frm >= total or frm >= 9900:
            break
    return {"query": q, "start": a.isoformat(), "end": b.isoformat(), "total": total, "hits": hits}


def collect(out, end):
    os.makedirs(out, exist_ok=True)
    for key, (q, _) in QUERIES.items():
        for a, b in windows(end):
            fn = os.path.join(out, f"{key}_{a:%Y-%m-%d}.json")
            if os.path.exists(fn):
                continue
            r = search(q, a, b)
            json.dump(r, open(fn, "w", encoding="utf8"))
            print(key, a, r["total"], len(r["hits"]), flush=True)
    ciks = set()
    for fn in os.listdir(out):
        if fn.startswith(("a_", "b_", "d_")):
            for h in json.load(open(os.path.join(out, fn), encoding="utf8"))["hits"]:
                if "1.05" in (h.get("items") or []):
                    ciks.update(h.get("ciks") or [])
    sub = os.path.join(out, "submissions")
    os.makedirs(sub, exist_ok=True)
    for c in sorted(ciks):
        fn = os.path.join(sub, c + ".json")
        if os.path.exists(fn):
            continue
        d = get(f"https://data.sec.gov/submissions/CIK{int(c):010d}.json")
        rows = []
        def take(f):
            for i in range(len(f["accessionNumber"])):
                if f["form"][i] in ("8-K", "8-K/A") and f["filingDate"][i] >= START.isoformat():
                    rows.append({"adsh": f["accessionNumber"][i], "form": f["form"][i], "date": f["filingDate"][i],
                                 "items": [x.strip() for x in (f["items"][i] or "").split(",") if x.strip()],
                                 "period": f["reportDate"][i]})
        take(d["filings"]["recent"])
        for ex in d["filings"].get("files", []):
            if ex.get("filingTo", "9999") >= START.isoformat():
                take(get("https://data.sec.gov/submissions/" + ex["name"]))
        json.dump(rows, open(fn, "w", encoding="utf8"))
        print("submissions", c, len(rows), flush=True)


def load(raw, key):
    seen = {}
    for fn in sorted(os.listdir(raw)):
        if fn.startswith(key + "_"):
            for h in json.load(open(os.path.join(raw, fn), encoding="utf8"))["hits"]:
                seen[h["adsh"]] = h
    return seen


def division(sic):
    try:
        n = int(sic[:2])
    except Exception:
        return "unknown"
    for lo, hi, name in [(1, 9, "agriculture"), (10, 14, "mining"), (15, 17, "construction"), (20, 39, "manufacturing"),
                         (40, 49, "transport, communications, utilities"), (50, 51, "wholesale"), (52, 59, "retail"),
                         (60, 67, "finance, insurance, real estate"), (70, 89, "services"), (91, 99, "public administration")]:
        if lo <= n <= hi:
            return name
    return "other"


def hide(d):
    return {k: (v if v >= HIDE_UNDER else f"under {HIDE_UNDER}") for k, v in d.items()}


def pct(a, b, n=1):
    return round(100 * a / b, n) if b else None


def analyse(raw, end):
    A, B, D = load(raw, "a"), load(raw, "b"), load(raw, "d")
    onlyi = lambda d: {k: v for k, v in d.items() if "1.05" in (v.get("items") or [])}
    A, B, D = onlyi(A), onlyi(B), onlyi(D)
    U = A | B | D
    out = {"snapshot": {"through": end.isoformat(), "start": START.isoformat()}}
    raw_bytes = b"".join(open(os.path.join(raw, f), "rb").read() for f in sorted(os.listdir(raw)) if f.endswith(".json"))
    out["snapshot"]["raw_sha256"] = hashlib.sha256(raw_bytes).hexdigest()
    orig = {k: v for k, v in U.items() if v["form"] == "8-K"}
    amend = {k: v for k, v in U.items() if v["form"] == "8-K/A"}
    out["filings"] = {"total": len(U), "original_8-K": len(orig), "amendment_8-K/A": len(amend),
                      "amendment_share_pct": pct(len(amend), len(U))}
    # Q7 recall of the two searches
    out["search_overlap"] = {"union": len(U), "item_1.05_phrase_found": len(A), "material_cybersecurity_incidents_phrase_found": len(B),
                             "word_cybersecurity_found": len(D), "found_only_by_item_1.05_phrase": len(set(A) - set(B) - set(D)),
                             "found_only_by_material_phrase": len(set(B) - set(A) - set(D)), "found_only_by_word_cybersecurity": len(set(D) - set(A) - set(B)),
                             "found_by_all_three": len(set(A) & set(B) & set(D)),
                             "share_of_union_found_by_item_1.05_phrase_pct": pct(len(A), len(U))}
    # completeness check against each filer's own filing list
    sub = {}
    for fn in os.listdir(os.path.join(raw, "submissions")):
        for r in json.load(open(os.path.join(raw, "submissions", fn), encoding="utf8")):
            if "1.05" in r["items"] and r["date"] <= end.isoformat():
                sub[r["adsh"]] = r
    out["completeness_check"] = {"filers_checked": len(os.listdir(os.path.join(raw, "submissions"))),
                                 "item_1.05_filings_in_filers_own_lists": len(sub),
                                 "found_by_search": len(set(sub) & set(U)),
                                 "missed_by_search": len(set(sub) - set(U)),
                                 "found_by_search_not_in_filer_list": len(set(U) - set(sub))}
    # monthly
    mo = collections.Counter(v["file_date"][:7] for v in orig.values())
    ma = collections.Counter(v["file_date"][:7] for v in amend.values())
    months = sorted(set(mo) | set(ma))
    out["by_month"] = {m: {"original": mo.get(m, 0), "amendment": ma.get(m, 0)} for m in months}
    early = [mo.get(m, 0) for m in ("2024-01", "2024-02", "2024-03", "2024-04", "2024-05")]
    later_m = [m for m in months if "2024-06" <= m <= "2026-11"]
    later = [mo.get(m, 0) for m in later_m]
    out["H1"] = {"avg_original_per_month_2024-01_to_2024-05": round(sum(early) / len(early), 2),
                 "avg_original_per_month_2024-06_to_2026-11": round(sum(later) / len(later), 2),
                 "months_later": len(later), "ratio": round((sum(later) / len(later)) / (sum(early) / len(early)), 3),
                 "met": (sum(later) / len(later)) < 0.5 * (sum(early) / len(early))}
    # repeat filers and amendments
    by_cik = collections.defaultdict(list)
    for v in U.values():
        by_cik[(v.get("ciks") or ["?"])[0]].append(v)
    orig_filers = {c for c, vs in by_cik.items() if any(x["form"] == "8-K" for x in vs)}
    multi = sum(1 for c in orig_filers if sum(1 for x in by_cik[c] if x["form"] == "8-K") > 1)
    followed = 0
    for k, v in orig.items():
        c = (v.get("ciks") or ["?"])[0]
        if any(x["form"] == "8-K/A" and x["file_date"] >= v["file_date"] for x in by_cik[c]):
            followed += 1
    out["filers"] = {"companies_with_an_original": len(orig_filers), "companies_with_more_than_one_original": multi}
    out["H2"] = {"originals_followed_by_a_1.05_amendment_from_same_company": followed,
                 "share_pct": pct(followed, len(orig)), "met": followed < 0.5 * len(orig)}
    out["amendments_without_an_original_in_the_data"] = sum(
        1 for c, vs in by_cik.items() if all(x["form"] == "8-K/A" for x in vs) for _ in vs)
    # gaps
    gaps = []
    for v in orig.values():
        try:
            g = (dt.date.fromisoformat(v["file_date"]) - dt.date.fromisoformat(v["period_ending"])).days
            gaps.append(g)
        except Exception:
            pass
    out["gap_days_period_to_filing"] = {
        "originals_with_both_dates": len(gaps), "median": statistics.median(gaps) if gaps else None,
        "share_within_4_days_pct": pct(sum(1 for g in gaps if 0 <= g <= 4), len(gaps)),
        "share_within_7_days_pct": pct(sum(1 for g in gaps if 0 <= g <= 7), len(gaps)),
        "share_over_30_days_pct": pct(sum(1 for g in gaps if g > 30), len(gaps)),
        "period_date_after_filing_date": sum(1 for g in gaps if g < 0)}
    out["H4"] = {"share_within_7_days_pct": out["gap_days_period_to_filing"]["share_within_7_days_pct"],
                 "met": (out["gap_days_period_to_filing"]["share_within_7_days_pct"] or 0) > 50}
    # sector
    div = collections.Counter(division((v.get("sics") or [""])[0]) for v in orig.values())
    fin = sum(1 for v in orig.values() if (v.get("sics") or [""])[0][:2].isdigit() and 60 <= int((v["sics"][0])[:2]) <= 67)
    banks = sum(1 for v in orig.values() if (v.get("sics") or [""])[0][:3] == "602")
    out["sector_original_filings"] = hide(dict(div.most_common()))
    out["finance_insurance_real_estate"] = {"filings": fin, "share_pct": pct(fin, len(orig)), "banks_sic_602x": banks if banks >= HIDE_UNDER else f"under {HIDE_UNDER}"}
    out["H3"] = {"share_pct": pct(fin, len(orig)), "met": fin < 0.2 * len(orig)}
    # items listed alongside
    co = collections.Counter(i for v in orig.values() for i in v["items"] if i != "1.05")
    out["other_items_in_original_1.05_filings"] = {k: {"filings": n, "share_pct": pct(n, len(orig))} for k, n in co.most_common(6)}
    out["only_item_1.05_pct"] = pct(sum(1 for v in orig.values() if set(v["items"]) <= {"1.05"}), len(orig))
    # added after the first totals: filings that mention the phrase but list 8.01/7.01 and not 1.05
    C = {k: v for k, v in load(raw, "c").items() if v["form"] == "8-K" and "1.05" not in (v.get("items") or [])
         and ({"8.01", "7.01"} & set(v.get("items") or []))}
    cm = collections.Counter(v["file_date"][:7] for v in C.values())
    q = collections.defaultdict(int)
    for m, n in cm.items():
        q[f"{m[:4]}Q{(int(m[5:7]) - 1) // 3 + 1}"] += n
    qo = collections.defaultdict(int)
    for m, n in mo.items():
        qo[f"{m[:4]}Q{(int(m[5:7]) - 1) // 3 + 1}"] += n
    out["added_after_seeing_totals"] = {
        "note": "text match on the phrase 'cybersecurity incident' in 8-K filings that list Item 8.01 or 7.01 and not 1.05; not pre-registered, includes filings that mention it for other reasons",
        "filings_total": len(C), "by_quarter_item_8.01_or_7.01": dict(sorted(q.items())),
        "by_quarter_item_1.05_originals": dict(sorted(qo.items()))}
    return out


def probe(raw, ciks, end):
    """Independent check: for companies you name, do the filer's own filing lists hold Item 1.05 filings the searches missed?"""
    U = set()
    for k in "abd":
        U |= {h["adsh"] for h in load(raw, k).values() if "1.05" in (h.get("items") or [])}
    n = found = 0
    for c in ciks:
        d = get(f"https://data.sec.gov/submissions/CIK{int(c):010d}.json")
        files = [d["filings"]["recent"]] + [get("https://data.sec.gov/submissions/" + e["name"])
                                            for e in d["filings"].get("files", []) if e.get("filingTo", "9999") >= START.isoformat()]
        for f in files:
            for i in range(len(f["accessionNumber"])):
                if f["form"][i] in ("8-K", "8-K/A") and START.isoformat() <= f["filingDate"][i] <= end.isoformat()                         and "1.05" in (f["items"][i] or "").split(","):
                    n += 1
                    found += f["accessionNumber"][i] in U
    return {"companies_checked": len(ciks), "item_1.05_filings_in_their_own_lists": n, "found_by_the_searches": found,
            "missed_by_the_searches": n - found, "note": "company list chosen by hand, from memory, after the totals were seen; not named here"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["collect", "analyse", "probe"])
    ap.add_argument("--ciks", help="comma-separated company ids, for probe")
    ap.add_argument("raw")
    ap.add_argument("--end", default=dt.date.today().isoformat())
    ap.add_argument("--json")
    a = ap.parse_args()
    end = dt.date.fromisoformat(a.end)
    if a.mode == "probe":
        r = probe(a.raw, [c for c in a.ciks.split(",") if c], end)
        s = json.dumps(r, indent=1)
        if a.json:
            open(a.json, "w", encoding="utf8").write(s)
        print(s)
    elif a.mode == "collect":
        collect(a.raw, end)
    else:
        r = analyse(a.raw, end)
        s = json.dumps(r, indent=1, ensure_ascii=False)
        if a.json:
            open(a.json, "w", encoding="utf8").write(s)
        print(s)


if __name__ == "__main__":
    main()
