#!/usr/bin/env python3
"""watchpost.py - a small protective-intelligence pipeline.

It reads public news and advisory listing pages from official agencies, cleans what it finds, removes duplicates, matches
titles against a watchlist of threats to public bodies and their staff, and prints a short alert for each new match.

    python watchpost.py run      --config config --out data          fetch, clean, match, alert (state kept in data/seen.json)
    python watchpost.py rematch  --out data --watchlist config/watchlist.json    re-apply a watchlist to items already collected (no network)
    python watchpost.py evaluate --out data                          compare alerts with hand labels in data/labels.json

What it does on purpose:
  * reads robots.txt first and skips any page it disallows;
  * identifies itself honestly in the User-Agent and uses no stealth tricks;
  * loads a listing page in a real browser (Playwright), because some agency pages show nothing to a plain HTTP request;
  * waits between page loads, loads each listing page once per run, and never follows an item to its own page;
  * reads public pages only: no logins, no forums, no social media, and nothing about private people.

Python 3.9+. Needs: pip install playwright beautifulsoup4 lxml   (the browser is Microsoft Edge or Chromium already on the machine)
"""
import argparse, collections, datetime as dt, hashlib, json, pathlib, re, sys, time, urllib.parse, urllib.request, urllib.robotparser
from bs4 import BeautifulSoup

MONTHS = {m: i + 1 for i, m in enumerate("jan feb mar apr may jun jul aug sep oct nov dec".split())}
DATE_PATTERNS = [
    (re.compile(r"\b(\d{4})-(\d{2})-(\d{2})\b"), "ymd"),
    (re.compile(r"\b(\d{1,2}) (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]* (\d{4})\b"), "dmy_text"),
    (re.compile(r"\b(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]* (\d{1,2}),? (\d{4})\b"), "mdy_text"),
    (re.compile(r"\b(\d{2})\.(\d{2})\.(\d{4})\b"), "dotted"),
]


def now():
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------- cleaning ------------------------------------------------------------------------
def canonical(url):
    p = urllib.parse.urlsplit(url)
    return urllib.parse.urlunsplit((p.scheme.lower(), p.netloc.lower(), p.path.rstrip("/"), "", ""))


def norm_title(t):
    return re.sub(r"[^a-z0-9]+", " ", t.lower()).strip()


def find_dates(text):
    """Every date-looking string in text, as (kind, parts). Dotted dates are returned raw because they are ambiguous."""
    found = []
    for rx, kind in DATE_PATTERNS:
        for m in rx.finditer(text):
            found.append((kind, m.groups(), m.group(0)))
    return found


def to_iso(kind, g, dotted_order=None):
    try:
        if kind == "ymd":
            return dt.date(int(g[0]), int(g[1]), int(g[2])).isoformat()
        if kind == "dmy_text":
            return dt.date(int(g[2]), MONTHS[g[1][:3].lower()], int(g[0])).isoformat()
        if kind == "mdy_text":
            return dt.date(int(g[2]), MONTHS[g[0][:3].lower()], int(g[1])).isoformat()
        if kind == "dotted" and dotted_order == "mdy":
            return dt.date(int(g[2]), int(g[0]), int(g[1])).isoformat()
        if kind == "dotted" and dotted_order == "dmy":
            return dt.date(int(g[2]), int(g[1]), int(g[0])).isoformat()
    except ValueError:
        return None
    return None


def infer_dotted_order(raw_items):
    """A dotted date such as 12.10.2026 can be 12 October or 10 December. Decide from the other dates on the same page."""
    firsts, seconds = [], []
    for it in raw_items:
        for kind, g, _ in it["dates"]:
            if kind == "dotted":
                firsts.append(int(g[0])); seconds.append(int(g[1]))
    if any(f > 12 for f in firsts):
        return "dmy"
    if any(s > 12 for s in seconds):
        return "mdy"
    return None


# ---------- extraction ----------------------------------------------------------------------
def extract(html, base_url, href_re):
    """Pull (title, summary, url, dates) for every link matching href_re. The item is the smallest ancestor holding only that link."""
    soup = BeautifulSoup(html, "lxml")
    rx = re.compile(href_re)
    anchors = []
    for a in soup.find_all("a", href=True):
        full = urllib.parse.urljoin(base_url, a["href"])
        path = urllib.parse.urlsplit(full).path
        if rx.search(a["href"]) or rx.search(full) or rx.search(path):
            anchors.append((a, full))
    by_url = collections.defaultdict(list)
    for a, full in anchors:
        by_url[canonical(full)].append(a)
    items = []
    for url, group in by_url.items():
        a = max(group, key=lambda x: len(x.get_text(" ", strip=True)))
        node = a
        for _ in range(6):
            parent = node.parent
            if parent is None or parent.name in ("body", "main", "html"):
                break
            others = {canonical(urllib.parse.urljoin(base_url, x["href"])) for x in parent.find_all("a", href=True)
                      if rx.search(x["href"]) or rx.search(urllib.parse.urljoin(base_url, x["href"]))}
            if len(others - {url}) > 0:
                break
            node = parent
        lines = [l.strip() for l in a.get_text("\n", strip=True).split("\n") if l.strip()]
        body = [l for l in lines if not find_dates(l) and not (l.isupper() and len(l.split()) <= 2)]
        while len(body) > 1 and len(body[0].split()) == 1:      # a one-word type label such as "News" ahead of the real title
            body = body[1:]
        title = body[0] if body else ""
        if not title:
            h = node.find(["h1", "h2", "h3", "h4"])
            title = h.get_text(" ", strip=True) if h else ""
        summary = " ".join(body[1:])
        t = node.find("time")
        text_for_dates = (t.get("datetime", "") + " " if t else "") + node.get_text(" ", strip=True)
        items.append({"url": url, "title": re.sub(r"\s+", " ", title), "summary": re.sub(r"\s+", " ", summary)[:400], "dates": find_dates(text_for_dates)})
    # link-label noise: a language switch such as "versión en español" is not an item
    return [i for i in items if i["title"] and not re.search(r"en espa(?:ñ|n)ol", i["title"], re.I)]


# ---------- fetching ------------------------------------------------------------------------
class Robots:
    """Reads robots.txt once per site. If plain HTTP is refused (401/403), reads it through the browser instead."""

    def __init__(self, ua, ctx=None):
        self.ua = ua; self.ctx = ctx; self.cache = {}

    def _read(self, origin):
        code, body = plain_fetch(origin + "/robots.txt", self.ua)
        if code == 200:
            return body, "read"
        if code in (401, 403) and self.ctx is not None:
            try:
                page = self.ctx.new_page(); resp = page.goto(origin + "/robots.txt", wait_until="networkidle", timeout=60000)
                text = page.inner_text("body"); page.close()
                if resp and resp.status == 200:
                    return text, "read through the browser (plain HTTP gave %s)" % code
            except Exception:
                pass
        return None, "no usable robots.txt (HTTP %s)" % code

    def check(self, url):
        p = urllib.parse.urlsplit(url); origin = f"{p.scheme}://{p.netloc}"
        if origin not in self.cache:
            body, status = self._read(origin)
            rp = None
            if body is not None:
                rp = urllib.robotparser.RobotFileParser(); rp.parse(body.splitlines())
            self.cache[origin] = (rp, status)
        rp, status = self.cache[origin]
        return (True if rp is None else rp.can_fetch(self.ua, url)), status


def plain_fetch(url, ua):
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": ua}), timeout=30) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except Exception as e:
        return getattr(e, "code", type(e).__name__), ""


def short_alert(a):
    """One line per alert: level, date, source, title, why it matched, link."""
    title = a["title"] if len(a["title"]) <= 110 else a["title"][:107].rstrip() + "..."
    return f"[{a['alert']['level']}] {a['date'] or 'no date'} | {a['source']} | {title} | why: {' + '.join(a['alert']['matched'])} | {a['url']}"


def compile_rules(watch):
    return [(r["level"], r["id"], re.compile(r"\b(?:" + "|".join(r["any_of"]) + r")\b", re.I), re.compile(r"\b(?:" + "|".join(r["and_any_of"]) + r")\b", re.I) if r.get("and_any_of") else None)
            for r in watch["rules"]]


def match(item, rules):
    text = item["title"] + " " + item["summary"]
    for level, rid, a_rx, b_rx in rules:
        a = a_rx.findall(text)
        b = b_rx.findall(text) if b_rx else ["-"]
        if a and b:
            return {"level": level, "rule": rid, "matched": sorted({x.lower() for x in a} | ({x.lower() for x in b} if b_rx else set()))}
    return None


def cmd_rematch(args):
    """Apply a watchlist to items already collected (no network). Used to compare rule versions on the same items."""
    out = pathlib.Path(args.out)
    watch = json.loads(pathlib.Path(args.watchlist).read_text(encoding="utf-8"))
    rules = compile_rules(watch)
    items = [json.loads(l) for l in (out / "items.jsonl").read_text(encoding="utf-8").splitlines() if l]
    for it in items:
        it["alert"] = match(it, rules)
    (out / "items.jsonl").write_text("\n".join(json.dumps(i, ensure_ascii=False) for i in items) + "\n", encoding="utf-8")
    lines = [short_alert(i) for i in items if i["alert"]]
    (out / "alerts.txt").write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    print(f"{len(lines)} alerts from {len(items)} items")


def cmd_run(args):
    from playwright.sync_api import sync_playwright
    cfg = json.loads((pathlib.Path(args.config) / "sources.json").read_text(encoding="utf-8"))
    watch = json.loads((pathlib.Path(args.config) / "watchlist.json").read_text(encoding="utf-8"))
    out = pathlib.Path(args.out); out.mkdir(parents=True, exist_ok=True)
    ua = cfg["user_agent"]; robots = None
    seen_path = out / "seen.json"
    seen = json.loads(seen_path.read_text(encoding="utf-8")) if seen_path.exists() else {}
    report = {"started": now(), "user_agent": ua, "sources": {}}
    all_items = []
    with sync_playwright() as p:
        try:
            browser = p.chromium.launch(channel=args.channel)
        except Exception:
            browser = p.chromium.launch()
        ctx = browser.new_context(user_agent=ua)
        robots = Robots(ua, ctx)
        for src in cfg["sources"]:
            urls = list(src["listing"])
            if "pages" in src:
                urls += [src["pages"]["template"].format(n=n) for n in range(src["pages"]["first"], src["pages"]["last"] + 1)]
            rep = {"name": src["name"], "pages_planned": len(urls), "pages_loaded": 0, "pages_skipped_by_robots": 0, "robots": None, "errors": []}
            raw = []
            for i, url in enumerate(urls):
                ok, status = robots.check(url); rep["robots"] = status
                if not ok:
                    rep["pages_skipped_by_robots"] += 1; continue
                if i == 0:
                    code, body = plain_fetch(url, ua)
                    rep["plain_http_status"] = code
                    rep["plain_items_first_page"] = len(extract(body, url, src["href_re"])) if body else 0
                try:
                    page = ctx.new_page(); resp = page.goto(url, wait_until="networkidle", timeout=60000); page.wait_for_timeout(1000)
                    html = page.content(); page.close()
                except Exception as e:
                    rep["errors"].append(f"{url}: {type(e).__name__}"); continue
                status_code = resp.status if resp else None
                rep.setdefault("page_statuses", {}); rep["page_statuses"][str(status_code)] = rep["page_statuses"].get(str(status_code), 0) + 1
                if status_code in (401, 403, 429):
                    rep["stopped_after"] = f"HTTP {status_code} on {url}; not retried and no further pages requested from this source"
                    break
                rep["pages_loaded"] += 1
                found = extract(html, url, src["href_re"])
                if i == 0:
                    rep["rendered_items_first_page"] = len(found)
                raw += found
                time.sleep(cfg["delay_seconds"])
            order = src.get("dotted_dates") and infer_dotted_order(raw)
            rep["dotted_date_order"] = order if src.get("dotted_dates") else None
            unresolved = 0
            for it in raw:
                it["source"] = src["id"]; it["source_name"] = src["name"]; it["date"] = None
                it["date_raw"] = next((text for kind, g, text in it["dates"] if kind == "dotted"), None)
                for kind, g, text in it["dates"]:
                    d = to_iso(kind, g, order)
                    if d:
                        it["date"] = d; break
                if it["date"] is None:
                    unresolved += 1
            rep["items_extracted"] = len(raw); rep["items_without_date"] = unresolved
            rep["items_extracted_unique_urls"] = len({i["url"] for i in raw})
            all_items += raw
            report["sources"][src["id"]] = rep
            print(f"{src['id']}: pages {rep['pages_loaded']}/{rep['pages_planned']}, items {len(raw)}, "
                  f"plain {rep.get('plain_http_status')}/{rep.get('plain_items_first_page')} vs rendered {rep.get('rendered_items_first_page')}", flush=True)
        browser.close()

    # remove duplicates: same canonical URL, then the same normalised title from another source
    uniq, by_url, by_title = [], {}, {}
    dup_url = dup_title = 0
    for it in all_items:
        if it["url"] in by_url:
            dup_url += 1; continue
        key = norm_title(it["title"])
        if key in by_title and by_title[key]["source"] != it["source"]:
            dup_title += 1; it["duplicate_of"] = by_title[key]["url"]
        by_url[it["url"]] = it; by_title.setdefault(key, it); uniq.append(it)
    report["items_total"] = len(all_items); report["duplicate_urls_dropped"] = dup_url; report["same_title_other_source"] = dup_title

    # a dotted date such as 12.10.2026 that the page itself cannot settle: check it against the same story on another source
    for sid, rep in report["sources"].items():
        pending = [i for i in uniq if i["source"] == sid and i["date"] is None and i.get("date_raw")]
        if not pending:
            continue
        votes = collections.Counter()
        for i in pending:
            other = [o for o in uniq if o["source"] != sid and o["date"] and norm_title(o["title"]) == norm_title(i["title"])]
            if not other:
                continue
            m, d, y = (int(x) for x in i["date_raw"].split("."))
            for order, (mm, dd) in (("mdy", (m, d)), ("dmy", (d, m))):
                try:
                    if dt.date(y, mm, dd).isoformat() == other[0]["date"]:
                        votes[order] += 1
                except ValueError:
                    pass
        rep["dotted_date_cross_check_votes"] = dict(votes)
        if len(votes) == 1:
            order = next(iter(votes)); rep["dotted_date_order"] = order + " (from cross-check with another source)"
            for i in pending:
                m, d, y = (int(x) for x in i["date_raw"].split("."))
                i["date"] = to_iso("dotted", (str(m), str(d), str(y)), order); i["date_inferred"] = True
        rep["items_without_date"] = sum(1 for i in uniq if i["source"] == sid and not i["date"])

    # match
    rules = compile_rules(watch)
    alerts = []
    for it in uniq:
        it["id"] = hashlib.sha1(it["url"].encode()).hexdigest()[:10]
        it["alert"] = match(it, rules)
        it["new"] = it["id"] not in seen
        if it["alert"] and it["new"]:
            alerts.append(it)
    for it in uniq:
        seen[it["id"]] = it["date"] or ""
    report["items_unique"] = len(uniq); report["items_new_this_run"] = sum(1 for i in uniq if i["new"])
    report["alerts_new_this_run"] = len(alerts)
    report["alerts_by_level"] = dict(collections.Counter(a["alert"]["level"] for a in alerts))
    report["alerts_by_source"] = dict(collections.Counter(a["source"] for a in alerts))
    report["finished"] = now()

    for it in uniq:
        it.pop("dates", None)
    (out / "items.jsonl").write_text("\n".join(json.dumps(i, ensure_ascii=False) for i in uniq) + "\n", encoding="utf-8")
    (out / "alerts.jsonl").write_text("\n".join(json.dumps(i, ensure_ascii=False) for i in alerts) + ("\n" if alerts else ""), encoding="utf-8")
    lines = [short_alert(a) for a in alerts]
    (out / "alerts.txt").write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    seen_path.write_text(json.dumps(seen, indent=0), encoding="utf-8")
    (out / f"run_report_{args.tag}.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps({k: v for k, v in report.items() if k != "sources"}, indent=2))


def cmd_evaluate(args):
    """labels.json lists the ids of items we judged relevant to the watchlist's purpose. Every other item counts as not relevant.
    Compares the alerts the rules raised with those labels and writes evaluation.json."""
    out = pathlib.Path(args.out)
    items = [json.loads(l) for l in (out / "items.jsonl").read_text(encoding="utf-8").splitlines() if l]
    relevant = set(json.loads((out / "labels.json").read_text(encoding="utf-8"))["relevant"])
    alerted = [i for i in items if i["alert"]]
    tp = [i for i in alerted if i["id"] in relevant]
    missed = [i for i in items if i["id"] in relevant and not i["alert"]]
    ev = {"items": len(items), "relevant_items": len(relevant & {i["id"] for i in items}), "alerts": len(alerted),
          "alerts_relevant": len(tp), "alerts_not_relevant": len(alerted) - len(tp),
          "precision": round(len(tp) / len(alerted), 3) if alerted else None,
          "recall": round(len(tp) / len(relevant), 3) if relevant else None,
          "missed": [{"id": i["id"], "source": i["source"], "title": i["title"]} for i in missed],
          "false_alerts": [{"id": i["id"], "source": i["source"], "title": i["title"], "matched": i["alert"]["matched"]} for i in alerted if i["id"] not in relevant],
          "by_level": {lvl: {"alerts": sum(1 for i in alerted if i["alert"]["level"] == lvl),
                             "relevant": sum(1 for i in tp if i["alert"]["level"] == lvl)} for lvl in ("HIGH", "MEDIUM")}}
    (out / f"evaluation_{args.tag}.json").write_text(json.dumps(ev, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(ev, indent=2, ensure_ascii=False))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run"); r.add_argument("--config", default="config"); r.add_argument("--out", default="data")
    r.add_argument("--channel", default="msedge", help="browser channel; falls back to bundled Chromium"); r.add_argument("--tag", default="1")
    m = sub.add_parser("rematch"); m.add_argument("--out", default="data"); m.add_argument("--watchlist", required=True)
    e = sub.add_parser("evaluate"); e.add_argument("--out", default="data"); e.add_argument("--tag", default="1")
    args = ap.parse_args()
    {"run": cmd_run, "rematch": cmd_rematch, "evaluate": cmd_evaluate}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
