#!/usr/bin/env python3
"""Do US federal .gov domains serve the vulnerability disclosure policy page BOD 20-01 asks for?

Reads the federal domain list published by the .gov registry operator (CC0, cisagov/dotgov-data,
current-federal.csv). For each domain it makes one plain HTTPS GET of
    https://<domain>/vulnerability-disclosure-policy
and, only if the bare domain gives no HTTP answer at all, the same one request to www.<domain>.
Nothing else is requested. The per-domain results file names domains, so it is for your own
checking: `summarise` writes totals only and hides any group of fewer than MIN_GROUP domains.

Standard library only, Python 3.9+.

    python govvdp.py scan      current-federal.csv --out data [--limit 20] [--workers 6]
    python govvdp.py summarise current-federal.csv --out data [--prior ../0517-gov-securitytxt/data/results_private.csv]
"""
import argparse
import collections
import concurrent.futures as cf
import csv
import datetime as dt
import html
import json
import pathlib
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

UA = "gov-vdp-study/1.0 (research; one request per domain; reads a public policy page)"
PATH = "/vulnerability-disclosure-policy"
MIN_GROUP = 20
MAX_BYTES = 262144
TIMEOUT = 15
POLICY_RE = re.compile(r"vulnerability disclosure|report a vulnerability|report vulnerabilities")
LEGAL_RE = re.compile(r"good faith|legal action|safe harbor")
EMAIL_RE = re.compile(r"mailto:|[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}")
DATE_RE = re.compile(r"(updated|issued|effective|revised|published)[^.]{0,40}20\d\d")
PLATFORM_RE = re.compile(r"hackerone|bugcrowd")
FIELDS = ["domain", "type", "org", "status", "cls", "ctype", "final_scope", "redirected", "via", "legal", "scope", "email",
          "date", "platform", "text_len", "error", "at"]


def now():
    return dt.datetime.now(dt.timezone.utc)


def fetch(url):
    request = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "text/html, */*;q=0.5"})
    opener = urllib.request.build_opener()
    out = {"status": None, "ctype": "", "final": url, "body": b"", "error": ""}
    for attempt in (1, 2):
        try:
            with opener.open(request, timeout=TIMEOUT) as reply:
                out.update(status=reply.status, ctype=reply.headers.get("Content-Type", ""), final=reply.geturl(),
                           body=reply.read(MAX_BYTES), error="")
            return out
        except urllib.error.HTTPError as error:
            out.update(status=error.code, ctype=error.headers.get("Content-Type", "") if error.headers else "",
                       final=error.geturl() or url, error="")
            return out
        except Exception as error:
            reason = getattr(error, "reason", error)
            if isinstance(reason, (ssl.SSLError, ssl.CertificateError)):
                kind = "tls"
            elif isinstance(reason, (socket.timeout, TimeoutError)) or "timed out" in str(reason):
                kind = "timeout"
            elif isinstance(reason, socket.gaierror):
                kind = "dns"
            elif isinstance(reason, ConnectionRefusedError):
                kind = "refused"
            elif isinstance(reason, ConnectionResetError):
                kind = "reset"
            else:
                kind = type(reason).__name__
            out["error"] = kind
            if attempt == 1:
                time.sleep(2)
    return out


def visible_text(body):
    text = body.decode("utf-8", errors="replace")
    text = re.sub(r"(?is)<(script|style|noscript)\b.*?</\1>", " ", text)
    raw = text  # keep tags for the mailto: check
    text = re.sub(r"(?s)<[^>]+>", " ", text)
    return re.sub(r"\s+", " ", html.unescape(text)).lower(), raw.lower()


def scope_of(domain, final_url):
    host = (urllib.parse.urlparse(final_url).hostname or "").lower()
    if not host:
        return ""
    if host == domain or host.endswith("." + domain):
        return "same_domain"
    return "other_gov" if host.endswith(".gov") else "outside_gov"


def classify(domain, reply):
    out = {"legal": "", "scope": "", "email": "", "date": "", "platform": "", "text_len": ""}
    if reply["status"] is None:
        return "no_answer", out
    if reply["status"] != 200:
        return "absent", out
    text, raw = visible_text(reply["body"])
    out["text_len"] = len(text)
    if not POLICY_RE.search(text):
        return "other_page", out
    out.update(legal=int(bool(LEGAL_RE.search(text))), scope=int("scope" in text), email=int(bool(EMAIL_RE.search(raw))),
               date=int(bool(DATE_RE.search(text))), platform=int(bool(PLATFORM_RE.search(text))))
    return "policy_page", out


def scan_one(row):
    domain = row["Domain name"].strip().lower()
    out = {"domain": domain, "type": row["Domain type"], "org": (row.get("Organization name") or "").strip(), "at": now().strftime("%Y-%m-%dT%H:%M:%SZ"), "via": "apex"}
    reply = fetch(f"https://{domain}{PATH}")
    if reply["status"] is None:
        www = fetch(f"https://www.{domain}{PATH}")
        out["via"] = "www"
        if www["status"] is not None:
            reply = www
    cls, details = classify(domain, reply)
    out.update(details)
    out.update(status=reply["status"] if reply["status"] is not None else reply["error"], cls=cls,
               ctype=reply["ctype"].split(";")[0].strip().lower(), error=reply["error"],
               final_scope=scope_of(domain, reply["final"]) if reply["status"] is not None else "",
               redirected=int(reply["status"] is not None and urllib.parse.urlparse(reply["final"]).path.rstrip("/") != PATH
                              or (reply["status"] is not None and (urllib.parse.urlparse(reply["final"]).hostname or "") not in (domain, "www." + domain))))
    return out


def cmd_scan(args):
    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    rows = list(csv.DictReader(open(args.list, encoding="utf-8-sig")))
    if args.limit:
        rows = rows[: args.limit]
    path = out / "results_private.csv"
    done = {}
    if path.exists():
        for old in csv.DictReader(open(path, encoding="utf-8")):
            if old["cls"] != "no_answer":
                done[old["domain"]] = old
    todo = [r for r in rows if r["Domain name"].strip().lower() not in done]
    print(f"{len(rows)} domains in list, {len(done)} already done, {len(todo)} to scan", flush=True)
    results = list(done.values())
    with cf.ThreadPoolExecutor(max_workers=args.workers) as pool:
        for number, result in enumerate(pool.map(scan_one, todo), 1):
            results.append(result)
            if number % 200 == 0:
                print(number, flush=True)
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(sorted(results, key=lambda r: r["domain"]))
    print(f"done: {len(results)} rows, {sum(1 for r in results if r['cls'] == 'no_answer')} with no answer (run scan again to retry them)")


def pct(a, b):
    return round(100 * a / b, 1) if b else None


def cmd_summarise(args):
    out = pathlib.Path(args.out)
    rows = list(csv.DictReader(open(out / "results_private.csv", encoding="utf-8")))
    n = len(rows)
    ex = [r for r in rows if r["type"] == "Federal - Executive"]
    pol = [r for r in rows if r["cls"] == "policy_page"]

    def classes(rs):
        c = collections.Counter(r["cls"] for r in rs)
        return {k: c.get(k, 0) for k in ("policy_page", "other_page", "absent", "no_answer")}

    def share(rs, k="policy_page"):
        return pct(sum(1 for r in rs if r["cls"] == k), len(rs))

    absent_codes = collections.Counter(r["status"] for r in rows if r["cls"] == "absent")
    no_answer = collections.Counter(r["status"] for r in rows if r["cls"] == "no_answer")
    orgs = collections.defaultdict(list)
    for r in ex:
        orgs[r["org"].lower()].append(r)
    orgs_with = sum(1 for rs in orgs.values() if any(r["cls"] == "policy_page" for r in rs))
    multi = [rs for rs in orgs.values() if len(rs) > 1]
    elements = {k: sum(1 for r in pol if r[k] == "1") for k in ("legal", "scope", "email", "date", "platform")}
    all_four = sum(1 for r in pol if all(r[k] == "1" for k in ("legal", "scope", "email", "date")))
    scope = collections.Counter(r["final_scope"] for r in pol)
    answered_200 = sum(1 for r in rows if r["status"] == "200")

    def groups():
        count = collections.Counter(r["type"] for r in rows)
        fold = {t for t, c in count.items() if c < MIN_GROUP}
        res = {}
        for r in rows:
            g = "Other" if r["type"] in fold else r["type"]
            d = res.setdefault(g, {"domains": 0, "policy_page": 0, "no_answer": 0})
            d["domains"] += 1
            d["policy_page"] += r["cls"] == "policy_page"
            d["no_answer"] += r["cls"] == "no_answer"
        for d in res.values():
            d["policy_page_pct"] = pct(d["policy_page"], d["domains"])
        return {g: d for g, d in res.items() if d["domains"] >= MIN_GROUP}

    summary = {
        "domains": n, "scan_first": min(r["at"] for r in rows), "scan_last": max(r["at"] for r in rows), "min_group": MIN_GROUP,
        "q1": {"all": {**classes(rows), "policy_page_pct": share(rows)}, "executive": {"domains": len(ex), **classes(ex), "policy_page_pct": share(ex)},
               "absent_codes": dict(absent_codes.most_common(8)), "by_type": groups(),
               "found_via_www": sum(1 for r in pol if r["via"] == "www")},
        "q2": {"executive_organisations": len(orgs), "with_at_least_one_policy_page": orgs_with, "pct": pct(orgs_with, len(orgs)),
               "single_domain_organisations": len(orgs) - len(multi), "multi_domain_organisations": len(multi),
               "multi_domain_with_at_least_one_policy_page": sum(1 for rs in multi if any(r["cls"] == "policy_page" for r in rs)),
               "single_domain_with_policy_page": sum(1 for rs in orgs.values() if len(rs) == 1 and rs[0]["cls"] == "policy_page")},
        "q3": {"policy_pages": len(pol), **{f"has_{k}": v for k, v in elements.items()}, "all_four_words_present": all_four,
               "median_visible_text_chars": sorted(int(r["text_len"]) for r in pol)[len(pol) // 2] if pol else None,
               "pages_larger_than_read_limit": sum(1 for r in pol if int(r["text_len"]) >= 250000)},
        "q4": {"final_address_scope": dict(scope), "reached_through_redirect": sum(1 for r in pol if r["redirected"] == "1")},
        "q6": {"http_200": answered_200, "other_page": sum(1 for r in rows if r["cls"] == "other_page"),
               "other_page_pct_of_200": pct(sum(1 for r in rows if r["cls"] == "other_page"), answered_200)},
        "q7": {"no_answer": sum(1 for r in rows if r["cls"] == "no_answer"), "kinds": dict(no_answer)},
    }
    # Exploratory counts, added after the first look at the data (not in the pre-registration).
    single = [rs[0] for rs in orgs.values() if len(rs) == 1]
    summary["extra"] = {"single_domain_org_classes": {k: sum(1 for r in single if r["cls"] == k) for k in ("policy_page", "other_page", "absent", "no_answer")}}
    if args.prior and pathlib.Path(args.prior).exists():
        prior = {r["domain"]: r for r in csv.DictReader(open(args.prior, encoding="utf-8"))}
        silent_now = {r["domain"] for r in rows if r["cls"] == "no_answer"}
        silent_then = {d for d, r in prior.items() if r.get("eff_class") == "unreachable"}
        summary["extra"]["no_answer_here_and_in_0517"] = len(silent_now & silent_then)
        summary["extra"]["no_answer_here_only"] = len(silent_now - silent_then)
        summary["extra"]["no_answer_in_0517_only"] = len(silent_then - silent_now)
        valid = {d for d, r in prior.items() if r.get("eff_class") == "valid"}
        have = {r["domain"] for r in pol}
        summary["q5"] = {"policy_page_and_valid_securitytxt": len(have & valid), "policy_page_no_valid_securitytxt": len(have - valid),
                         "valid_securitytxt_no_policy_page": len(valid - have), "valid_securitytxt_domains": len(valid)}
    (out / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("scan", "summarise"):
        p = sub.add_parser(name)
        p.add_argument("list")
        p.add_argument("--out", default="data")
        if name == "scan":
            p.add_argument("--limit", type=int, default=0)
            p.add_argument("--workers", type=int, default=6)
        else:
            p.add_argument("--prior", default="")
    args = parser.parse_args()
    {"scan": cmd_scan, "summarise": cmd_summarise}[args.cmd](args)


if __name__ == "__main__":
    main()
