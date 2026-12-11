#!/usr/bin/env python3
"""Can a researcher find out who to tell? A security.txt check of US federal .gov domains.

Reads the federal domain list published by the .gov registry operator (CC0, cisagov/dotgov-data,
current-federal.csv). For each domain it makes at most two plain HTTPS GET requests:
    https://<domain>/.well-known/security.txt        (RFC 9116)
    https://<domain>/security.txt                    (legacy path, only if the first gave no file)
and nothing else. The per-domain results file names domains, so it is for your own checking:
`summarise` writes totals only and hides any group of fewer than MIN_GROUP domains.

Standard library only, Python 3.9+.

    python govsecuritytxt.py scan      current-federal.csv --out data [--limit 20] [--workers 6]
    python govsecuritytxt.py summarise current-federal.csv --out data
"""
import argparse
import collections
import concurrent.futures as cf
import csv
import datetime as dt
import json
import pathlib
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

UA = "gov-securitytxt-study/1.0 (research; one request per path; reads public security.txt files)"
MIN_GROUP = 20
FILE_CLASSES = ("valid", "incomplete", "wrong_type")
MAX_BYTES = 65536
TIMEOUT = 15
FIELD_NAMES = ["contact", "expires", "encryption", "acknowledgments", "canonical", "policy", "hiring", "preferred-languages"]
FIELD_RE = re.compile(r"^\s*(" + "|".join(FIELD_NAMES) + r")\s*:\s*(.*?)\s*$", re.I)
FIELDS = ["domain", "type", "has_registry_contact", "wk_status", "wk_class", "wk_ctype", "wk_final_host", "wk_redirected",
          "legacy_status", "legacy_class", "www_status", "www_class", "eff_class", "eff_source", "fields", "n_contact", "n_expires", "expires", "expired", "days_to_expiry",
          "signed", "contact_kinds", "contact_scope", "error", "at"]


class Limited(urllib.request.HTTPRedirectHandler):
    max_redirections = 5


def now():
    return dt.datetime.now(dt.timezone.utc)


def fetch(url):
    """One GET. Returns dict(status, ctype, final, body, error). Never raises."""
    request = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "text/plain, */*;q=0.5"})
    opener = urllib.request.build_opener(Limited())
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


def parse(body):
    text = body.decode("utf-8", errors="replace").lstrip("﻿")
    found = collections.defaultdict(list)
    for line in text.splitlines():
        m = FIELD_RE.match(line)
        if m:
            found[m.group(1).lower()].append(m.group(2))
    return found, "-----BEGIN PGP SIGNED MESSAGE-----" in text


def parse_expires(values):
    if len(values) != 1:
        return None
    raw = values[0].strip().replace("z", "Z")
    raw = re.sub(r"Z$", "+00:00", raw)
    try:
        when = dt.datetime.fromisoformat(raw)
    except ValueError:
        return None
    return when if when.tzinfo else when.replace(tzinfo=dt.timezone.utc)


def classify(reply):
    """Class for one request, fixed in PREREGISTRATION.md."""
    if reply["status"] is None:
        return "unreachable", {}, False
    if reply["status"] != 200:
        return "absent", {}, False
    found, signed = parse(reply["body"])
    ctype = reply["ctype"].split(";")[0].strip().lower()
    if not found:
        return "not_a_file", {}, signed
    if ctype != "text/plain":
        return "wrong_type", found, signed
    if found.get("contact") and parse_expires(found.get("expires", [])) is not None:
        return "valid", found, signed
    return "incomplete", found, signed


def contact_kind(value):
    v = value.strip().lower()
    if v.startswith("mailto:") or re.match(r"^[^@\s]+@[^@\s]+$", v):
        return "email"
    if v.startswith("https://") or v.startswith("http://"):
        return "web"
    if v.startswith("tel:"):
        return "phone"
    return "other"


def contact_host(value):
    v = value.strip()
    if v.lower().startswith("mailto:"):
        v = v[7:]
    if "@" in v and "://" not in v:
        return v.rsplit("@", 1)[1].split("?")[0].strip(">").lower()
    try:
        return (urllib.parse.urlparse(v).hostname or "").lower()
    except ValueError:
        return ""


def scope_of(domain, found):
    scopes = set()
    for value in found.get("contact", []):
        host = contact_host(value)
        if not host:
            scopes.add("unreadable")
        elif host == domain or host.endswith("." + domain):
            scopes.add("same_domain")
        elif host.endswith(".gov"):
            scopes.add("other_gov")
        else:
            scopes.add("outside_gov")
    for name in ("same_domain", "other_gov", "outside_gov", "unreadable"):
        if name in scopes:
            return name  # the first listed wins; see summarise note
    return ""


def probe(host):
    """Both paths for one host. Returns the answers and the parsed file, if any."""
    wk_url = f"https://{host}/.well-known/security.txt"
    reply = fetch(wk_url)
    cls, found, signed = classify(reply)
    res = {"reply": reply, "wk_class": cls, "legacy_status": "", "legacy_class": "", "found": found, "signed": signed,
           "source": "well-known" if cls in FILE_CLASSES else "", "wk_url": wk_url}
    if cls not in FILE_CLASSES:
        leg = fetch(f"https://{host}/security.txt")
        lcls, lfound, lsigned = classify(leg)
        res["legacy_status"] = leg["status"] if leg["status"] is not None else leg["error"]
        res["legacy_class"] = lcls
        if lcls in FILE_CLASSES:
            res.update(found=lfound, signed=lsigned, source="legacy only")
    return res


def scan_one(row):
    domain = row["Domain name"].strip().lower()
    registry = (row.get("Security contact email") or "").strip()
    out = {"domain": domain, "type": row["Domain type"], "has_registry_contact": int(bool(registry) and registry.lower() != "(blank)"),
           "at": now().strftime("%Y-%m-%dT%H:%M:%SZ"), "www_status": "", "www_class": ""}
    p = probe(domain)
    reply = p["reply"]
    host = urllib.parse.urlparse(reply["final"]).hostname or ""
    out.update(wk_status=reply["status"] if reply["status"] is not None else reply["error"], wk_class=p["wk_class"],
               wk_ctype=reply["ctype"].split(";")[0].strip().lower(), wk_final_host=("same" if host == domain else "other") if host else "",
               wk_redirected=int(reply["final"] != p["wk_url"]), error=reply["error"],
               legacy_status=p["legacy_status"], legacy_class=p["legacy_class"])
    found, signed, eff_class, eff_source = p["found"], p["signed"], p["wk_class"], p["source"]
    if p["source"]:
        eff_class = p["wk_class"] if p["source"] == "well-known" else p["legacy_class"]
    elif p["wk_class"] == "unreachable" and p["legacy_class"] == "unreachable":
        q = probe("www." + domain)   # amendment 1: the apex gave no HTTPS answer at all, so try www once
        out["www_status"] = q["reply"]["status"] if q["reply"]["status"] is not None else q["reply"]["error"]
        out["www_class"] = q["wk_class"] if q["source"] != "legacy only" else q["legacy_class"]
        if q["source"]:
            found, signed = q["found"], q["signed"]
            eff_class = out["www_class"]
            eff_source = "www " + q["source"]
        else:
            eff_class = q["wk_class"] if q["wk_class"] != "unreachable" or q["legacy_class"] != "absent" else q["legacy_class"]
            eff_source = "www none" if q["wk_class"] != "unreachable" else ""
    out["eff_class"], out["eff_source"] = eff_class, eff_source
    out["fields"] = " ".join(sorted(found))
    out["n_contact"] = len(found.get("contact", []))
    out["n_expires"] = len(found.get("expires", []))
    when = parse_expires(found.get("expires", [])) if found else None
    out["expires"] = when.strftime("%Y-%m-%d") if when else ""
    out["expired"] = int(when < now()) if when else ""
    out["days_to_expiry"] = (when - now()).days if when else ""
    out["signed"] = int(signed)
    out["contact_kinds"] = " ".join(sorted({contact_kind(v) for v in found.get("contact", [])}))
    out["contact_scope"] = scope_of(domain, found) if found else ""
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
            if old["eff_class"] != "unreachable":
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
    unreachable = sum(1 for r in results if r["eff_class"] == "unreachable")
    print(f"done: {len(results)} rows, {unreachable} unreachable (run scan again to retry them)")


def pct(a, b):
    return round(100 * a / b, 1) if b else None


def cmd_summarise(args):
    out = pathlib.Path(args.out)
    rows = list(csv.DictReader(open(out / "results_private.csv", encoding="utf-8")))
    n = len(rows)
    first = min(r["at"] for r in rows)
    last = max(r["at"] for r in rows)

    def eff(r):
        """The class that counts and where it came from, worked out at scan time (see scan_one)."""
        return r["eff_class"], r["eff_source"]

    classes = collections.Counter(r["wk_class"] for r in rows)
    legacy_only = sum(1 for r in rows if eff(r)[1] == "legacy only")
    www_files = sum(1 for r in rows if eff(r)[1].startswith("www ") and eff(r)[0] in ("valid", "incomplete", "wrong_type"))
    www_tried = sum(1 for r in rows if r["www_class"] != "" or r["www_status"] != "")
    absent_codes = collections.Counter(r["wk_status"] for r in rows if r["wk_class"] == "absent")
    unreach_kinds = collections.Counter(r["wk_status"] for r in rows if r["wk_class"] == "unreachable")
    files = [r for r in rows if eff(r)[0] in ("valid", "incomplete", "wrong_type")]
    valid = [r for r in rows if eff(r)[0] == "valid"]
    wk_files = [r for r in rows if r["wk_class"] in ("valid", "incomplete", "wrong_type")]
    exp = [r for r in files if r["expires"] != ""]
    expired = [r for r in exp if r["expired"] == "1"]
    far = [r for r in exp if r["expired"] == "0" and int(r["days_to_expiry"]) > 366]
    answered200 = sum(1 for r in rows if r["wk_status"] == "200")
    not_file = classes["not_a_file"]

    def groups(key):
        count = collections.Counter(r["type"] for r in rows)
        fold = {t for t, c in count.items() if c < MIN_GROUP}
        res = {}
        for r in rows:
            g = "Other" if r["type"] in fold else r["type"]
            d = res.setdefault(g, {"domains": 0, "valid": 0, "any_file": 0, "unreachable": 0})
            d["domains"] += 1
            c = eff(r)[0]
            d["valid"] += c == "valid"
            d["any_file"] += c in ("valid", "incomplete", "wrong_type")
            d["unreachable"] += r["eff_class"] == "unreachable"
        for g, d in res.items():
            d["valid_pct"] = pct(d["valid"], d["domains"])
            d["any_file_pct"] = pct(d["any_file"], d["domains"])
        return {g: d for g, d in res.items() if d["domains"] >= MIN_GROUP}

    optional = {f: sum(1 for r in valid if f in r["fields"].split()) for f in ("policy", "encryption", "acknowledgments", "canonical", "hiring", "preferred-languages")}
    kinds = collections.Counter(k for r in valid for k in r["contact_kinds"].split())
    scopes = collections.Counter(r["contact_scope"] for r in valid if r["contact_scope"])
    reg = sum(r["has_registry_contact"] == "1" for r in rows)
    reg_no_valid = sum(1 for r in rows if r["has_registry_contact"] == "1" and eff(r)[0] != "valid")
    answered = [r for r in rows if r["eff_class"] != "unreachable"]
    reg_answered = [r for r in answered if r["has_registry_contact"] == "1"]
    reg_answered_no_valid = sum(1 for r in reg_answered if eff(r)[0] != "valid")
    expiry_dates = collections.Counter(r["expires"] for r in files if r["expires"])
    over_decade = sum(1 for r in exp if r["expired"] == "0" and int(r["days_to_expiry"]) > 3650)
    summary_extra = {
        "answered_over_https": len(answered), "valid_pct_of_answered": pct(len(valid), len(answered)), "any_file_pct_of_answered": pct(len(files), len(answered)),
        "registry_contact_and_answered": len(reg_answered), "registry_contact_answered_no_valid_file": reg_answered_no_valid,
        "registry_contact_answered_no_valid_pct": pct(reg_answered_no_valid, len(reg_answered)),
        "largest_group_sharing_one_expiry_date": max(expiry_dates.values()) if expiry_dates else 0,
        "files_expiring_more_than_ten_years_out": over_decade,
        "valid_and_unexpired": sum(1 for r in valid if r["expired"] == "0"),
        "valid_and_unexpired_pct_of_all": pct(sum(1 for r in valid if r["expired"] == "0"), n),
        "valid_and_unexpired_pct_of_answered": pct(sum(1 for r in valid if r["expired"] == "0"), len(answered)),
        "text_plain_200_not_a_file": sum(1 for r in rows if r["wk_class"] == "not_a_file" and r["wk_ctype"] == "text/plain"),
        "html_200_not_a_file": sum(1 for r in rows if r["wk_class"] == "not_a_file" and r["wk_ctype"] == "text/html"),
    }
    summary = {
        "domains": n, "scan_first": first, "scan_last": last, "min_group": MIN_GROUP,
        "q1": {"classes_wellknown": dict(classes), "legacy_only_files": legacy_only, "www_tried_after_apex_unreachable": www_tried, "files_found_on_www_only": www_files, "absent_codes": dict(absent_codes.most_common(8)),
               "valid_any_path": len(valid), "valid_pct": pct(len(valid), n), "any_file_any_path": len(files), "any_file_pct": pct(len(files), n),
               "wellknown_files": len(wk_files)},
        "q2": {"files": len(files), "with_expiry": len(exp), "expired": len(expired), "expired_pct_of_files": pct(len(expired), len(files)),
               "expires_over_a_year": len(far), "incomplete": sum(1 for r in files if eff(r)[0] == "incomplete"),
               "wrong_type": sum(1 for r in files if eff(r)[0] == "wrong_type"),
               "repeated_expires": sum(1 for r in files if int(r["n_expires"]) > 1), "no_contact": sum(1 for r in files if int(r["n_contact"]) == 0),
               "no_expires": sum(1 for r in files if int(r["n_expires"]) == 0)},
        "q3": groups("type"),
        "q4": {"http_200": answered200, "not_a_file": not_file, "not_a_file_pct_of_200": pct(not_file, answered200)},
        "q5": {"valid": len(valid), "optional_fields": optional, "signed": sum(1 for r in valid if r["signed"] == "1"), "contact_kinds": dict(kinds)},
        "q6": {"contact_scope_of_valid": dict(scopes), "note": "a file with several contacts is counted once, under the first of same_domain, other_gov, outside_gov, unreadable"},
        "q7": {"domains_with_registry_contact": reg, "registry_contact_but_no_valid_file": reg_no_valid,
               "pct_of_those": pct(reg_no_valid, reg)},
        "extra": summary_extra,
        "q8": {"redirected_to_other_host": sum(1 for r in rows if r["wk_redirected"] == "1" and r["wk_final_host"] == "other"),
               "redirected_any": sum(1 for r in rows if r["wk_redirected"] == "1"), "unreachable_at_apex": classes["unreachable"], "unreachable_after_www": sum(1 for r in rows if r["eff_class"] == "unreachable"),
               "unreachable_kinds": dict(unreach_kinds)},
    }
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
    args = parser.parse_args()
    {"scan": cmd_scan, "summarise": cmd_summarise}[args.cmd](args)


if __name__ == "__main__":
    main()
