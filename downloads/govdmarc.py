#!/usr/bin/env python3
"""How many .gov domains can be spoofed in email, reported only as totals by domain type.

Reads the .gov registry's public list of domains (CC0, cisagov/dotgov-data) and, for each domain,
asks a public DNS resolver (Cloudflare, DNS over HTTPS) three questions: its MX records, its
_dmarc TXT record and its apex TXT records (for SPF). It never connects to a mail server or a
website. The per-domain results file names domains, so it is for your own checking: `summarise`
writes totals only and hides any group of fewer than MIN_GROUP domains.

Standard library only, Python 3.9+.

    python govdmarc.py scan      current-full.csv --out data [--limit 200] [--workers 8]
    python govdmarc.py summarise --out data
    python govdmarc.py servfail  --out data      why some domains return SERVFAIL (DNSSEC check on and off)
"""
import argparse
import collections
import concurrent.futures as cf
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

UA = "gov-dmarc-count/1.0"
DOH = "https://cloudflare-dns.com/dns-query?name={name}&type={qtype}"
DOH2 = "https://dns.google/resolve?name={name}&type={qtype}"  # second opinion when the first resolver says SERVFAIL
MIN_GROUP = 20          # a domain type with fewer domains than this is folded into "Other"
FIELDS = ["domain", "type", "mx_rcode", "mx", "dmarc_rcode", "dmarc", "spf_rcode", "spf", "error", "at"]


def now():
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def ask_one(template, name, qtype, tries):
    """One resolver. Returns (rcode, answers, error); rcode 2 (SERVFAIL) is a real answer once repeated."""
    url = template.format(name=urllib.parse.quote(name), qtype=qtype)
    request = urllib.request.Request(url, headers={"accept": "application/dns-json", "User-Agent": UA})
    last, servfails = "", 0
    for attempt in range(1, tries + 1):
        try:
            with urllib.request.urlopen(request, timeout=30) as reply:
                data = json.loads(reply.read())
            rcode = data.get("Status")
            if rcode in (0, 3):  # NOERROR, NXDOMAIN
                return rcode, data.get("Answer", []) or [], ""
            if rcode == 2:
                servfails += 1
                if servfails >= 2:
                    return 2, [], ""
            last = f"rcode {rcode}"
        except urllib.error.HTTPError as error:
            last = f"http {error.code}"
        except Exception as error:
            last = type(error).__name__
        time.sleep(1.5 * attempt)
    return None, [], last


def ask(name, qtype, tries=4):
    """One DNS question. A failed lookup is an error, never 'no answer'. SERVFAIL is checked on a second resolver."""
    rcode, answers, error = ask_one(DOH, name, qtype, tries)
    if rcode == 2:
        rcode2, answers2, error2 = ask_one(DOH2, name, qtype, tries)
        if rcode2 in (0, 3):
            return rcode2, answers2, ""
        if rcode2 == 2:
            return 2, [], ""
        return None, [], f"second resolver: {error2}"
    return rcode, answers, error


def txt_values(answers):
    """TXT answers as plain strings; adjacent quoted chunks of one record are joined."""
    out = []
    for answer in answers:
        if answer.get("type") != 16:
            continue
        chunks = re.findall(r'"((?:[^"\\]|\\.)*)"', answer.get("data", ""))
        out.append("".join(chunks) if chunks else answer.get("data", "").strip('"'))
    return out


def mx_values(answers):
    return [a["data"].strip() for a in answers if a.get("type") == 15]


def scan_one(row):
    domain = row["Domain name"].strip().lower()
    out = {"domain": domain, "type": row["Domain type"], "at": now()}
    errors = []
    rcode, answers, error = ask(domain, "MX")
    out["mx_rcode"], out["mx"] = rcode, ";".join(mx_values(answers))
    errors += [f"mx:{error}"] if error else []
    rcode, answers, error = ask("_dmarc." + domain, "TXT")
    out["dmarc_rcode"], out["dmarc"] = rcode, " || ".join(txt_values(answers))
    errors += [f"dmarc:{error}"] if error else []
    rcode, answers, error = ask(domain, "TXT")
    out["spf_rcode"] = rcode
    out["spf"] = " || ".join(v for v in txt_values(answers) if v.lower().startswith("v=spf1"))
    errors += [f"spf:{error}"] if error else []
    out["error"] = ";".join(errors)
    return out


def cmd_scan(args):
    out = pathlib.Path(args.out)
    (out / "raw").mkdir(parents=True, exist_ok=True)
    rows = list(csv.DictReader(open(args.list, encoding="utf-8")))
    if args.limit:
        rows = rows[: args.limit]
    path = out / "results_private.csv"
    done = {}
    if path.exists():
        for old in csv.DictReader(open(path, encoding="utf-8")):
            if not old["error"]:
                done[old["domain"]] = old
    todo = [r for r in rows if r["Domain name"].strip().lower() not in done]
    print(f"{len(rows)} domains in list, {len(done)} already done, {len(todo)} to scan", flush=True)
    # the registry's own policy record for the whole .gov zone, asked once
    rcode, answers, error = ask("_dmarc.gov", "TXT")
    (out / "raw" / "psd_record.txt").write_text(f"{now()}\nrcode={rcode} error={error}\n" + "\n".join(txt_values(answers)) + "\n")
    results = list(done.values())
    with cf.ThreadPoolExecutor(max_workers=args.workers) as pool:
        for number, result in enumerate(pool.map(scan_one, todo), 1):
            results.append(result)
            if number % 500 == 0:
                print(number, flush=True)
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(sorted(results, key=lambda r: r["domain"]))
    failed = sum(1 for r in results if r["error"])
    print(f"done: {len(results)} rows, {failed} with a failed lookup (run scan again to retry them)")


def parse_dmarc(text):
    """Classify the DMARC TXT values found at _dmarc.<domain>."""
    records = [v for v in text.split(" || ") if v.strip()] if text else []
    records = [v for v in records if v.strip().lower().startswith("v=dmarc1")]
    if not records:
        return {"state": "no_record"}
    if len(records) > 1:
        return {"state": "invalid"}  # more than one record: receivers ignore it
    tags = {}
    for part in records[0].split(";"):
        if "=" in part:
            key, value = part.split("=", 1)
            tags[key.strip().lower()] = value.strip()
    policy = tags.get("p", "").lower()
    if policy not in ("none", "quarantine", "reject"):
        return {"state": "invalid"}
    pct = tags.get("pct", "100")
    partial = pct.isdigit() and int(pct) < 100
    rua = tags.get("rua", "").lower()
    return {"state": "p_none" if policy == "none" else policy, "partial": partial, "rua": bool(rua),
            "rua_dhs": "reports@dmarc.cyber.dhs.gov" in rua}


def parse_spf(text):
    records = [v for v in text.split(" || ") if v] if text else []
    if not records:
        return "none"
    if len(records) > 1:
        return "invalid"
    match = re.search(r"([+\-~?]?)all\b", records[0].lower())
    if not match:
        return "no-all" if "redirect=" not in records[0].lower() else "redirect"
    return {"-": "fail", "~": "softfail", "?": "neutral", "+": "pass-all", "": "pass-all"}[match.group(1)]


def mail_state(row):
    """Does the domain say it takes mail? 'dead' = the name does not resolve at all."""
    if row["mx_rcode"] == "2":
        return "servfail"  # both resolvers report a failure at the domain's own DNS
    if row["mx_rcode"] == "3":
        return "dead"
    hosts = [h for h in row["mx"].split(";") if h]
    if not hosts:
        return "no-mx"
    if all(h.split()[-1] == "." for h in hosts):
        return "null-mx"  # explicit "no mail here"
    return "mx"


def pct(part, whole):
    return round(100 * part / whole, 1) if whole else None


def tally(rows):
    """Counts for one group of domains, never names."""
    n = len(rows)
    out = {"domains": n}
    parsed = [parse_dmarc(r["dmarc"]) for r in rows]
    out["dmarc"] = {s: sum(1 for p in parsed if p["state"] == s)
                    for s in ("reject", "quarantine", "p_none", "no_record", "invalid")}
    out["enforcing"] = out["dmarc"]["reject"] + out["dmarc"]["quarantine"]
    out["enforcing_pct"] = pct(out["enforcing"], n)
    out["reject_pct"] = pct(out["dmarc"]["reject"], n)
    out["not_enforcing_pct"] = pct(n - out["enforcing"], n)
    out["partial_pct_enforcing"] = sum(1 for p in parsed if p["state"] in ("reject", "quarantine") and p.get("partial"))
    out["with_rua"] = sum(1 for p in parsed if p.get("rua"))
    out["rua_dhs"] = sum(1 for p in parsed if p.get("rua_dhs"))
    spf = collections.Counter(parse_spf(r["spf"]) for r in rows)
    out["spf"] = dict(spf)
    out["spf_hard_or_soft_fail_pct"] = pct(spf["fail"] + spf["softfail"], n)
    out["no_spf_and_no_enforcing_dmarc"] = sum(1 for r, p in zip(rows, parsed)
                                              if parse_spf(r["spf"]) == "none" and p["state"] not in ("reject", "quarantine"))
    return out


def hide_small(group_counts):
    """Replace any per-group result for fewer than MIN_GROUP domains with a marker, so no small group can be read off."""
    return {k: (v if v["domains"] >= MIN_GROUP else {"domains": f"fewer than {MIN_GROUP}", "hidden": True})
            for k, v in group_counts.items()}


def floor_count(n, floor=10):
    return n if n >= floor else f"fewer than {floor}"


def cmd_summarise(args):
    out = pathlib.Path(args.out)
    rows = list(csv.DictReader(open(out / "results_private.csv", encoding="utf-8")))
    ok = [r for r in rows if not r["error"]]
    summary = {"scanned_rows": len(rows), "failed_lookups": len(rows) - len(ok),
               "min_group": MIN_GROUP,
               "psd_record": (out / "raw" / "psd_record.txt").read_text().strip().splitlines()[2:] if (out / "raw" / "psd_record.txt").exists() else None,
               "times": {"first": min(r["at"] for r in rows), "last": max(r["at"] for r in rows)}}
    states = collections.Counter(mail_state(r) for r in ok)
    summary["mail_state_all"] = dict(states)
    groups = collections.defaultdict(list)
    for r in ok:
        groups[r["type"]].append(r)
    shown, other = {}, []
    for name, members in groups.items():
        if len(members) >= MIN_GROUP:
            shown[name] = members
        else:
            other += members
    # groups under MIN_GROUP are left out of every by-type table (they still count in the overall totals)
    live = [r for r in ok if mail_state(r) not in ("dead", "servfail")]
    summary["groups_hidden_for_size"] = sorted(k for k, v in groups.items() if len(v) < MIN_GROUP)
    summary["by_type_all_resolving"] = hide_small({k: tally([r for r in v if mail_state(r) not in ("dead", "servfail")]) for k, v in sorted(shown.items())})
    summary["by_type_declaring_mail"] = hide_small({k: tally([r for r in v if mail_state(r) == "mx"]) for k, v in sorted(shown.items())})
    summary["by_type_no_mail"] = hide_small({k: tally([r for r in v if mail_state(r) in ("no-mx", "null-mx")]) for k, v in sorted(shown.items())})
    summary["servfail_by_type"] = {k: floor_count(sum(1 for r in v if mail_state(r) == "servfail")) for k, v in sorted(shown.items())}
    summary["servfail_total"] = sum(1 for r in ok if mail_state(r) == "servfail")
    summary["dead_total"] = sum(1 for r in ok if mail_state(r) == "dead")
    federal = [r for r in live if r["type"] == "Federal - Executive"]
    nonfederal = [r for r in live if not r["type"].startswith("Federal")]
    summary["federal_executive_resolving"] = tally(federal)
    summary["non_federal_resolving"] = tally(nonfederal)
    summary["federal_executive_declaring_mail"] = tally([r for r in federal if mail_state(r) == "mx"])
    summary["non_federal_declaring_mail"] = tally([r for r in nonfederal if mail_state(r) == "mx"])
    summary["all_resolving"] = tally(live)
    summary["all_declaring_mail"] = tally([r for r in live if mail_state(r) == "mx"])
    (out / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))


def cmd_servfail(args):
    """Why do some domains return SERVFAIL? Ask again with DNSSEC checking off (cd=1) and keep the resolver's own explanation."""
    out = pathlib.Path(args.out)
    rows = [r for r in csv.DictReader(open(out / "results_private.csv", encoding="utf-8")) if r["mx_rcode"] == "2"]
    print(f"{len(rows)} domains with SERVFAIL", flush=True)

    def probe(row):
        url = DOH.format(name=urllib.parse.quote(row["domain"]), qtype="MX")
        result = {}
        for label, extra in (("checked", ""), ("unchecked", "&cd=1")):
            request = urllib.request.Request(url + extra, headers={"accept": "application/dns-json", "User-Agent": UA})
            try:
                with urllib.request.urlopen(request, timeout=30) as reply:
                    data = json.loads(reply.read())
                result[label] = (data.get("Status"), data.get("Comment", ""))
            except Exception as error:
                result[label] = ("error", type(error).__name__)
        return result

    with cf.ThreadPoolExecutor(max_workers=args.workers) as pool:
        probes = list(pool.map(probe, rows))
    reasons = collections.Counter()
    no_authority = dnskey_missing = 0
    for p in probes:
        comment = p["checked"][1]
        if isinstance(comment, list):
            comment = "; ".join(comment)
        no_authority += "No Reachable Authority" in str(comment)
        dnskey_missing += "DNSKEY Missing" in str(comment)
        reasons[re.sub(r"[0-9.]+|\S+\.\S+", "<x>", str(comment))[:90]] += 1
    summary = {"servfail_domains": len(rows),
               "answer_when_dnssec_checking_is_off": sum(1 for p in probes if p["unchecked"][0] in (0, 3)),
               "still_servfail_when_checking_is_off": sum(1 for p in probes if p["unchecked"][0] == 2),
               "other": sum(1 for p in probes if p["unchecked"][0] not in (0, 2, 3)),
               "explanation_no_reachable_authority": no_authority,
               "explanation_dnskey_missing_for_ds": dnskey_missing,
               "resolver_explanations": reasons.most_common(8), "at": now()}
    (out / "servfail_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)
    scan = sub.add_parser("scan")
    scan.add_argument("list")
    scan.add_argument("--limit", type=int, default=0)
    scan.add_argument("--workers", type=int, default=8)
    scan.add_argument("--out", default="data")
    summarise = sub.add_parser("summarise")
    summarise.add_argument("--out", default="data")
    servfail = sub.add_parser("servfail")
    servfail.add_argument("--out", default="data")
    servfail.add_argument("--workers", type=int, default=8)
    args = parser.parse_args()
    {"scan": cmd_scan, "summarise": cmd_summarise, "servfail": cmd_servfail}[args.cmd](args)


if __name__ == "__main__":
    main()
