#!/usr/bin/env python3
"""malreports.py - totals from the OpenSSF Malicious Packages repository.

Reads every report (osv/malicious/<ecosystem>/<package>/MAL-*.json) straight from
git's object store, so it works on a bare or partial checkout and on Windows, where
some package names (with a colon) cannot be written as files. It prints and saves
totals only: no package name and no finder name is written anywhere.

    git clone --depth 1 https://github.com/ossf/malicious-packages.git repo
    python malreports.py repo --json summary.json

Python 3.9+, standard library only, and git on the PATH. Nothing is downloaded or
run from any package; the script only parses JSON text.
"""
import argparse
import collections
import json
import subprocess
import sys

ORIGINS = "malicious-packages-origins"


def git(repo, *args, stdin=None):
    return subprocess.run(["git", "-C", repo, *args], input=stdin, capture_output=True, check=True).stdout


def list_reports(repo):
    """(sha, ecosystem, package) for every MAL-*.json file under osv/malicious."""
    out = git(repo, "ls-tree", "-r", "-z", "HEAD", "osv/malicious").split(b"\0")
    rows = []
    for rec in out:
        if not rec:
            continue
        meta, path = rec.split(b"\t", 1)
        sha = meta.split()[2].decode()
        parts = path.decode("utf-8", "replace").split("/")
        # Scoped npm packages (@scope/name) sit one folder deeper, so the package is everything between.
        if len(parts) >= 5 and parts[-1].startswith("MAL-") and parts[-1].endswith(".json"):
            rows.append((sha, parts[2], "/".join(parts[3:-1])))
    return rows


def read_blobs(repo, shas, chunk=2000):
    """Yield the bytes of each blob, in order, asking git for `chunk` blobs at a time."""
    for i in range(0, len(shas), chunk):
        part = shas[i:i + chunk]
        raw = git(repo, "cat-file", "--batch", stdin=("\n".join(part) + "\n").encode())
        pos = 0
        for _ in part:
            eol = raw.index(b"\n", pos)
            size = int(raw[pos:eol].split()[2])
            yield raw[eol + 1:eol + 1 + size]
            pos = eol + 1 + size + 1


def share(n, total):
    return round(100.0 * n / total, 2) if total else None


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("repo", help="path to a clone of ossf/malicious-packages")
    ap.add_argument("--json", help="write the totals to this file")
    ap.add_argument("--hide", action="append", default=[], metavar="TEXT",
                    help="replace this text with [removed] in the output (use it for the name of an individual); repeatable")
    a = ap.parse_args()

    commit = git(a.repo, "rev-parse", "HEAD").decode().strip()
    commit_date = git(a.repo, "log", "-1", "--format=%cs").decode().strip()
    rows = list_reports(a.repo)
    n = len(rows)

    eco = collections.Counter(r[1] for r in rows)
    pkgs = collections.Counter((r[1], r[2]) for r in rows)
    by_month, by_day = collections.Counter(), collections.Counter()
    by_year_eco = collections.defaultdict(collections.Counter)
    src_count, corrob, vers = collections.Counter(), collections.Counter(), collections.Counter()
    finders, with_credit, bad, undated = set(), 0, 0, 0
    day_sources = collections.defaultdict(collections.Counter)
    with_ranges = 0
    # Added after the first totals were seen (not pre-registered): the tea.xyz wording and finder credits.
    tea, tea_src, tea_eco = 0, collections.Counter(), collections.Counter()
    rest_eco, rest_multi, rest_n = collections.Counter(), 0, 0
    credit_count, no_origin, no_origin_credit = collections.Counter(), 0, collections.Counter()
    src_combo = collections.Counter()

    for (sha, e, p), blob in zip(rows, read_blobs(a.repo, [r[0] for r in rows])):
        try:
            d = json.loads(blob)
        except ValueError:
            bad += 1
            continue
        pub = d.get("published") or ""
        if pub:
            by_month[pub[:7]] += 1
            by_day[pub[:10]] += 1
            by_year_eco[pub[:4]][e] += 1
        else:
            undated += 1
        origins = (d.get("database_specific") or {}).get(ORIGINS) or []
        srcs = sorted({(o or {}).get("source") or "none" for o in origins}) or ["none"]
        for s in srcs:
            src_count[s] += 1
            if pub:
                day_sources[pub[:10]][s] += 1
        corrob["2+" if len(srcs) >= 2 else "1"] += 1
        if len(srcs) >= 2:
            src_combo[" + ".join(srcs)] += 1
        if any(aff.get("ranges") for aff in d.get("affected") or []):
            with_ranges += 1
        v = set()
        for aff in d.get("affected") or []:
            v.update(aff.get("versions") or [])
        vers["none" if not v else ("one" if len(v) == 1 else "two or more")] += 1
        is_tea = "tea.xyz" in (d.get("details") or "").lower()
        if is_tea:
            tea += 1
            tea_eco[e] += 1
            for sname in srcs:
                tea_src[sname] += 1
        else:
            rest_n += 1
            rest_eco[e] += 1
            rest_multi += 1 if len(srcs) >= 2 else 0
        if not origins:
            no_origin += 1
        names = {c.get("name") for c in d.get("credits") or [] if c.get("name")}
        for cn in names:
            credit_count[cn] += 1
            if not origins:
                no_origin_credit[cn] += 1
        if names:
            with_credit += 1
            finders.update(names)

    days = sorted(by_day.values(), reverse=True)
    dated = n - undated - bad
    top1 = max(1, round(len(days) * 0.01))
    ranges = {k: by_month[k] for k in sorted(by_month)}

    out = {
        "snapshot": {"commit": commit, "commit_date": commit_date, "report_files": n, "unparsed": bad},
        "ecosystems": {k: {"reports": c, "share_pct": share(c, n)} for k, c in eco.most_common()},
        "reports_by_year_and_ecosystem": {y: dict(c.most_common()) for y, c in sorted(by_year_eco.items())},
        "reports_without_published_date": undated,
        "reports_by_month": ranges,
        "days_with_reports": len(days),
        "busiest_day": {"reports": days[0], "share_pct": share(days[0], dated)},
        "busiest_5_days": {"reports": sum(days[:5]), "share_pct": share(sum(days[:5]), dated)},
        "busiest_1pct_days": {"days": top1, "reports": sum(days[:top1]), "share_pct": share(sum(days[:top1]), dated)},
        "busiest_5_days_detail": [
            {"date": day, "reports": c, "by_source": dict(day_sources[day].most_common())}
            for day, c in sorted(by_day.items(), key=lambda kv: -kv[1])[:5]],
        "reports_with_version_ranges": {"reports": with_ranges, "share_pct": share(with_ranges, n)},
        "sources": {k: {"reports": c, "share_pct": share(c, n)} for k, c in src_count.most_common()},
        "corroboration": {"one_source": corrob["1"], "two_or_more": corrob["2+"], "two_or_more_pct": share(corrob["2+"], n),
                          "source_pairs": dict(src_combo.most_common(10))},
        "versions": {k: {"reports": vers[k], "share_pct": share(vers[k], n)} for k in ("one", "two or more", "none")},
        "packages": {"distinct": len(pkgs), "with_more_than_one_report": sum(1 for c in pkgs.values() if c > 1),
                     "distinct_by_ecosystem": dict(collections.Counter(k[0] for k in pkgs).most_common())},
        "added_after_seeing_totals": {
            "note": "Not pre-registered. Finder names are shown only where one name is credited on at least 100 reports.",
            "reports_mentioning_tea_xyz": {"reports": tea, "share_pct": share(tea, n),
                                           "by_ecosystem": dict(tea_eco.most_common()), "by_source": dict(tea_src.most_common())},
            "reports_not_mentioning_tea_xyz": {"reports": rest_n,
                                               "ecosystems": {k: {"reports": c, "share_pct": share(c, rest_n)} for k, c in rest_eco.most_common(5)},
                                               "two_or_more_sources": rest_multi, "two_or_more_pct": share(rest_multi, rest_n)},
            "reports_with_no_source_listed": no_origin,
            "credited_names_with_100_or_more_reports": {k: c for k, c in credit_count.most_common() if c >= 100},
            "of_reports_with_no_source_listed__credited_names_100_or_more": {k: c for k, c in no_origin_credit.most_common() if c >= 100},
        },
        "credits": {"distinct_finder_names": len(finders), "reports_with_a_credit": with_credit,
                    "reports_with_a_credit_pct": share(with_credit, n)},
    }
    text = json.dumps(out, indent=2, ensure_ascii=False)
    for h in a.hide:
        text = text.replace(h, "[removed]")
    print(text)
    if a.json:
        open(a.json, "w", encoding="utf-8").write(text + "\n")


if __name__ == "__main__":
    sys.exit(main())
