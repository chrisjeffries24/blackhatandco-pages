#!/usr/bin/env python3
"""Count how many of CISA's Akira ATT&CK techniques other vendors confirm first-hand.

Reads the CSVs in ../data and writes ../results/corroboration.csv and ../results/summary.json.
Standard library only. Rules are in PREREGISTRATION.md.
"""
import csv, json, pathlib, collections

ROOT = pathlib.Path(__file__).resolve().parent.parent
DATA, OUT = ROOT / "data", ROOT / "results"
OUT.mkdir(exist_ok=True)


def rows(name):
    with open(DATA / name, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def parent(tid):
    return tid.split(".")[0]


orig = rows("cisa_2024-04_techniques.csv")
rev = rows("cisa_2025-11_techniques.csv")
mitre = rows("mitre_s1129_techniques.csv")
claims = rows("claims.csv")
sources = {r["id"]: r for r in rows("sources.csv")}
vendors = [s for s, r in sources.items() if r["role"] == "vendor"]
overlap = {s for s in vendors if sources[s]["possible_cisa_overlap"] == "yes"}
strict_vendors = [s for s in vendors if s not in overlap]

# ---- Q1: size and growth of the advisory
def by_tactic(rs):
    d = collections.Counter(r["tactic"] for r in rs)
    return dict(d)

orig_parents = {parent(r["technique_id"]) for r in orig}
rev_parents = {parent(r["technique_id"]) for r in rev}
name_of, tactics_of = {}, collections.defaultdict(set)
for r in rev + orig:
    p = parent(r["technique_id"])
    tactics_of[p].add(r["tactic"])
    nm = r["name_as_printed"].split(":")[0]
    if "." not in r["technique_id"] or p not in name_of:
        name_of[p] = nm
q1 = {
    "rows_2024": len(orig), "rows_2025": len(rev),
    "parents_2024": len(orig_parents), "parents_2025": len(rev_parents),
    "rows_by_tactic_2024": by_tactic(orig), "rows_by_tactic_2025": by_tactic(rev),
    "parents_in_2024_not_in_2025": sorted(orig_parents - rev_parents),
    "parents_added_2025": sorted(rev_parents - orig_parents),
}

# ---- evidence per (source, parent technique): best class wins (F > G > R > N)
rank = {"F": 4, "G": 3, "R": 2, "N": 1}
best = {}
for c in claims:
    k = (c["source"], c["technique_parent"])
    if k not in best or rank[c["class"]] > rank[best[k]]:
        best[k] = c["class"]
ev = collections.defaultdict(lambda: collections.defaultdict(set))
for (s, t), cl in best.items():
    ev[t][cl].add(s)


def bucket(t, allowed):
    f = len(ev[t]["F"] & set(allowed))
    if f >= 2:
        return "two_or_more_first_hand"
    if f == 1:
        return "one_first_hand"
    if any(ev[t][x] & set(allowed) for x in "GRN"):
        return "mentioned_not_first_hand"
    return "no_vendor_mention"


order = ["two_or_more_first_hand", "one_first_hand", "mentioned_not_first_hand", "no_vendor_mention"]
table = []
for t in sorted(rev_parents):
    table.append({
        "technique": t, "name": name_of[t], "tactics": "; ".join(sorted(tactics_of[t])),
        "in_2024_edition": "yes" if t in orig_parents else "added 2025",
        "first_hand": " ".join(sorted(ev[t]["F"])), "general": " ".join(sorted(ev[t]["G"])),
        "relayed": " ".join(sorted(ev[t]["R"])), "unconfirmed": " ".join(sorted(ev[t]["N"])),
        "bucket_all_vendors": bucket(t, vendors), "bucket_strict": bucket(t, strict_vendors),
    })
with open(OUT / "corroboration.csv", "w", newline="", encoding="utf-8") as f:
    cw = csv.DictWriter(f, fieldnames=list(table[0].keys())); cw.writeheader(); cw.writerows(table)


def tally(rs, key):
    d = collections.Counter(r[key] for r in rs)
    return {b: d.get(b, 0) for b in order}

q2 = {"all_vendors": tally(table, "bucket_all_vendors"), "strict_vendors": tally(table, "bucket_strict"),
      "strict_vendor_ids": strict_vendors, "all_vendor_ids": vendors,
      "strict_two_or_more": [r["technique"] for r in table if r["bucket_strict"] == order[0]],
      "all_two_or_more": [r["technique"] for r in table if r["bucket_all_vendors"] == order[0]],
      "no_vendor_mention": [r["technique"] for r in table if r["bucket_all_vendors"] == order[3]]}

# ---- Q3: 2024 rows against rows added in 2025
q3 = {}
for label, sub in (("in_2024_edition", [r for r in table if r["in_2024_edition"] == "yes"]),
                   ("added_2025", [r for r in table if r["in_2024_edition"] != "yes"])):
    q3[label] = {"parents": len(sub), **tally(sub, "bucket_all_vendors"),
                 "with_any_first_hand": sum(1 for r in sub if r["first_hand"])}

# ---- Q4: techniques vendors describe that CISA's table lacks
extra = sorted(t for t in ev if t not in rev_parents)
q4 = {"vendor_techniques_not_in_cisa_2025": [
    {"technique": t, "first_hand": sorted(ev[t]["F"]), "general": sorted(ev[t]["G"]), "relayed": sorted(ev[t]["R"])} for t in extra]}

# ---- Q5: MITRE page against CISA
mit_ids = [r["technique_id"] for r in mitre]
mit_p = {parent(i) for i in mit_ids}
q5 = {"mitre_rows": len(mitre), "mitre_parents": len(mit_p),
      "also_in_cisa_2025_parents": sorted(mit_p & rev_parents),
      "mitre_only": sorted(mit_p - rev_parents),
      "mitre_only_with_vendor_first_hand": sorted(t for t in mit_p - rev_parents if ev[t]["F"])}

# ---- Q6: where the first-hand evidence comes from
per_vendor = {}
for s in vendors:
    covered = sorted(t for t in rev_parents if s in ev[t]["F"])
    per_vendor[s] = {"publisher": sources[s]["publisher"], "cisa_parents_confirmed_first_hand": len(covered), "techniques": covered}
sonic = [s for s in vendors if "SonicWall" in sources[s]["title"] or s in ("S05", "S06")]
q6 = {"per_vendor": per_vendor, "sonicwall_campaign_vendors": sonic,
      "claims_total": len(claims), "claims_by_class": dict(collections.Counter(c["class"] for c in claims))}

# sensitivity: drop one vendor at a time and recount the two-or-more bucket
q6["leave_one_vendor_out_two_or_more"] = {
    s: sum(1 for t in rev_parents if bucket(t, [v for v in vendors if v != s]) == order[0]) for s in vendors}

summary = {"Q1": q1, "Q2": q2, "Q3": q3, "Q4": q4, "Q5": q5, "Q6": q6}
(OUT / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
print(json.dumps({"Q1": {k: v for k, v in q1.items() if not k.startswith("rows_by")}, "Q2": q2, "Q3": q3,
                  "Q4": [x["technique"] for x in q4["vendor_techniques_not_in_cisa_2025"]], "Q5": q5,
                  "Q6": {s: v["cisa_parents_confirmed_first_hand"] for s, v in per_vendor.items()}}, indent=1))
