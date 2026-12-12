#!/usr/bin/env python3
"""lure_trace.py - take apart ONE suspicious e-mail without opening anything in it.

Input : a saved message (.eml, or the text from Gmail's "Show original").
Output: a plain report and, with --json, a machine-readable summary.

It reads headers and decodes the body as text. It NEVER fetches a link, an image or
any address that appears in the message. With --dns it asks a public DNS-over-HTTPS
resolver (cloudflare-dns.com) about the sender's domain and the sending addresses,
and nothing else. Python 3.9+, standard library only.

  python lure_trace.py message.eml
  python lure_trace.py message.eml --dns --hide yourname --json report.json

--hide WORD replaces WORD (your user name, say) with [removed] in everything it prints.
"""
import argparse, base64, binascii, collections, email, json, re, secrets, sys, urllib.parse, urllib.request

DOH = "https://cloudflare-dns.com/dns-query"


def doh(name, rtype):
    req = urllib.request.Request(f"{DOH}?name={urllib.parse.quote(name)}&type={rtype}",
                                 headers={"accept": "application/dns-json", "user-agent": "lure-trace/1.0 (reads one e-mail; DNS only)"})
    for _ in range(3):
        try:
            d = json.load(urllib.request.urlopen(req, timeout=15))
            return d.get("Status"), [a["data"] for a in d.get("Answer", [])]
        except Exception as e:  # network trouble: retry, then report it
            err = str(e)
    return None, [f"ERR {err}"]


def txt_join(parts):
    """A TXT answer can arrive as several quoted chunks; glue them back together."""
    return ["".join(re.findall(r'"([^"]*)"', p)) or p for p in parts]


def load(path):
    # Decode as UTF-8 first so 8-bit display names (like an (R) sign) survive intact.
    raw = open(path, "rb").read()
    try:
        return email.message_from_string(raw.decode("utf-8"))
    except UnicodeDecodeError:
        return email.message_from_bytes(raw)


def hv(msg, name):
    """One header as plain text (non-ASCII headers come back as Header objects)."""
    v = msg.get(name)
    return None if v is None else str(v)


def part_text(part):
    """Decode a part to text. Real mail lies about its encoding, so also try base64 by shape."""
    raw = part.get_payload(decode=False)
    if isinstance(raw, list):
        return ""
    cte = (part.get("Content-Transfer-Encoding") or "").lower()
    body = raw if isinstance(raw, str) else str(raw)
    squashed = re.sub(r"\s+", "", body)
    looks_b64 = len(squashed) > 40 and re.fullmatch(r"[A-Za-z0-9+/=]+", squashed) is not None
    if "base64" in cte or looks_b64:
        try:
            return base64.b64decode(squashed + "=" * (-len(squashed) % 4)).decode("utf-8", "replace")
        except (binascii.Error, ValueError):
            pass
    if "quoted-printable" in cte:
        import quopri
        return quopri.decodestring(body.encode("latin-1", "replace")).decode("utf-8", "replace")
    return body


def parts_of(msg):
    out = {"text/plain": [], "text/html": []}
    for p in msg.walk():
        ct = p.get_content_type()
        if ct in out:
            out[ct].append(part_text(p))
    return out


def auth_results(msg):
    blob = " ".join(msg.get_all("Authentication-Results") or [])
    res = {}
    for k in ("spf", "dkim", "dmarc"):
        m = re.search(rf"\b{k}=(\w+)", blob)
        res[k] = m.group(1) if m else None
    m = re.search(r"client-ip=([0-9a-fA-F:.]+)", " ".join(msg.get_all("Received-SPF") or []))
    res["client_ip"] = m.group(1) if m else None
    return res


def domain_of(addr):
    m = re.search(r"@([A-Za-z0-9.-]+)", addr or "")
    return m.group(1).lower() if m else None


def links(html):
    found = []
    for m in re.finditer(r'href\s*=\s*"([^"]+)"', html, re.I):
        u = urllib.parse.urlsplit(m.group(1).replace("&amp;", "&"))
        found.append({"host": u.hostname, "path": u.path, "fragment": u.fragment})
    return found


def numbers(s):
    return re.findall(r"\d{3,}", str(s or ""))


def trace(msg):
    p = parts_of(msg)
    html = "\n".join(p["text/html"])
    lk = links(html)
    rcpt_local = (hv(msg, "To") or "").split("@")[0].strip("<> ")
    where = collections.defaultdict(set)
    for name, val in (("subject", hv(msg, "Subject")), ("return-path", hv(msg, "Return-Path")),
                      ("message-id", hv(msg, "Message-ID")), ("plain-text part", "\n".join(p["text/plain"]))):
        for n in numbers(val):
            where[n].add(name)
    for i, l in enumerate(lk, 1):
        for n in numbers(l["fragment"]):
            where[n].add(f"link {i}")
    shared = {n: sorted(w) for n, w in where.items() if len(w) > 1}
    rcv = msg.get_all("Received") or []
    hdr_from = hv(msg, "From") or ""
    ct = msg.get_content_type()
    return {
        "from_display_and_address": hdr_from,
        "from_domain": domain_of(hdr_from),
        "return_path": hv(msg, "Return-Path"),
        "envelope_domain": domain_of(hv(msg, "Return-Path")),
        "message_id": hv(msg, "Message-ID"),
        "date_header": hv(msg, "Date"),
        "top_level_content_type": ct,
        "looks_like_bounce_structure": ct == "multipart/report",
        "auth": auth_results(msg),
        "received_hops": len(rcv),
        "dkim_signatures": [re.search(r"a=([\w-]+)", s).group(1) for s in (msg.get_all("DKIM-Signature") or []) if re.search(r"a=([\w-]+)", s)],
        "has_domainkey_signature": bool(hv(msg, "DomainKey-Signature")),
        "link_count": len(lk),
        "link_hosts": dict(collections.Counter(l["host"] for l in lk)),
        "link_pages": dict(collections.Counter((l["host"] or "") + (l["path"] or "") for l in lk)),
        "html_image_tags": len(re.findall(r"<img\b", html, re.I)),
        "html_wrapped_in_one_link": bool(re.search(r"<body[^>]*>\s*<a\b", html, re.I) and re.search(r"</a>\s*</body>", html, re.I)),
        "numbers_seen_in_more_than_one_place": shared,
        "recipient_name_in_plain_text": bool(rcpt_local and any(rcpt_local.lower() in t.lower() for t in p["text/plain"])),
        "recipient_name_in_subject": bool(rcpt_local and rcpt_local.lower() in (hv(msg, "Subject") or "").lower()),
    }


def network_of(ips):
    """Who announces each address? Team Cymru's DNS service, asked through DoH."""
    rows = []
    for ip in ips:
        rev = ".".join(reversed(ip.split(".")))
        _, a = doh(f"{rev}.origin.asn.cymru.com", "TXT")
        f = [x.strip() for x in txt_join(a)[0].split("|")] if a and not a[0].startswith("ERR") else []
        asn = f[0].split()[0] if f else "?"
        name = ""
        if asn != "?":
            _, n = doh(f"AS{asn}.asn.cymru.com", "TXT")
            name = txt_join(n)[0].split("|")[-1].strip() if n and not n[0].startswith("ERR") else ""
        rows.append((ip, asn, name))
    return rows


def dns_checks(domain_from, domain_env, client_ip):
    out = {}
    base = domain_env or domain_from
    _, ns = doh(base, "NS")
    out["domain"] = base
    out["name_servers"] = ns
    _, a = doh(base, "A")
    _, mx = doh(base, "MX")
    out["apex_has_address"] = bool(a)
    out["apex_has_mx"] = bool(mx)
    _, t = doh(domain_from, "TXT")
    t = txt_join(t)
    spf = next((x for x in t if x.lower().startswith("v=spf1")), "")
    ips = re.findall(r"ip4:([0-9.]+)", spf)
    out["spf_ip4_count"] = len(ips)
    out["spf_ends_with"] = spf.split()[-1] if spf else None
    out["sending_ip_listed_in_spf"] = client_ip in ips if client_ip else None
    out["spf_networks"] = collections.Counter(f"AS{a} {n}" for _, a, n in network_of(ips)).most_common() if ips else []
    keys = [x for x in t if "v=dkim1" in x.lower()]
    if keys:
        p = re.search(r"p=([A-Za-z0-9+/=]+)", keys[0])
        if p:
            der_len = len(base64.b64decode(p.group(1) + "=" * (-len(p.group(1)) % 4)))
            out["dkim_key_der_bytes"] = der_len  # about 162 for a 1024-bit RSA key, about 294 for 2048
    # Wildcard test: invent a label nobody has set up. If it still answers with the same
    # text, the domain is answering for every possible subdomain.
    probe = "zz" + secrets.token_hex(5) + "." + base
    _, w = doh(probe, "TXT")
    out["random_subdomain_answers"] = bool(w) and txt_join(w) == t
    _, d = doh("_dmarc." + base, "TXT")
    out["dmarc_record_at_dmarc_label"] = next((x for x in txt_join(d) if x.lower().startswith("v=dmarc1")), None)
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("message")
    ap.add_argument("--dns", action="store_true", help="ask a public resolver about the sender's domain and sending addresses")
    ap.add_argument("--json", help="also write the summary to this file")
    ap.add_argument("--hide", action="append", default=[], help="word to blank out of the output (repeatable)")
    a = ap.parse_args()
    msg = load(a.message)
    rep = {"message": trace(msg)}
    if a.dns:
        m = rep["message"]
        rep["dns"] = dns_checks(m["from_domain"], m["envelope_domain"], m["auth"]["client_ip"])
    text = json.dumps(rep, indent=2, ensure_ascii=False, default=list)
    for w in a.hide:
        text = re.sub(re.escape(w), "[removed]", text, flags=re.I)
    print(text)
    if a.json:
        open(a.json, "w", encoding="utf-8").write(text + "\n")


if __name__ == "__main__":
    sys.exit(main())
