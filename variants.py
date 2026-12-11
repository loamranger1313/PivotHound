"""Handle-variant generator: turn names (from structured results) + email local part + digits into likely usernames."""
import re
import pivot as P

DEFAULT_CAP = 20
PATTERNS = [("{f}{l}", 1.0), ("{f}.{l}", .95), ("{f[0]}{l}", .92), ("{f}_{l}", .9), ("{l}{f}", .8), ("{l}.{f}", .7), ("{l}_{f}", .6), ("{f[0]}.{l}", .5)]
NAME_FIELDS = {"first_name", "last_name"}

def _tok(s): return re.sub(r"[^a-z]", "", s.lower())

def local_tokens(local):
    local = local.lower().split("+")[0]
    alpha = [t for t in re.findall(r"[a-z]{2,}", local)]
    digits = re.findall(r"\d+", local)
    return alpha, digits

def names_from_results(all_results, local, target_name=None, aliases=()):
    """-> list of (first, last, weight, origin). Structured sources only; title names must share a token with the local part / target."""
    alpha, _ = local_tokens(local) if local else ([], [])
    known = set(alpha) | ({_tok(t) for t in (target_name or "").split()} - {""}) | {_tok(t) for a in (aliases or ()) for t in a.split() if _tok(t)}
    names = {}
    def add(first, last, w, origin):
        f, l = _tok(first), _tok(last)
        if len(f) < 2 or len(l) < 2 or f == l: return
        k = (f, l)
        if k not in names or names[k][0] < w: names[k] = (w, origin)
    if target_name:
        parts = target_name.split()
        if len(parts) >= 2: add(parts[0], parts[-1], 1.0, "target name")
    for a in aliases or ():
        parts = a.split()
        if len(parts) >= 2: add(parts[0], parts[-1], .9, "alias")
    for res in all_results:
        for src, data in (res or {}).items():
            if src.startswith(P.SEARCH_PREFIXES) or src in P.FUZZY or (src in P.SKIP_SOURCES and src != "site_probe"): continue
            # explicit first/last pairs
            for blob in _dicts(data):
                f = blob.get("first_name") or blob.get("firstName") or blob.get("given_name"); l = blob.get("last_name") or blob.get("lastName") or blob.get("family_name")
                if isinstance(f, str) and isinstance(l, str) and f and l and f.lower() != "unknown": add(f, l, 1.0, src)
                for k in ("full_name", "displayName", "display_name", "real_name", "person_name"):
                    v = blob.get(k)
                    if isinstance(v, str) and P.good_name(v) and len(v.split()) >= 2: add(v.split()[0], v.split()[-1], .95, src)
                if src in ("github_user",) and isinstance(blob.get("name"), str) and P.good_name(blob["name"]) and len(blob["name"].split()) >= 2: add(blob["name"].split()[0], blob["name"].split()[-1], .9, src)
            # profile titles from the site probe: "Jane Doe (handle) - Profile", "Jane Doe | @handle"
            if src == "site_probe" and isinstance(data, dict):
                for x in data.get("confirmed_exists", []):
                    m = re.match(r"^([A-Z][\w'’-]+(?: [A-Z][\w'’-]+){1,2})\s*(?:\(|\||@|/| - )", x.get("title", ""))
                    if m:
                        ws = m.group(1).split()
                        if len({_tok(w) for w in ws} & known) >= min(2, len(known)): add(ws[0], ws[-1], .85, "profile title (" + x["site"] + ")")
    # unoriented pairs from the local part itself (doe.jane86 -> jane/doe or doe/jane)
    if len(alpha) == 2:
        add(alpha[0], alpha[1], .6, "local part"); add(alpha[1], alpha[0], .55, "local part")
    return [(f, l, w, o) for (f, l), (w, o) in sorted(names.items(), key=lambda kv: -kv[1][0])]

def _dicts(o, depth=0):
    if isinstance(o, dict):
        yield o
        for v in o.values():
            if depth < 4 and isinstance(v, (dict, list)): yield from _dicts(v, depth + 1)
    elif isinstance(o, list):
        for v in o[:50]: yield from _dicts(v, depth + 1)

def dob_digits(dob):
    """dob: {'y','m','d'} (any may be missing) -> digit strings people tack on to handles."""
    if not dob: return []
    y, m, d = dob.get('y', ''), dob.get('m', ''), dob.get('d', '')
    out = []
    if y: out += [(y[-2:], .95), (y, .88)]
    if m and d: out += [(m + d, .93), (d + m, .5)] + ([(m + d + y[-2:], .7)] if y else [])
    return out

def digits_from(local, seeds=(), extra_handles=(), dob=None):
    """Digit runs: from the local part first, then from known/seed handles and confirmed handles. Returns ordered [(digits, weight)]."""
    out = []
    def add(d, w):
        if d and d not in [x[0] for x in out] and len(d) <= 6: out.append((d, w))
    for d in re.findall(r"\d+", (local or "").split("+")[0]): add(d, 1.0)
    for d, w in dob_digits(dob): add(d, w)
    for h in list(seeds) + list(extra_handles):
        for d in re.findall(r"\d+", h): add(d, .9)
    return out

def generate(all_results, local="", target_name=None, seeds=(), cap=DEFAULT_CAP, exclude=(), aliases=(), dob=None):
    """-> list of dicts {handle, score, origin}. Highest score first, capped. `exclude` = handles already probed (compared case-insensitively)."""
    names = names_from_results(all_results, local, target_name, aliases)
    if any(w >= .85 for _, _, w, _ in names): names = [n for n in names if n[2] >= .85]   # oriented names from structured data beat the guessed local-part order
    extra = []
    for res in all_results:
        sp = (res or {}).get("site_probe") or {}
        extra += [x["url"].rstrip("/").split("/")[-1].lstrip("@") for x in sp.get("confirmed_exists", []) if x.get("url")] if isinstance(sp, dict) else []
    digs = digits_from(local, seeds, extra, dob)
    per_pair = []
    for f, l, w, origin in names:
        cands = {}
        for pat, pw in PATTERNS:
            base = pat.format(f=f, l=l)
            for suffix, dw in [("", .6)] + digs:
                h = base + suffix
                if len(h) < 7 or len(h) > 30: continue   # very short handles collide with strangers on every site
                sc = round(w * pw * dw, 3)
                if h not in cands or cands[h]["score"] < sc:
                    label = origin if origin in ("alias", "target name") else f"{f} {l} ({origin})"
                    cands[h] = {"handle": h, "score": sc, "origin": f"{label}, pattern {pat}" + (" + digits" if suffix else "")}
        per_pair.append(sorted(cands.values(), key=lambda c: -c["score"]))
    # round-robin across name pairs so aliases/maiden names get a fair share of the cap instead of being crowded out by the primary name
    merged, seen_h, i = [], set(), 0
    while any(i < len(p) for p in per_pair) and len(merged) < max(cap, 0) * 3:
        for p in per_pair:
            if i < len(p) and p[i]["handle"] not in seen_h: merged.append(p[i]); seen_h.add(p[i]["handle"])
        i += 1
    cands = {c["handle"]: c for c in merged}
    ex = {e.lower() for e in exclude} | {re.sub(r"[._-]", "", e.lower()) for e in exclude}
    out = [c for c in merged if c["handle"].lower() not in ex]
    return out[:cap]


def name_pairs(all_results, local="", target_name=None, aliases=()):
    ns = names_from_results(all_results, local, target_name, aliases)
    return [(f, l) for f, l, w, _ in ns if w >= .85] or [(f, l) for f, l, w, _ in ns]

def title_matches_name(title, pairs):
    t = re.sub(r"[^a-z ]", "", (title or "").lower())
    return any(f in t and l in t for f, l in pairs)
