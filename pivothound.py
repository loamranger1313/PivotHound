#!/usr/bin/env python3
"""PivotHound - thorough, multi-source OSINT lookups with automatic pivoting.

Usage:  python3 pivothound.py <type> <value> [options]
Types:  phone | email | ip | domain | username | name | latlon | address | image | social_profile_url
  social_profile_url: a profile link (alias: url). Example: url https://github.com/someone
  image mode: `--image <path-or-url>` (same as `image <path-or-url>`): metadata, hashes, OCR, QR, reverse search, optional cloud labelers; never identifies people by face
Options:
  --image-url URL  public URL of a LOCAL --image file, used for reverse-image engines (they fetch the picture themselves)
  --no-reverse / --no-cloud   skip reverse-image engines / skip cloud labelers (nothing leaves the machine except lookups of public data)
  --pivot N        follow new identifiers found in results for N hops (default 1, max 3; 0 = target only)
  --pivot-cap K    max pivot lookups per hop (default 10)
  --pivot-min-conf N  only pivot on identifiers with confidence >= N (default 60; see 'Not pivoted' in the report)
  --pivot-full     let pivot lookups use quota-scarce sources too (SerpApi, numverify, Abstract, PDL, ...)
  --loc PLACE      location for `name` lookups (repeat the flag or use ';' for several; states filter records, cities raise confidence)
  --alias NAME     alias / maiden name (repeatable); --dob DATE  date of birth: both only score records and seed handle variants, never printed
  --no-variants / --variant-cap N / --variant-seeds a,b   generated handle variants for email+name lookups (default cap 20)
  --addr ADDRESS   known street address: scoring only (strong confirmation when a record shows it), never printed
  --socrata-q TERMS / --socrata-dataset domain/id [--socrata-where SOQL]   optional Socrata discovery / dataset query
  --company        extra context for `name` lookups (PDL)
  --no-extra-tools / --tool-timeout SECS / --us-args "FLAGS" / --maigret-top N / --maigret-full / --nsfw / --loud   optional tools: sherlock, maigret, user-scanner, holehe (requirements-extra.txt)
  --no-graph       skip graph.html / graph.graphml / graph.json (entity connection map written to every report folder)
  --only a,b / --skip a,b   run / skip sources by name prefix
  --list-sources   print every registered source with its type, keys and key status, then exit
  --print          print summary.md at the end
Keys: ./keys.env or ~/.config/pivothound/keys.env or exported env vars (see keys.env.example). Runs fine with no keys.
Sources: sources.d/*.py (see osintlib.py docstring to add one).
Reports: ./reports/<type>_<value>_<timestamp>/  (summary.md, raw/*.json, pivots/...). Change with --out DIR.
"""
import argparse, concurrent.futures as cf, datetime, glob, importlib.util, json, os, re, sys, threading, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import osintlib as L
from osintlib import SOURCES, Ctx, SourceError, QUOTA_WORDS, scrub, KEYS, summarize
import pivot as P
import variants as V
import imagemode as IM
import graphmap as GM

VERSION = "1.1.0"

REPORT_ROOT = None   # set in main()
TYPES = ["phone", "email", "ip", "domain", "username", "name", "latlon", "address", "image", "social_profile_url"]
TYPE_ALIASES = {"url": "social_profile_url"}   # short name for the same target; reports always use the canonical type
# sources that burn tight monthly/daily free quotas: skipped on pivot lookups unless --pivot-full
SCARCE_PREFIXES = ("breachdirectory", "tavily", "serpapi", "numverify", "abstract_", "pdl_", "mailboxvalidator", "hunter_", "wpscan", "whoisxml", "leaklookup", "builtwith", "hostio", "dnsdumpster",
                   "bevigil", "networksdb", "ipqualityscore", "hybridanalysis", "criminalip", "securitytrails", "virustotal", "censys", "intelx", "wigle", "nameapi")

def load_sources():
    d = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sources.d")
    for f in sorted(glob.glob(os.path.join(d, "*.py"))):
        spec = importlib.util.spec_from_file_location("src_" + os.path.basename(f)[:-3], f)
        m = importlib.util.module_from_spec(spec)
        try: spec.loader.exec_module(m)
        except Exception as e: print(f"!! failed to load {f}: {type(e).__name__}: {e}", file=sys.stderr)

# ---- per-run call accounting + circuit breaker (stop hammering a source that said quota)
STATS, LOCK, TRIPPED = {}, threading.Lock(), {}
def stat(name, status):
    with LOCK:
        s = STATS.setdefault(name, {"calls": 0, "ok": 0, "no_data": 0, "error": 0, "quota": 0, "skipped": 0, "nokey": 0})
        s[status if status in s else "error"] += 1
        if status in ("ok", "no_data", "error", "quota"): s["calls"] += 1

def api_level_error(name, d):
    """Some APIs return HTTP 200 with an error body."""
    if not isinstance(d, dict): return None
    if name.startswith("leakcheck") and d.get("success") is False and str(d.get("error", "")).lower() == "not found": return None
    if d.get("success") is False and d.get("error"):
        e = d["error"]; return f"{e.get('code')}: {e.get('info') or e.get('type')}" if isinstance(e, dict) else str(e)
    if name.startswith("proxycheck") and d.get("status") in ("error", "denied"): return d.get("message")
    if name.startswith("opencage") and isinstance(d.get("status"), dict) and d["status"].get("code", 200) != 200: return str(d["status"])
    if name.startswith("serpapi") and d.get("error") and "hasn't returned any results" not in str(d["error"]): return str(d["error"])
    msg = d.get("message")
    if isinstance(msg, str) and "LIMIT REACHED" in msg.upper(): return msg
    if name.startswith("leakcheck") and d.get("success") is False and str(d.get("error", "")).lower() == "not found": return None
    if name.startswith(("mailboxvalidator", "emailrep")) and (d.get("error") or d.get("status") == "fail"): return str(d.get("error") or d.get("reason"))
    return None

PERMANENT = ("credit_limit_reached", "request limit reached", "insufficient credits", "requires membership", "not_allowed_by_plan", "not authorized", "invalid api key",
             "upgrade your plan", "out of credits", "no credits", "access restricted", "quota", "rate_limited")
def exec_src(src, ctx):
    name, t0 = src["name"], time.time()
    def done(status, detail="", data=None):
        stat(name, status)
        return name, data if status in ("ok", "no_data", "skipped") else None, {"status": status, "detail": scrub(str(detail))[:300], "secs": round(time.time() - t0, 1)}
    miss = [k for k in src["keys"] if not KEYS.get(k)]
    if miss: return done("nokey", "missing key " + ",".join(miss))
    if name in TRIPPED: return done("skipped", f"skipped: quota already hit earlier this run ({TRIPPED[name][:60]})")
    try:
        d = src["fn"](ctx)
        err = api_level_error(name, d)
        if err:
            st = "quota" if any(w in err.lower() for w in QUOTA_WORDS) or "limit reached" in err.lower() else "error"
            if st == "quota" or any(p in err.lower() for p in PERMANENT): TRIPPED[name] = err
            return done(st, err, d)
        if isinstance(d, dict) and d.get("skipped"): return done("skipped", d.get("reason", ""), d)
        return done("no_data" if isinstance(d, dict) and d.get("_not_found") else "ok", "", d)
    except SourceError as e:
        msg = str(e).lower()
        if e.status == "quota" or any(p in msg for p in PERMANENT): TRIPPED[name] = str(e)   # out of credits / plan-blocked / bad auth: stop calling it this run
        if e.status == "error" and ("not found" in msg and "leakcheck" in name): return done("no_data", "not found")
        return done(e.status, e)
    except Exception as e:
        return done("error", f"{type(e).__name__}: {e}")

def sanitize(v): return re.sub(r"[^A-Za-z0-9._@+-]+", "_", v).strip("_. ")[:60] or "x"   # safe on Windows too (no : * ? " < > | or trailing dot)

def lookup(typ, val, outdir, opts, lite=False):
    """Run every registered source for one target. Returns (results, meta)."""
    rawdir = os.path.join(outdir, "raw"); os.makedirs(rawdir, exist_ok=True)
    ctx = Ctx(typ, val, opts)
    srcs = [s for s in SOURCES if typ in s["types"]]
    if opts.get("only"): srcs = [s for s in srcs if any(s["name"].startswith(o) for o in opts["only"])]
    if opts.get("skip"): srcs = [s for s in srcs if not any(s["name"].startswith(o) for o in opts["skip"])]
    results, meta = {}, {}
    def collect(futs):
        for f in cf.as_completed(futs):
            name, d, m = f.result(); meta[name] = m
            if d is not None: results[name] = d; ctx.results[name] = d
            blob = d if d is not None else {"status": m["status"], "detail": m.get("detail")}
            if m["status"] != "nokey":
                open(os.path.join(rawdir, f"{sanitize(name)}.json"), "w", encoding="utf-8").write(scrub(json.dumps(blob, indent=2, default=str)))
            if not opts.get("quiet") and m["status"] != "nokey":
                print(f"    [{m['status']:7}] {name}" + (f" - {m['detail'][:80]}" if m.get("detail") and m["status"] != "ok" else ""), file=sys.stderr)
    with cf.ThreadPoolExecutor(10) as ex:
        for phase in (1, 2):
            batch = []
            for s in srcs:
                if s["phase"] != phase: continue
                if lite and s["name"].startswith(SCARCE_PREFIXES):
                    meta[s["name"]] = {"status": "skipped", "detail": "scarce-quota source skipped on pivots (use --pivot-full)", "secs": 0}; stat(s["name"], "skipped"); continue
                batch.append(ex.submit(exec_src, s, ctx))
            collect(batch)
    return results, meta

def status_table(meta):
    rows = ["| Source | Status | Notes |", "|---|---|---|"]
    for n, m in meta.items(): rows.append(f"| {n} | {m['status']} | {m.get('detail','').replace('|','/')[:110]} |")
    return "\n".join(rows)

REDACTIONS = []   # [(label, compiled regex, replacement)] filled in main() from --addr / --alias / --dob; applied to summaries only (raw JSON stays unredacted)
REDACT_COUNT = {}
def redact(text):
    for label, rx, rep in REDACTIONS:
        text, n = rx.subn(rep, text)
        if n: REDACT_COUNT[label] = REDACT_COUNT.get(label, 0) + n
    return text

def redact_quiet(text):
    for _label, rx, rep in REDACTIONS: text = rx.sub(rep, text)
    return text

def build_redactions(addr, aliases, dob, target=""):
    REDACTIONS.clear()
    if addr:
        w = [x for x in re.sub(r"[^A-Za-z0-9 ]", " ", addr.split(",")[0]).split() if x]
        SUF = {"st", "street", "ave", "avenue", "rd", "road", "dr", "drive", "ln", "lane", "cir", "circle", "ct", "court", "blvd", "boulevard", "way", "pl", "place", "trl", "trail"}
        if w and w[-1].lower() in SUF: w = w[:-1]
        if len(w) >= 3 and w[0].isdigit():
            suf = r"(?:[\s.]+(?:st|street|ave|avenue|rd|road|dr|drive|ln|lane|cir|circle|ct|court|blvd|boulevard|way|pl|place|trl|trail)\b\.?)?"
            REDACTIONS.append(("address", re.compile(r"\b" + r"[\s.,]+".join(re.escape(x) for x in w) + r"\b" + suf, re.I), "[address redacted]"))
    for a_ in aliases or []:
        ws = a_.split()
        if len(ws) >= 2 and a_.lower() not in (target or "").lower() and (target or "").lower() not in a_.lower(): REDACTIONS.append(("alias", re.compile(r"\b" + r"\s+".join(re.escape(x) for x in ws) + r"\b", re.I), "[alias]"))
    if dob and dob.get("y") and dob.get("m") and dob.get("d"):
        y, m, d = dob["y"], dob["m"], dob["d"]; mi, di = str(int(m)), str(int(d))
        import calendar
        mn, ma = calendar.month_name[int(m)], calendar.month_abbr[int(m)]
        for pat in (f"{y}-{m}-{d}", f"{m}/{d}/{y}", f"{mi}/{di}/{y}", f"{m}-{d}-{y}", f"{mn}\\s+{di},?\\s+{y}", f"{ma}\\.?\\s+{di},?\\s+{y}", f"{di}\\s+{mn}\\s+{y}", f"{d}\\s+{mn}\\s+{y}"):
            REDACTIONS.append(("dob", re.compile(pat if "\\s" in pat else re.escape(pat), re.I), "[DOB]"))

def write_summary(path, typ, val, results, meta, extra_head=(), extra_tail=()):
    ran = {n: m for n, m in meta.items() if m["status"] != "nokey"}
    ok = [n for n, m in ran.items() if m["status"] in ("ok", "no_data")]
    nokey = [n for n, m in meta.items() if m["status"] == "nokey"]
    L_ = [f"# OSINT report: {typ} `{val}`", f"_Generated {datetime.datetime.now().astimezone().strftime('%Y-%m-%d %H:%M %Z')}_", "",
          f"**Sources answered:** {len(ok)}/{len(ran)} attempted." + (f" {len(nokey)} more are wired but have no key yet ({', '.join(sorted(nokey))[:300]})." if nokey else ""), ""]
    L_ += list(extra_head)
    L_ += ["## Source status", "", status_table(ran), ""]
    if nokey: L_ += ["## Skipped (no key)", "", *[f"- {n} — needs {meta[n]['detail'].replace('missing key ', '')}" for n in sorted(nokey)], ""]
    rec = [n for n in ran if n.startswith("rec_") and n in results and ran[n]["status"] in ("ok", "no_data")]
    if rec:
        L_ += ["## Records", "", "_Public-record matches are matched on name (and state/city when given), not on identity: other people with the same name will appear. Verify before treating any row as the target._", ""]
        for n in rec: L_ += [f"### {n}", summarize(n, results[n]), ""]
    for n in ran:
        if n.startswith("rec_"): continue
        if n in results and ran[n]["status"] in ("ok", "no_data"): L_ += [f"## {n}", summarize(n, results[n]), ""]
    bad = [n for n, m in ran.items() if m["status"] in ("error", "quota")]
    if bad: L_ += ["## Failed / unavailable sources", *[f"- **{n}** ({ran[n]['status']}): {ran[n].get('detail','')}" for n in bad], ""]
    L_ += list(extra_tail)
    if REDACTIONS and REDACT_COUNT.get("_noted") is None: pass
    txt = redact("\n".join(L_))
    if REDACTIONS and REDACT_COUNT: txt += "\n\n_Redacted in this summary (supplied context is used for scoring only): " + ", ".join(f"{k} x{v}" for k, v in REDACT_COUNT.items()) + ". Raw JSON files are not redacted._\n"
    open(path, "w", encoding="utf-8").write(scrub(txt))

def run(typ, val, opts, pivot_depth, cap, full, min_conf=P.MIN_CONF_DEFAULT):
    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    outdir = os.path.join(REPORT_ROOT, f"{typ}_{sanitize(val)}_{ts}"); os.makedirs(outdir, exist_ok=True)
    print(f"[hop 0] {typ}: {val}", file=sys.stderr)
    if typ == "image":
        try: opts = dict(opts, img=IM.prepare(val, outdir, opts.get("image_url")))
        except IM.ImageError as e:
            try: os.rmdir(outdir)
            except OSError: pass
            sys.exit(f"image error: {e}")
        pivot_depth = 0
    results, meta = lookup(typ, val, outdir, opts)
    geo_sub = geo_line = None
    if typ == "image":
        g = ((results.get("img_exif") or {}).get("highlights") or {}).get("gps")
        if g:
            ll = f"{g['lat']},{g['lon']}"; geo_sub = os.path.join(outdir, "pivots", "gps_latlon"); os.makedirs(geo_sub, exist_ok=True)
            print(f"[image] embedded GPS found: running latlon sources on {ll}", file=sys.stderr)
            r2, m2 = lookup("latlon", ll, geo_sub, dict(opts, quiet=True, only=None, skip=None, img=None))
            write_summary(os.path.join(geo_sub, "summary.md"), "latlon", ll, r2, m2, extra_head=["_Pivot from the image's embedded GPS coordinates._", ""])
            oc = ((r2.get("opencage") or {}).get("results") or [{}])[0].get("formatted"); nm = (r2.get("nominatim_reverse") or {}).get("display_name")
            geo_line = oc or nm
    root = {"id": 0, "type": typ, "value": val, "parent": None, "via": "target", "hop": 0, "dir": outdir, "ok": sum(1 for m in meta.values() if m["status"] in ("ok", "no_data")),
            "tried": sum(1 for m in meta.values() if m["status"] != "nokey"), "found": 0}
    nodes = [root]
    seen = {(typ, P.ckey(typ, val))}
    if typ == "email": seen.add(("domain", P.reg_domain(val.split("@", 1)[-1])))
    frontier = [(root, results)]
    dropped_all = []; all_res = [results]
    for hop in range(1, pivot_depth + 1):
        cands = {}
        for node, res in frontier:
            for k, e in P.extract(res, exclude=seen, ptype=node["type"], needles=P.needles_for(node["type"], node["value"]), target=node["value"] if node["type"] == "email" else None).items():
                c = cands.get(k)
                if c is None or e["conf"] > c["conf"]:
                    keep_src = (c["sources"] if c else set()) | e["sources"]
                    c = dict(e, parent=node, sources=keep_src); cands[k] = c
                else: c["sources"] |= e["sources"]
        picked, dropped = P.rank(cands, cap, min_conf=min_conf)
        for t, e in dropped: dropped_all.append((hop, t, e, cands[(t, P.ckey(t, e["val"]))]["parent"]))
        print(f"[hop {hop}] {len(cands)} candidate identifiers; {len(picked)} pivoted (confidence >= {min_conf}, cap {cap}); {len(dropped)} not pivoted", file=sys.stderr)
        nxt = []
        for t, v, e in picked:
            seen.add((t, P.ckey(t, v)))
            if t == "email": seen.add(("domain", P.reg_domain(v.split("@", 1)[1])))
            parent = cands[(t, P.ckey(t, v))]["parent"]
            nid = len(nodes); sub = os.path.join(outdir, "pivots", f"hop{hop}_{nid}_{t}_{sanitize(v)}")
            os.makedirs(sub, exist_ok=True)
            print(f"[hop {hop}] pivot {t}: {v}  (conf {e['conf']}; {e['why'][:50]})", file=sys.stderr)
            r2, m2 = lookup(t, v, sub, dict(opts, quiet=True, only=None, skip=None, aliases=None, dob=None, addr=None, loc=None, locs=None, socrata_q=None, socrata_dataset=None), lite=not full)
            via = f"{e['via'][0][0]} → `{e['via'][0][1][:60]}`" if e["via"] else "?"
            n = {"id": nid, "type": t, "value": v, "parent": parent["id"], "via": via, "hop": hop, "dir": sub, "corroborated_by": sorted(e["sources"]), "conf": e["conf"], "why": e["why"],
                 "ok": sum(1 for m in m2.values() if m["status"] in ("ok", "no_data")), "tried": sum(1 for m in m2.values() if m["status"] not in ("nokey", "skipped")), "found": 0}
            nodes.append(n); nxt.append((n, r2)); all_res.append(r2)
            write_summary(os.path.join(sub, "summary.md"), t, v, r2, m2, extra_head=[f"_Pivot hop {hop} from {parent['type']} `{parent['value']}` via {via} (confidence {e['conf']}: {e['why']})_", ""])
        frontier = nxt
        if not nxt: break
    # ---- generated handle variants (cheap probe only, not full pivots)
    var_rows, var_skipped = [], None
    if opts.get("variants", True) and typ in ("email", "name"):
        local = val.split("@")[0] if typ == "email" else ""
        probed = {n["value"].lower() for n in nodes if n["type"] == "username"} | ({local.lower()} if local else set())
        gen = V.generate(all_res, local=local, target_name=val if typ == "name" else None, seeds=opts.get("variant_seeds") or (), cap=opts.get("variant_cap", V.DEFAULT_CAP), exclude=probed, aliases=opts.get("aliases") or (), dob=opts.get("dob"))
        print(f"[variants] probing {len(gen)} generated handles on {len(L.VARIANT_SITES)} reliable sites", file=sys.stderr)
        pairs = V.name_pairs(all_res, local, val if typ == "name" else None, opts.get("aliases") or ())
        for g in gen:
            r = L.probe_handle(g["handle"], L.VARIANT_SITES)
            for x in r["confirmed_exists"]: x["name_match"] = x.get("site") != "TikTok" and V.title_matches_name(x.get("title", ""), pairs)   # TikTok oEmbed titles just echo the handle
            var_rows.append(dict(g, confirmed=r["confirmed_exists"], probe_only=[x["site"] for x in r["likely_exists"]], unreliable=r["unreliable_check"]))
        if not gen: var_skipped = "no names or digits available to build handles from"
    # ---- address-match signals (the supplied address is never printed)
    addr_sig = []
    if opts.get("addr") and typ == "name":
        for src, data in results.items():
            if src.startswith(P.SEARCH_PREFIXES):
                for it in P._find_items(data):
                    if L.addr_match(P._item_text(it), opts["addr"]): addr_sig.append((src, str(it.get("link") or it.get("url") or "")[:90], str(it.get("title") or "")[:60]))
            elif src.startswith("rec_"):
                for r in (data or {}).get("rows", []) if isinstance(data, dict) else []:
                    if "address matches" in str(r.get("match", "")): addr_sig.append((src, "", str(r.get("name") or r.get("owner") or "record")[:60]))
    # ---- tree + graph + call summary
    kids = {}
    for n in nodes: kids.setdefault(n["parent"], []).append(n)
    tree = []
    def walk(n, prefix="", last=True, top=True):
        label = f"{n['type']} `{n['value']}`" + ("  **(target)**" if top else f"  — via {n['via']}  [conf {n.get('conf','?')}; {n['ok']}/{n['tried']} sources answered]")
        tree.append((prefix + ("" if top else ("└─ " if last else "├─ "))) + label)
        cs = kids.get(n["id"], [])
        for i, c in enumerate(cs): walk(c, prefix + ("" if top else ("   " if last else "│  ")), i == len(cs) - 1, False)
    walk(root)
    mer = ["flowchart TD"]
    for n in nodes: mer.append(f'  n{n["id"]}["{n["type"]}: {n["value"].replace(chr(34), "")[:40]}"]')
    for n in nodes:
        if n["parent"] is not None: mer.append(f'  n{n["parent"]} -->|{n["via"].split(" ")[0]}| n{n["id"]}')
    head = []
    graph_info = None
    if not opts.get("no_graph"):
        try:
            gr = GM.build(typ, val, nodes, all_res, dropped_all, var_rows, redact=redact_quiet, min_conf=min_conf, pivot_depth=pivot_depth)
            GM.write(outdir, gr, scrub); graph_info = gr["meta"]["counts"]
            print(f"[graph] {graph_info['nodes']} nodes, {graph_info['edges']} edges -> {os.path.join(outdir, 'graph.html')}", file=sys.stderr)
        except Exception as e:   # the map is a convenience: never fail the lookup because of it
            print(f"[graph] skipped: {type(e).__name__}: {e}", file=sys.stderr)
    if graph_info:
        head += [f"**Entity connection map:** [graph.html](graph.html) (open in a browser; works offline) - {graph_info['nodes']} nodes, {graph_info['edges']} edges "
                 f"({graph_info['confirmed']} confirmed, {graph_info['likely']} likely, {graph_info['low']} not followed, {graph_info['unreliable']} unreliable, hidden by default). "
                 "Also exported as [graph.graphml](graph.graphml) (Gephi / yEd / Maltego) and [graph.json](graph.json).", ""]
    if typ == "image":
        head += IM.head(opts["img"], results, geo_line)
        if geo_sub: head += ["GPS pivot report (reverse geocode, nearby street imagery, Wi-Fi, sunrise/sunset...): [pivots/gps_latlon/summary.md](pivots/gps_latlon/summary.md)", ""]
    if pivot_depth and len(nodes) > 1:
        head += [f"## Pivot tree (depth {pivot_depth}, cap {cap}/hop, {len(nodes)-1} pivots)", "", "```text", *tree, "```", "", "Static diagram of the same pivot tree (the interactive map is graph.html):", "", "```mermaid", *mer, "```", "",
                 "Pivot reports: " + ", ".join(f"[{n['type']} {n['value'][:30]}](pivots/{os.path.basename(n['dir'])}/summary.md)" for n in nodes[1:]), ""]
    elif pivot_depth:
        head += ["## Pivot tree", "", f"No identifier reached the pivot confidence threshold ({min_conf}).", ""]
    if opts.get("addr") and typ == "name":
        head += [f"## Address match signals ({len(addr_sig)})", "", "The address you supplied is not shown. Each line is a source whose result text contains it (a strong confirmation that the result is about the right household).", ""]
        head += [f"- {s} - {t}" + (f" ({u})" if u else "") for s, u, t in addr_sig] or ["- none"]
        head.append("")
    if var_rows or var_skipped:
        strong = [v for v in var_rows if any(x.get("name_match") for x in v["confirmed"])]
        exists = [v for v in var_rows if v["confirmed"] and v not in strong]
        head += [f"## Generated variant hits ({len(strong)} handle(s) with a name-matching page, {len(exists)} exist under a different name, {len(var_rows) - len(strong) - len(exists)} not found)", ""]
        if var_skipped: head += [var_skipped, ""]
        else:
            head += ["Handles built from names found in structured results + the email local part + digits (not from search noise), probed on a small set of reliable sites (low-cost probes, not full lookups). "
                     "'Name-matching' = the handle exists and the page title shows the target's name; 'exists, different name' = the handle is taken by someone else with a different display name, which is the usual outcome for common names and is NOT evidence. "
                     "Even name-matching pages can belong to another person with the same name.", "",
                     "| Handle | Score | Built from | Name-matching on | Titles |", "|---|---|---|---|---|"]
            for v in sorted(strong, key=lambda v: -v["score"]):
                m = [x for x in v["confirmed"] if x.get("name_match")]
                head.append(f"| `{v['handle']}` | {v['score']} | {v['origin'][:55]} | {', '.join(x['site'] for x in m)} | " + "; ".join(x.get('title', '')[:45] for x in m) + " |")
            if not strong: head.append("| _none_ | | | | |")
            head += ["", "Exist under a different name (not evidence): " + (", ".join(f"`{v['handle']}` ({len(v['confirmed'])} sites)" for v in exists) or "none"),
                     "", "Not found on any probed site: " + (", ".join(f"`{v['handle']}`" for v in var_rows if not v["confirmed"]) or "none"), ""]
    if pivot_depth and dropped_all:
        head += [f"## Not pivoted (low confidence): {len(dropped_all)} candidates", "",
                 "Identifiers found in results but not followed because they were not tied to the target (confidence below the threshold, or over the per-hop cap). Highest confidence first, first 60 shown.", "",
                 "| Hop | Type | Value | Conf | Why not | Seen in | From |", "|---|---|---|---|---|---|---|"]
        for hop, t, e, par in sorted(dropped_all, key=lambda x: -x[2]["conf"])[:60]:
            head.append(f"| {hop} | {t} | `{e['val'][:60]}` | {e['conf']} | {e['why'][:80]} | {', '.join(sorted(e['sources']))[:50]} | {par['type']} {par['value'][:30]} |")
        head.append("")
    calls = ["## Source call summary (quota-friendly)", "", "| Source | Calls | OK | No data | Errors | Quota hit | Skipped |", "|---|---|---|---|---|---|---|"]
    for n, s in sorted(STATS.items(), key=lambda kv: -kv[1]["calls"]):
        if s["calls"] or s["skipped"]: calls.append(f"| {n} | {s['calls']} | {s['ok']} | {s['no_data']} | {s['error']} | {s['quota']} | {s['skipped']} |")
    total = sum(s["calls"] for s in STATS.values())
    calls += ["", f"**Total API/web calls this run: {total}** across {len(nodes)} lookups (1 target + {len(nodes)-1} pivots).", ""]
    if TRIPPED: calls += ["Quota-limited this run (circuit-broken): " + ", ".join(f"{k}" for k in TRIPPED), ""]
    scarce_used = [n for n in STATS if n.startswith(SCARCE_PREFIXES) and STATS[n]["calls"]]
    if scarce_used: calls += ["Scarce-quota sources used: " + ", ".join(f"{n}×{STATS[n]['calls']}" for n in scarce_used), ""]
    write_summary(os.path.join(outdir, "summary.md"), typ, val, results, meta, extra_head=head, extra_tail=calls)
    json.dump({"type": typ, "value": val, "nodes": [{k: v for k, v in n.items()} for n in nodes], "variants": [{"handle": v["handle"], "score": v["score"], "origin": v["origin"], "confirmed": [{k: x.get(k) for k in ("site", "url", "title", "name_match")} for x in v["confirmed"]], "probe_only": v["probe_only"]} for v in var_rows], "not_pivoted": [{"hop": h, "type": t, "value": e["val"], "conf": e["conf"], "why": e["why"]} for h, t, e, _p in dropped_all], "stats": STATS}, open(os.path.join(outdir, "meta.json"), "w"), indent=2, default=str)
    return outdir, nodes, calls

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("type", nargs="?", choices=TYPES + list(TYPE_ALIASES)); ap.add_argument("value", nargs="?")
    ap.add_argument("--pivot", type=int, default=1, metavar="N"); ap.add_argument("--pivot-cap", type=int, default=10); ap.add_argument("--pivot-full", action="store_true"); ap.add_argument("--pivot-min-conf", type=int, default=P.MIN_CONF_DEFAULT, help="minimum confidence (0-100) for pivoting (default 60)")
    ap.add_argument("--no-variants", action="store_true", help="skip the generated handle-variant probe (email/name lookups)")
    ap.add_argument("--variant-cap", type=int, default=V.DEFAULT_CAP, help="max generated handle variants to probe (default 20)")
    ap.add_argument("--variant-seeds", help="comma list of known handles; their digits (e.g. 86, 12, 0811) are reused when building variants")
    ap.add_argument("--socrata-q", help="Socrata discovery search terms (name lookups); see README")
    ap.add_argument("--socrata-dataset", help="Socrata dataset to query: domain/dataset-id (e.g. data.cityofnewyork.us/erm2-nwe9)"); ap.add_argument("--socrata-where", help="SoQL $where for --socrata-dataset")
    ap.add_argument("--alias", action="append", metavar="NAME", help="alias / maiden / former name for name lookups (repeatable, or ';'-separated). Used for records and handle variants; never printed in the report")
    ap.add_argument("--addr", metavar="ADDRESS", help="known street address for name lookups: used only to raise confidence when a record or web result shows the same street address; never printed")
    ap.add_argument("--dob", metavar="DATE", help="date of birth (YYYY-MM-DD, MM/DD/YYYY or YYYY) used only to score records and as handle-variant digits; never printed in the report")
    ap.add_argument("--loc", action="append", metavar="PLACE", help="location, e.g. 'Asheboro, NC'. Repeat the flag or separate with ';' for several places (all states are queried; cities raise confidence)"); ap.add_argument("--company"); ap.add_argument("--only"); ap.add_argument("--skip")
    ap.add_argument("--keys", dest="keys_file", metavar="FILE", help="keys file to use instead of ./keys.env / ~/.config/pivothound/keys.env")
    ap.add_argument("--image", metavar="PATH_OR_URL", help="image lookup: EXIF/XMP/IPTC, hashes, OCR, QR, reverse image search, cloud labelers. Never identifies people by face")
    ap.add_argument("--image-url", metavar="URL", help="public URL of the local --image file (needed for reverse-image engines; they cannot read local files)")
    ap.add_argument("--no-reverse", action="store_true", help="image mode: skip reverse-image search engines"); ap.add_argument("--no-cloud", action="store_true", help="image mode: skip cloud labeler/OCR APIs (the image is never uploaded)")
    ap.add_argument("--no-graph", action="store_true", help="do not write graph.html / graph.graphml / graph.json (the entity connection map)")
    ap.add_argument("--no-extra-tools", action="store_true", help="skip the optional third-party tools (sherlock, maigret, user-scanner, holehe)")
    ap.add_argument("--tool-timeout", type=int, metavar="SECS", help="wall-clock cap per third-party tool (defaults: user-scanner 3600, maigret 900 / 3600 with --maigret-full, sherlock 900, holehe 300)")
    ap.add_argument("--us-args", metavar="FLAGS", help='user-scanner flags (default "-v -t 20 -d 7": verbose, 20s request timeout, 7s delay between targets); env USER_SCANNER_ARGS. Add --allow-loud to include its password-reset-style modules')
    ap.add_argument("--maigret-top", type=int, metavar="N", help="maigret site cap (default 500; env MAIGRET_TOP_SITES)"); ap.add_argument("--maigret-full", action="store_true", help="maigret: run every site (-a), slower")
    ap.add_argument("--no-fp-control", action="store_true", help="skip the random-control false-positive check for the third-party tools (env PIVOTHOUND_FP_CONTROL=0)")
    ap.add_argument("--nsfw", action="store_true", help="sherlock: include adult sites")
    ap.add_argument("--loud", action="store_true", help="holehe / user-scanner email: also run modules that submit a login or password-recovery request and may alert the target (off by default)")
    ap.add_argument("--print", action="store_true"); ap.add_argument("--out", metavar="DIR", help="report directory (default ./reports or $PIVOTHOUND_REPORTS)")
    ap.add_argument("--version", action="store_true"); ap.add_argument("--list-sources", action="store_true")
    a = ap.parse_args()
    if a.type in TYPE_ALIASES: a.type = TYPE_ALIASES[a.type]
    global REPORT_ROOT
    if a.keys_file:
        L.ENV_FILE = os.path.abspath(os.path.expanduser(a.keys_file)); L.KEYS.clear(); L.KEYS.update(L.load_env())
        L.SECRETS[:] = sorted({v for v in L.KEYS.values() if len(v) >= 8}, key=len, reverse=True)
    if a.out: REPORT_ROOT = os.path.abspath(os.path.expanduser(a.out))
    else: REPORT_ROOT = L.REPORT_ROOT
    if a.version: print("pivothound " + VERSION); return
    load_sources()
    if a.list_sources:
        for s in sorted(SOURCES, key=lambda s: (s["types"][0], s["name"])):
            miss = [k for k in s["keys"] if not KEYS.get(k)]
            print(f"{'/'.join(s['types']):16} {s['name']:34} keys={','.join(s['keys']) or '-':32} {'NO KEY' if miss else 'ready'}{'  [scarce]' if s['name'].startswith(SCARCE_PREFIXES) else ''}")
        return
    if a.image:
        if a.type or a.value: ap.error("use either `--image X` or `image X`, not both")
        a.type, a.value = "image", a.image
    if a.type == "image" and not a.value: ap.error("image path or URL required")
    if not a.type or not a.value: ap.error("type and value required")
    depth = max(0, min(3, a.pivot))
    locs = [x.strip() for v in (a.loc or []) for x in v.split(";") if x.strip()]
    aliases = [x.strip() for v in (a.alias or []) for x in v.split(";") if x.strip()]
    dob = None
    if a.dob:
        m = re.match(r"^\s*(\d{4})-(\d{1,2})-(\d{1,2})\s*$", a.dob) or None
        if m: dob = {"y": m.group(1), "m": m.group(2).zfill(2), "d": m.group(3).zfill(2)}
        else:
            m = re.match(r"^\s*(\d{1,2})/(\d{1,2})/(\d{4})\s*$", a.dob)
            if m: dob = {"y": m.group(3), "m": m.group(1).zfill(2), "d": m.group(2).zfill(2)}
            elif re.match(r"^\s*\d{4}\s*$", a.dob): dob = {"y": a.dob.strip()}
            else: ap.error("--dob must be YYYY-MM-DD, MM/DD/YYYY or YYYY")
    build_redactions(a.addr, aliases, dob, a.value or "")
    opts = {"aliases": aliases, "dob": dob, "addr": a.addr, "locs": locs, "variants": not a.no_variants, "variant_cap": max(0, a.variant_cap), "variant_seeds": [x.strip() for x in (a.variant_seeds or "").split(",") if x.strip()], "socrata_q": a.socrata_q, "socrata_dataset": a.socrata_dataset, "socrata_where": a.socrata_where, "loc": locs[0] if locs else None, "image_url": a.image_url, "no_reverse": a.no_reverse, "no_cloud": a.no_cloud, "company": a.company, "only": a.only.split(",") if a.only else None, "skip": a.skip.split(",") if a.skip else None}
    opts.update(no_extra_tools=a.no_extra_tools, tool_timeout=a.tool_timeout, us_args=a.us_args, maigret_top=a.maigret_top, maigret_full=a.maigret_full, nsfw=a.nsfw, loud=a.loud, no_fp_control=a.no_fp_control, no_graph=a.no_graph)
    outdir, nodes, calls = run(a.type, a.value, opts, depth, max(1, a.pivot_cap), a.pivot_full, a.pivot_min_conf)
    print("\n".join(c for c in calls if c.startswith("|") or c.startswith("**") or c.startswith("Quota") or c.startswith("Scarce")), file=sys.stderr)
    print(outdir)
    if a.print: print(open(os.path.join(outdir, "summary.md"), encoding="utf-8").read())

if __name__ == "__main__":
    main()
