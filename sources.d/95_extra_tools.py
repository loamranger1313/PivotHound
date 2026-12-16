"""Optional third-party OSINT tools (install with `pip install -r requirements-extra.txt`).

  username:  sherlock, maigret, user_scanner      -> merged with site_probe in `username_hits` (phase 2)
  email:     holehe, user_scanner_email           -> merged in `email_hits` (phase 2)

Every tool is optional: when it is not installed the source reports `skipped` with the install hint, so no-keys CI and fresh installs still pass.
Tools run as subprocesses (holehe through its Python API) with timeouts. Their raw hits stay in raw/<source>.json; the *_hits sources dedupe them across tools
and against site_probe and expose only corroborated / confirmed hits (and their profile data) to the pivot engine. Single-tool hits are listed but do not pivot by default.

Tunables (all optional) - CLI flags in osint_lookup.py, or environment:
  --no-extra-tools / PIVOTHOUND_EXTRA_TOOLS=0     skip all four tools
  --tool-timeout SECS   / PIVOTHOUND_TOOL_TIMEOUT  per-tool wall-clock cap (default: user-scanner 3600, maigret 900 (3600 with --maigret-full), sherlock 900, holehe 300)
  --us-args "..."       / USER_SCANNER_ARGS        user-scanner flags; default "-v -t 20 -d 7"  (-v verbose, -t request timeout seconds, -d delay seconds between *targets*)
  --maigret-top N       / MAIGRET_TOP_SITES        maigret site cap (default 500); --maigret-full runs every site (-a)
  --nsfw                                            include adult sites (sherlock --nsfw; user-scanner by default skips none unless --no-nsfw is in --us-args)
  --loud                                            holehe: also run modules that submit a login / password-recovery request and so may alert the target (off by default)
"""
import concurrent.futures as cf, importlib.util, importlib.metadata as md, json, os, random, re, shlex, string, subprocess, sys, tempfile, threading, time, warnings
from osintlib import source, SourceError, trunc

DEFAULT_US_ARGS = "-v -t 20 -d 7"
INSTALL = "pip install -r requirements-extra.txt"
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")

def _on(c):   return not c.opts.get("no_extra_tools") and os.environ.get("PIVOTHOUND_EXTRA_TOOLS", "1") not in ("0", "false", "no")
def _have(mod): return importlib.util.find_spec(mod) is not None
def _ver(pkg):
    try: return md.version(pkg)
    except Exception: return "?"
def _skip(why): return {"skipped": True, "reason": why}
def _missing(pkg, mod):
    if not _have(mod): return _skip(f"{pkg} is not installed ({INSTALL})")
def _timeout(c, default):
    v = c.opts.get("tool_timeout") or os.environ.get("PIVOTHOUND_TOOL_TIMEOUT")
    try: return max(30, int(v)) if v else default
    except ValueError: return default
def _clean(s): return ANSI.sub("", s or "").replace("\r", "")

def _run(mod, args, timeout, env=None):
    """python -m <mod> args... ; returns (returncode|None, output, timed_out). Partial output is kept on timeout."""
    e = dict(os.environ, PYTHONIOENCODING="utf-8", PYTHONUTF8="1", NO_COLOR="1", TERM="dumb", PYTHONUNBUFFERED="1")   # sys.executable -m <tool>: no PATH/.exe lookup needed, works on Windows
    if env: e.update(env)
    p = subprocess.Popen([sys.executable, "-m", mod] + args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, text=True, encoding="utf-8", errors="replace", env=e)
    try:
        out, _ = p.communicate(timeout=timeout); return p.returncode, _clean(out), False
    except subprocess.TimeoutExpired:
        p.kill(); out, _ = p.communicate(); return None, _clean(out), True

def _dom(u):
    m = re.match(r"https?://([^/]+)", u or ""); return m.group(1).lower() if m else ""
def _norm_url(u):
    u = (u or "").strip().lower(); u = re.sub(r"^https?://(www\.)?", "", u); return u.rstrip("/")
def _ssite(s): return re.sub(r"[^a-z0-9]", "", (s or "").lower())


# ---------------- false-positive protection ----------------
# Site modules break (or start answering "yes" for everything) whenever a tool updates its site list. Every run therefore also checks a random control
# username / e-mail that cannot exist. A site that reports a hit for the control is moved to `unreliable_check` (never confirmed, never pivoted).
# sources.d/fp_sites.txt is a user-editable denylist of known-bad modules. Controls are cached for the whole run (pivots reuse them). --no-fp-control disables.
FP_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fp_sites.txt")
_CACHE, _LOCKS, _GL = {}, {}, threading.Lock()
def _cached(key, fn):
    with _GL: lk = _LOCKS.setdefault(key, threading.Lock())
    with lk:
        if key not in _CACHE:
            try: _CACHE[key] = fn()
            except Exception as e: _CACHE[key] = {"ok": False, "error": trunc(str(e), 120), "sites": []}
        return _CACHE[key]
def _rand(n=14): return "zz" + "".join(random.choice(string.ascii_lowercase) for _ in range(n))
def _denylist(tool):
    """fp_sites.txt lines: `Site` (all tools) or `tool:Site`; `#` comments. Matched on letters/digits only, case-insensitive."""
    out = set()
    try:
        for ln in open(FP_FILE, encoding="utf-8"):
            ln = ln.split("#", 1)[0].strip()
            if not ln: continue
            t, _, site = ln.partition(":") if ":" in ln else ("*", "", ln)
            if t.strip().lower() in ("*", tool): out.add(_ssite(site))
    except OSError: pass
    out.discard("")
    return out
def _fp_on(c): return not c.opts.get("no_fp_control") and os.environ.get("PIVOTHOUND_FP_CONTROL", "1") not in ("0", "false", "no")
def _split(found, ctrl, tool, kind):
    """-> (kept, unreliable). `ctrl` = {"ok", "value", "sites":[...]} or None when the control is disabled."""
    deny = _denylist(tool); cs = {_ssite(x) for x in (ctrl or {}).get("sites", [])}
    kept, bad = [], []
    for x in found:
        k = _ssite(x.get("site"))
        if k in deny: bad.append({"site": x.get("site"), "profile": x.get("profile"), "why": "denylisted in sources.d/fp_sites.txt"})
        elif k in cs: bad.append({"site": x.get("site"), "profile": x.get("profile"), "why": f"also hits for random control {kind} {_disp(ctrl['value'])}: answers yes for anything"})
        else: kept.append(x)
    return kept, bad
def _disp(v): return (v or "").replace("@", " at ")   # never emit the control e-mail as an e-mail (the pivot engine would pick it up)
def _ctrl_info(ctrl):
    if ctrl is None: return {"enabled": False}
    return {"enabled": True, "ok": bool(ctrl.get("ok")), "value": _disp(ctrl.get("value")), "hits": sorted(ctrl.get("sites", [])), "secs": ctrl.get("secs"), "error": ctrl.get("error")}
def _with_control(c, tool, kind, run_target, run_control):
    """run target and control concurrently; returns (target_result, ctrl)."""
    if not _fp_on(c): return run_target(), None
    val = _cached(("val", kind), lambda: {"v": _rand()})["v"]
    with cf.ThreadPoolExecutor(2) as ex:
        ft = ex.submit(run_target)
        fc = ex.submit(_cached, (tool, kind), lambda: run_control(val))
        return ft.result(), fc.result()
def _unrel_line(bad):
    return (f"- **unreliable_check ({len(bad)})** - excluded from confirmed/likely: " + "; ".join(f"{b['site']} ({b['why'][:90]})" for b in bad[:25])) if bad else ""
def _ctrl_line(ci):
    if not ci.get("enabled"): return "- false-positive control: disabled"
    if not ci.get("ok"): return f"- false-positive control: UNAVAILABLE ({ci.get('error') or 'control run failed'}); hits below are not control-checked"
    return f"- false-positive control `{ci['value']}`: {len(ci['hits'])} module(s) answered 'yes' for it" + (f" ({', '.join(ci['hits'][:20])})" if ci["hits"] else "")

# ---------------- sherlock ----------------
def _sherlock_summ(d):
    if d.get("skipped"): return f"- skipped: {d['reason']}"
    f = d.get("found", [])
    return "\n".join(l for l in [f"- sherlock {d.get('version')}: **{len(f)} hits** in {d.get('secs')}s" + (" (TIMED OUT - partial)" if d.get("timed_out") else ""), _ctrl_line(d["control"]), _unrel_line(d["unreliable_check"])] + [f"  - {x['site']}: {x['profile']}" for x in f] if l)

@source("username", "sherlock", summ=_sherlock_summ)
def _(c):
    if not _on(c): return _skip("extra tools disabled (--no-extra-tools)")
    m = _missing("sherlock-project", "sherlock_project")
    if m: return m
    t0 = time.time(); to = _timeout(c, 900)
    def once(u):
        args = [u, "--print-found", "--no-color", "--timeout", "15"] + (["--nsfw"] if c.opts.get("nsfw") else [])
        rc, out, timed = _run("sherlock_project", args, to)
        found = [{"site": m.group(1).strip(), "profile": m.group(2)} for m in re.finditer(r"^\[\+\]\s+(.+?):\s+(https?://\S+)\s*$", out, re.M)]
        return rc, out, timed, found
    def ctl(val):
        t = time.time(); rc, out, timed, found = once(val)
        return {"ok": not timed and rc is not None, "value": val, "sites": [x["site"] for x in found], "secs": round(time.time() - t, 1)}
    (rc, out, timed, found), ctrl = _with_control(c, "sherlock", "username", lambda: once(c.user), ctl)
    if rc not in (0, None) and not found and not timed:
        raise SourceError("sherlock exited %s: %s" % (rc, trunc(out.strip().splitlines()[-1] if out.strip() else "no output", 160)))
    found, bad = _split(found, ctrl, "sherlock", "username")
    return {"version": _ver("sherlock-project"), "found": found, "unreliable_check": bad, "control": _ctrl_info(ctrl), "secs": round(time.time() - t0, 1), "timed_out": timed, "timeout_s": to}

# ---------------- maigret ----------------
def _maigret_summ(d):
    if d.get("skipped"): return f"- skipped: {d['reason']}"
    f = d.get("found", []); sim = sum(1 for x in f if x.get("similar"))
    return "\n".join(l for l in [_ctrl_line(d["control"]), _unrel_line(d["unreliable_check"])] if l) + "\n" + (f"- maigret {d.get('version')} ({d.get('scope')}): **{len(f)} accounts** in {d.get('secs')}s" + (f" ({sim} flagged 'similar username')" if sim else "") + (" (TIMED OUT)" if d.get("timed_out") else "") + "\n"
            + "\n".join(f"  - {x['site']}: {x['profile']}" + (f" [tags {','.join(x['tags'][:3])}]" if x.get("tags") else "") for x in f[:80]))

@source("username", "maigret", summ=_maigret_summ)
def _(c):
    if not _on(c): return _skip("extra tools disabled (--no-extra-tools)")
    m = _missing("maigret", "maigret")
    if m: return m
    full = bool(c.opts.get("maigret_full")); top = int(c.opts.get("maigret_top") or os.environ.get("MAIGRET_TOP_SITES") or 500)
    to = _timeout(c, 3600 if full else 900); t0 = time.time()
    def once(u):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            args = [u, "--timeout", "15", "-n", "50", "--no-autoupdate", "--no-progressbar", "--no-color", "-J", "simple", "--folderoutput", td] + (["-a"] if full else ["--top-sites", str(top)])
            rc, out, timed = _run("maigret", args, to)
            files = [f for f in os.listdir(td) if f.endswith(".json")]; data = {}
            if files:
                try:
                    raw_bytes = open(os.path.join(td, files[0]), "rb").read()
                    with warnings.catch_warnings():
                        warnings.filterwarnings("ignore", message="(?i).*could not be decoded.*")
                        data = json.loads(raw_bytes.decode("utf-8", errors="replace"))
                except Exception as e: raise SourceError(f"maigret report unreadable: {e}")
        if not data and not timed:
            raise SourceError("maigret produced no report: " + trunc(out.strip().splitlines()[-1] if out.strip() else f"exit {rc}", 160))
        found = []
        for site, r in sorted(data.items()):
            if not isinstance(r, dict) or not r.get("status") or str(r["status"].get("status", "")).lower() != "claimed": continue
            st = r["status"]; ids = {k: v for k, v in (st.get("ids") or {}).items() if v not in (None, "", [])}
            found.append({"site": site, "profile": st.get("url") or r.get("url_user"), "tags": st.get("tags") or [], "similar": bool(st.get("is_similar")), "rank": r.get("rank"), "extra": ids})
        return found, timed
    def ctl(val):
        t = time.time(); found, timed = once(val)
        return {"ok": not timed, "value": val, "sites": [x["site"] for x in found], "secs": round(time.time() - t, 1)}
    (found, timed), ctrl = _with_control(c, "maigret", "username", lambda: once(c.user), ctl)
    found, bad = _split(found, ctrl, "maigret", "username")
    return {"version": _ver("maigret"), "scope": "all sites" if full else f"top {top} sites", "found": found, "unreliable_check": bad, "control": _ctrl_info(ctrl), "secs": round(time.time() - t0, 1), "timed_out": timed, "timeout_s": to}

# ---------------- user-scanner (username + email) ----------------
def _us_args(c):
    raw = c.opts.get("us_args") or os.environ.get("USER_SCANNER_ARGS") or DEFAULT_US_ARGS
    try: a = shlex.split(raw)
    except ValueError: a = shlex.split(DEFAULT_US_ARGS)
    bad = {"-u", "-e", "-f", "-o", "--username", "--email", "--format", "--output", "-l", "--list", "-m", "--module", "-c", "--category"}   # we set target / output ourselves
    return [x for x in a if x not in bad], raw

def _us_run(c, flag, target):
    to = _timeout(c, 3600); t0 = time.time(); extra, raw = _us_args(c)
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
        cfg = os.path.join(td, "us_config.json"); out_json = os.path.join(td, "out.json")
        json.dump({"auto_update_check": False, "auto_update": False, "prompt": False, "check_updates": False}, open(cfg, "w", encoding="utf-8"))   # non-interactive; ignored if keys unknown
        args = [flag, target] + extra + (["--allow-loud"] if c.opts.get("loud") and flag == "-e" and "--allow-loud" not in extra else []) + ["-f", "json", "-o", out_json]
        rc, out, timed = _run("user_scanner", args, to, env={"USER_SCANNER_CONFIG": cfg})
        rows = []
        if os.path.exists(out_json):
            try:
                raw_bytes = open(out_json, "rb").read()
                with warnings.catch_warnings():
                    warnings.filterwarnings("ignore", message="(?i).*could not be decoded.*")
                    rows = json.loads(raw_bytes.decode("utf-8", errors="replace"))
            except Exception as e:
                if not timed: raise SourceError(f"user-scanner JSON unreadable: {e}")
    if not rows and not timed:
        raise SourceError("user-scanner produced no results: " + trunc(out.strip().splitlines()[-1] if out.strip() else f"exit {rc}", 160))
    return rows, round(time.time() - t0, 1), timed, to, raw

def _us_pack(rows, secs, timed, to, raw, positive):
    """Keep EVERY row's status; hits (status in `positive`) carry full detail; everything not 'not found' that isn't a hit is kept too (nothing is dropped)."""
    from collections import Counter
    st = Counter(str(r.get("status")) for r in rows)
    hits, other, errs, skipped = [], [], [], []
    for r in rows:
        s = str(r.get("status"))
        item = {"site": r.get("site_name"), "category": r.get("category"), "profile": r.get("url") or r.get("profile_url") or r.get("verify_url")}
        for k in ("extra", "media", "reason"):
            if r.get(k): item[k] = r[k]
        if s in positive: hits.append(dict(item, status=s))
        elif s == "Error": errs.append({"site": r.get("site_name"), "reason": trunc(str(r.get("reason") or ""), 80)})
        elif s == "Skipped": skipped.append(r.get("site_name"))   # user-scanner's own "loud" skip (would notify the target); --us-args "--allow-loud" opts in
        elif s not in ("Not Found", "Not Registered"): other.append(dict(item, status=s))
    reasons = Counter(e["reason"] for e in errs).most_common(8)
    return {"version": _ver("user-scanner"), "flags": raw, "secs": secs, "timed_out": timed, "timeout_s": to, "modules_run": len(rows), "status_counts": dict(st),
            "found": hits, "other_status": other, "skipped_loud": skipped, "error_sites": [e["site"] for e in errs], "error_reasons": reasons}

def _us_summ(d):
    if d.get("skipped"): return f"- skipped: {d['reason']}"
    f = d["found"]
    lines = [_ctrl_line(d["control"]), _unrel_line(d["unreliable_check"]), f"- user-scanner {d['version']} flags `{d['flags']}`: {d['modules_run']} modules in {d['secs']}s" + (" (TIMED OUT - partial)" if d["timed_out"] else "") + f"; statuses {d['status_counts']}",
             f"- **{len(f)} hits**" ] + [f"  - {x['site']} [{x.get('category')}]: {x.get('profile')}" + (f" - {trunc(json.dumps(x['extra'], default=str), 160)}" if x.get("extra") else "") for x in f]
    if d["other_status"]: lines.append(f"- other statuses ({len(d['other_status'])}): " + ", ".join(f"{x['site']}={x['status']}" for x in d["other_status"][:40]))
    if d.get("skipped_loud"): lines.append(f"- {len(d['skipped_loud'])} modules skipped by user-scanner because they would notify the target (password-reset style); add `--allow-loud` to --us-args to run them")
    lines = [l for l in lines if l]
    lines.append(f"- inconclusive (errors/rate limits): {len(d['error_sites'])} sites; top reasons {d['error_reasons'][:4]}")
    return "\n".join(lines)

def _us_source(c, flag, target, tool, kind, positive):
    def ctl(val):
        rows, secs, timed, to, raw = _us_run(c, flag, val if kind == "username" else f"{val}@{c.dom or 'gmail.com'}")
        pk = _us_pack(rows, secs, timed, to, raw, positive)
        return {"ok": not timed, "value": val if kind == "username" else f"{val}@{c.dom or 'gmail.com'}", "sites": [x["site"] for x in pk["found"]], "secs": secs}
    (rows, secs, timed, to, raw), ctrl = _with_control(c, tool, kind, lambda: _us_run(c, flag, target), ctl)
    pk = _us_pack(rows, secs, timed, to, raw, positive)
    pk["found"], pk["unreliable_check"] = _split(pk["found"], ctrl, tool, kind)
    pk["control"] = _ctrl_info(ctrl)
    return pk

@source("username", "user_scanner", summ=_us_summ)
def _(c):
    if not _on(c): return _skip("extra tools disabled (--no-extra-tools)")
    m = _missing("user-scanner", "user_scanner")
    if m: return m
    return _us_source(c, "-u", c.user, "user_scanner", "username", ("Found",))

@source("email", "user_scanner_email", summ=_us_summ)
def _(c):
    if not _on(c): return _skip("extra tools disabled (--no-extra-tools)")
    m = _missing("user-scanner", "user_scanner")
    if m: return m
    return _us_source(c, "-e", c.email, "user_scanner_email", "email", ("Registered", "Found"))

# ---------------- holehe (email) ----------------
# holehe methods: register (signup-form check), login (identifier-first step), password recovery (sends a reset mail), other.
ALWAYS_OFF = {"password recovery"}               # sends a reset e-mail / SMS to the target: never without --loud
LOUD_MODULES = {"hubspot", "parler"}             # submit an (empty / invalid) password login attempt -> may log a failed sign-in: only with --loud
def _holehe_summ(d):
    if d.get("skipped"): return f"- skipped: {d['reason']}"
    f = d["found"]
    return "\n".join(l for l in [_ctrl_line(d["control"]), _unrel_line(d["unreliable_check"])] if l) + "\n" + (f"- holehe {d['version']}: {d['checked']} modules run in {d['secs']}s; **{len(f)} registered**, {d['rate_limited']} rate-limited, {d['errors']} errors; "
            f"{len(d['disabled'])} loud modules disabled by default ({', '.join(d['disabled'])}; --loud enables)" + (" (TIMED OUT)" if d.get("timed_out") else "") + "\n"
            + "\n".join(f"  - {x['site']} ({x['site_domain']})" + (f" recovery e-mail hint {x['emailrecovery']}" if x.get("emailrecovery") else "") + (f" phone hint {x['phoneNumber']}" if x.get("phoneNumber") else "") for x in f))

@source("email", "holehe", summ=_holehe_summ)
def _(c):
    if not _on(c): return _skip("extra tools disabled (--no-extra-tools)")
    m = _missing("holehe", "holehe")
    if m: return m
    import trio, httpx, pkgutil, importlib
    from holehe import modules as hm
    loud = bool(c.opts.get("loud")); mods, disabled = [], []
    for mi in pkgutil.walk_packages(hm.__path__, hm.__name__ + "."):
        if mi.ispkg: continue
        try: mod = importlib.import_module(mi.name)
        except Exception: continue
        fn = getattr(mod, mi.name.rsplit(".", 1)[-1], None)
        if not callable(fn): continue
        name, method = mi.name.rsplit(".", 1)[-1], str(getattr(mod, "method", "")) if hasattr(mod, "method") else ""
        if not loud and (method in ALWAYS_OFF or name in LOUD_MODULES): disabled.append(name); continue
        mods.append((name, fn))
    out, t0, to = [], time.time(), _timeout(c, 300)
    async def one(client, name, fn, email, sink):
        r = []
        try: await fn(email, client, r)
        except Exception as e: r.append({"name": name, "domain": "", "rateLimit": False, "exists": False, "error": trunc(repr(e), 80)})
        sink.extend(r)
    async def batch(email, items, sink):
        async with httpx.AsyncClient(timeout=15) as client:
            async with trio.open_nursery() as n:
                for name, fn in items: n.start_soon(one, client, name, fn, email, sink)
    async def guarded():
        with trio.move_on_after(to) as sc: await batch(c.email, mods, out)
        return sc.cancelled_caught
    timed = trio.run(guarded)
    hit = lambda r: r.get("exists") is True and not r.get("rateLimit")
    found = sorted(({"site": r.get("name"), "site_domain": r.get("domain"), "emailrecovery": r.get("emailrecovery"), "phoneNumber": r.get("phoneNumber"), "others": r.get("others")} for r in out if hit(r)), key=lambda x: str(x["site"]))
    # false-positive control: re-ask ONLY the modules that said "registered", with a random e-mail that cannot exist (cached per run, so pivots reuse earlier answers)
    ctrl = None; inconclusive = []
    if _fp_on(c):
        val = _cached(("val", "email"), lambda: {"v": _rand()})["v"]; cemail = f"{val}@{c.dom or 'gmail.com'}"
        state = _cached(("holehe", "email"), lambda: {"ok": True, "value": cemail, "sites": [], "known": {}, "secs": 0})   # known: site -> True(hit)/False(clean)/None(inconclusive)
        todo = [(n, f) for n, f in mods if n in {x["site"] for x in found} and n not in state["known"]]
        if todo:
            t1, cout = time.time(), []
            async def cguard():
                with trio.move_on_after(max(60, to // 2)): await batch(state["value"], todo, cout)
            trio.run(cguard)
            by = {r.get("name"): r for r in cout}
            for n, _f in todo:
                r = by.get(n); state["known"][n] = None if (r is None or r.get("rateLimit") or r.get("error")) else bool(r.get("exists") is True)
            state["sites"] = sorted(n for n, v in state["known"].items() if v); state["secs"] = round(state["secs"] + time.time() - t1, 1)
        ctrl = dict(state, sites=[n for n in state["sites"]])
        inconclusive = sorted(x["site"] for x in found if state["known"].get(x["site"]) is None)
    found, bad = _split(found, ctrl, "holehe", "email")
    ci = _ctrl_info(ctrl)
    if ci.get("enabled"): ci["inconclusive"] = inconclusive; ci["note"] = "control re-checked only the modules that reported a hit"
    return {"version": _ver("holehe"), "checked": len(mods), "secs": round(time.time() - t0, 1), "found": found, "unreliable_check": bad, "control": ci, "rate_limited": sum(1 for r in out if r.get("rateLimit")),
            "errors": sum(1 for r in out if r.get("error")), "disabled": sorted(disabled), "timed_out": timed, "timeout_s": to}

# ---------------- merged views (phase 2) ----------------
def _merge_summ(d):
    rows = d.get("hits", [])
    lines = [f"- **{len(rows)} distinct sites**; confirmed by >=2 independent checks or by site_probe/user-scanner profile data: {sum(1 for r in rows if r['confidence']=='confirmed')}; "
             f"tools run: {', '.join(d.get('tools_run', [])) or 'none'}" + (f"; skipped: {', '.join(d['tools_skipped'])}" if d.get("tools_skipped") else "")]
    for r in rows:
        lines.append(f"  - [{r['confidence']}] {r['site']}: {r.get('profile') or ''} (seen by: {', '.join(r['seen_by'])})")
    u = d.get("unreliable_check", [])
    if u:
        lines.append(f"- **unreliable_check ({len(u)})** - the module also says yes for a random control (or is denylisted in fp_sites.txt); NOT counted as confirmed or likely, never pivoted:")
        lines += [f"  - {x['site']} ({', '.join(x['tools'])}): {x['why']}" for x in u]
    return "\n".join(lines)

_ALIAS = {"xtwitter": "twitter", "twitterx": "twitter", "x": "twitter", "githubgist": "githubgist", "gist": "githubgist"}
def _collect(c, entries):
    """entries: [(tool, site, profile, extra, strong)]. Entries merge when they share a normalised profile URL OR a normalised site name (union-find), so
    'GitHub' / 'Github' / https://www.github.com/x vs https://github.com/x, and 'X (twitter)' / 'twitter' collapse into one row."""
    n = len(entries); par = list(range(n))
    def find(i):
        while par[i] != i: par[i] = par[par[i]]; i = par[i]
        return i
    seen = {}
    for i, (tool, site, prof, extra, strong) in enumerate(entries):
        for k in {("u", _norm_url(prof)) if _norm_url(prof) else None, ("n", _ALIAS.get(_ssite(site), _ssite(site))) if _ssite(site) else None} - {None}:
            if k in seen: par[find(i)] = find(seen[k])
            else: seen[k] = i
    groups = {}
    for i in range(n): groups.setdefault(find(i), []).append(entries[i])
    rows = []
    for g in groups.values():
        r = {"site": g[0][1], "profile": next((e[2] for e in g if e[2]), None), "seen_by": [], "extra": {}, "strong": False}
        for tool, site, prof, extra, strong in g:
            if tool not in r["seen_by"]: r["seen_by"].append(tool)
            if extra: r["extra"].update(extra)
            r["strong"] = r["strong"] or strong
        rows.append(dict(r, confidence="confirmed" if (len(r["seen_by"]) >= 2 or r["strong"]) else "single-tool"))
    rows.sort(key=lambda r: (r["confidence"] != "confirmed", -len(r["seen_by"]), str(r["site"]).lower()))
    return rows

def _ok(d): return isinstance(d, dict) and not d.get("skipped")
def _unrel(R, names):
    by = {}
    for n in names:
        for x in (R.get(n) or {}).get("unreliable_check", []) if _ok(R.get(n)) else []:
            r = by.setdefault(_ssite(x["site"]), {"site": x["site"], "profile": x.get("profile"), "tools": [], "why": x["why"]}); r["tools"].append(n)
    return sorted(by.values(), key=lambda r: str(r["site"]).lower())

@source("username", "username_hits", phase=2, summ=_merge_summ)
def _(c):
    R = c.results; ent = []; run, skip = [], []
    sp = R.get("site_probe") or {}
    for x in sp.get("confirmed_exists", []): ent.append(("site_probe", x["site"], x["url"], None, True))
    for x in sp.get("likely_exists", []): ent.append(("site_probe", x["site"], x["url"], None, False))
    for x in sp.get("unreliable_check_items", []):
        if x.get("confirmed"): ent.append(("site_probe", x["site"], x["url"], None, True))
    for name in ("sherlock", "maigret", "user_scanner"):
        d = R.get(name)
        if d is None: continue
        if not _ok(d): skip.append(name); continue
        run.append(name)
        for x in d.get("found", []):
            # maigret 'similar' hits are fuzzy matches, user-scanner Found rows with profile data (name, bio, ...) are strong evidence the page is a real profile
            strong = name == "user_scanner" and bool(x.get("extra"))
            if name == "maigret" and x.get("similar"): continue
            ent.append((name, x["site"], x.get("profile"), x.get("extra"), strong))
    if not ent and not run and not skip: return {"_not_found": True, "hits": [], "tools_run": [], "tools_skipped": []}
    rows = _collect(c, ent)
    for r in rows:   # only confirmed hits expose profile data / handles to the pivot engine
        if r["confidence"] != "confirmed": r["extra"] = {}
    return {"hits": [dict(r, profile=r["profile"], seen_by=r["seen_by"]) for r in rows], "unreliable_check": _unrel(R, ("sherlock", "maigret", "user_scanner")), "tools_run": run, "tools_skipped": skip,
            "counts": {"distinct": len(rows), "confirmed": sum(r["confidence"] == "confirmed" for r in rows), "by_tool": {t: sum(t in r["seen_by"] for r in rows) for t in ["site_probe"] + run}}}

@source("email", "email_hits", phase=2, summ=_merge_summ)
def _(c):
    R = c.results; ent = []; run, skip = [], []
    for name in ("holehe", "user_scanner_email"):
        d = R.get(name)
        if d is None: continue
        if not _ok(d): skip.append(name); continue
        run.append(name)
        for x in d.get("found", []):
            ent.append((name, x["site"], x.get("profile") or (("https://" + x["site_domain"]) if x.get("site_domain") else None), x.get("extra"), False))
    if not run and not skip: return {"_not_found": True, "hits": [], "tools_run": [], "tools_skipped": []}
    rows = _collect(c, ent)
    for r in rows: r["extra"] = {}
    return {"hits": rows, "unreliable_check": _unrel(R, ("holehe", "user_scanner_email")), "tools_run": run, "tools_skipped": skip, "counts": {"distinct": len(rows), "confirmed": sum(r["confidence"] == "confirmed" for r in rows), "by_tool": {t: sum(t in r["seen_by"] for r in rows) for t in run}}}
