"""osintlib - shared helpers, source registry and summarizers for PivotHound.

ADDING A SOURCE: drop a .py file in sources.d/ (or append to an existing one):

    from osintlib import source, GET, POST, key
    @source("ip", "mysite_ip", keys=["MYSITE_KEY"])          # type(s), unique name, env vars required
    def _(c):                                                # c = Ctx (see below)
        return GET(f"https://api.mysite.com/ip/{c.ip}", headers={"X-Key": key("MYSITE_KEY")})

Types: phone email ip domain username name latlon address image social_profile_url (a list/tuple registers one function for many).
Ctx fields: c.type c.v (raw value) c.opts c.results (phase-1 results, for phase=2 sources)
  phone: c.digits c.e164 c.forms | email: c.email c.local c.dom | ip: c.ip | domain: c.domain
  username: c.user | name: c.name | geo: c.q c.latlon (lat, lon) or None
Options: phase=2 runs after phase-1 (can read c.results), summ=fn(data)->markdown to override the summary.
Missing keys => source is reported as 'nokey' and skipped. Raise SourceError(msg, status) for custom failures.
Put the key in ./keys.env or ~/.config/pivothound/keys.env (see keys.env.example).
"""
import hashlib, json, os, re, time, urllib.parse
import sys
for _s in (sys.stdout, sys.stderr):   # Windows consoles default to cp1252 and would crash on non-ASCII output
    try: _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception: pass
import requests

HOME = os.path.dirname(os.path.abspath(__file__))
TOOL = "pivothound"
# Key file search order: $PIVOTHOUND_KEYS  >  ./keys.env (next to this file)  >  ~/.config/pivothound/keys.env  >  %APPDATA%\\pivothound\\keys.env (Windows)
# Keys already exported in the environment always win over file values. Point PIVOTHOUND_KEYS at /dev/null (Windows: NUL) for no-key mode.
def _key_files():
    if os.environ.get("PIVOTHOUND_KEYS"): return [os.path.expanduser(os.environ["PIVOTHOUND_KEYS"])]
    fs = [os.path.join(HOME, "keys.env"), os.path.expanduser("~/.config/pivothound/keys.env")]
    if os.environ.get("APPDATA"): fs.append(os.path.join(os.environ["APPDATA"], "pivothound", "keys.env"))   # Windows
    return fs
ENV_FILE = next((f for f in _key_files() if os.path.exists(f)), None)
# Report dir: --out  >  $PIVOTHOUND_REPORTS  >  ./reports (current working directory)
REPORT_ROOT = os.environ.get("PIVOTHOUND_REPORTS") or os.path.join(os.getcwd(), "reports")
UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36"
TIMEOUT = 30

def _strip(v): return v.strip().strip("'\"")
def load_env():
    env = {}
    if ENV_FILE and os.path.exists(ENV_FILE):
        for line in open(ENV_FILE, encoding="utf-8-sig"):
            line = line.strip()
            if line.startswith("export "): line = line[7:].strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                env[k.strip()] = _strip(v)
    for k, v in os.environ.items():          # exported env vars override the file
        if v and re.fullmatch(r"[A-Z0-9_]+_(KEY|TOKEN|PASSWORD|NAME|ID|SECRET|FILE|MODEL)", k): env[k] = v
    return {k: v for k, v in env.items() if v}
KEYS = load_env()
SECRETS = sorted({v for v in KEYS.values() if len(v) >= 8}, key=len, reverse=True)

def scrub(s):
    for v in SECRETS:
        s = s.replace(v, "<KEY>")
        s = s.replace(urllib.parse.quote(v, safe=""), "<KEY>")
    return s

class SourceError(Exception):
    def __init__(self, msg, status="error"):
        super().__init__(msg); self.status = status

class NoKey(SourceError):
    def __init__(self, name): super().__init__(f"missing key {name}", "nokey")

def key(name):
    v = KEYS.get(name)
    if not v: raise NoKey(name)
    return v

QUOTA_WORDS = ("quota", "rate limit", "too many requests", "limit reached", "usage limit", "out of credits", "insufficient credits", "exceeded", "no credits", "credit")

def http(method, url, *, params=None, headers=None, json_body=None, data=None, files=None, ok_404=False, retries=1, timeout=TIMEOUT, as_text=False):
    h = {"User-Agent": UA, "Accept": "application/json, text/plain, */*"}
    if headers: h.update(headers)
    last = None
    for attempt in range(retries + 1):
        try:
            r = requests.request(method, url, params=params, headers=h, json=json_body, data=data, files=files, timeout=timeout)
        except requests.RequestException as e:
            last = SourceError(scrub(f"{type(e).__name__}: {e}")[:300]); time.sleep(1.5); continue
        if r.status_code == 404 and ok_404:
            return {"_not_found": True, "http_status": 404}
        if r.status_code == 429 or (r.status_code in (402, 403) and any(w in r.text.lower() for w in QUOTA_WORDS)):
            raise SourceError(f"HTTP {r.status_code} quota/rate-limit: {scrub(r.text[:200])}", "quota")
        if r.status_code >= 500 and attempt < retries:
            time.sleep(2); last = SourceError(f"HTTP {r.status_code}"); continue
        if r.status_code >= 400:
            raise SourceError(f"HTTP {r.status_code}: {scrub(r.text[:250])}", "error")
        if as_text: return r.text
        try:
            return r.json()
        except ValueError:
            raise SourceError(f"non-JSON response: {scrub(r.text[:200])}")
    raise last or SourceError("failed")

import threading
_ABS_LOCK = threading.Lock()
def GET(url, **kw):
    if "abstractapi.com" in url:
        with _ABS_LOCK:
            time.sleep(1.1)
            return http("GET", url, **kw)
    return http("GET", url, **kw)
def POST(url, **kw): return http("POST", url, **kw)

# ---------------------------------------------------------------- shared helpers
def md5(s): return hashlib.md5(s.strip().lower().encode()).hexdigest()
def sha256(s): return hashlib.sha256(s.strip().lower().encode()).hexdigest()

def serper(q, num=10):
    """Serper free tier rejects quoted tokens that look like domains ("name.name"): retry unquoted. Callers/pivot logic post-filter on the exact string."""
    h = {"X-API-KEY": key("SERPER_KEY"), "Content-Type": "application/json"}
    try:
        return POST("https://google.serper.dev/search", headers=h, json_body={"q": q, "num": num})
    except SourceError as e:
        if "pattern not allowed" not in str(e): raise
        d = POST("https://google.serper.dev/search", headers=h, json_body={"q": q.replace('"', ""), "num": num})
        d["_quote_fallback"] = True
        return d

def serpapi(q, num=10):
    return GET("https://serpapi.com/search.json", params={"engine": "google", "q": q, "num": num, "api_key": key("SERPAPI_KEY")})

def hudson(kind, value):
    return GET(f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-{kind}", params={kind: value}, ok_404=True)

def cats(items, f, n=0): return [f(x) for x in items][: (n or None)]


# ---------------------------------------------------------------- registry
SOURCES = []   # dicts: name, types, keys, phase, fn, summ
def source(types, name, keys=(), phase=1, summ=None):
    types = (types,) if isinstance(types, str) else tuple(types)
    def deco(fn):
        SOURCES.append({"name": name, "types": types, "keys": list(keys), "phase": phase, "fn": fn, "summ": summ})
        return fn
    return deco

class Ctx:
    def __init__(self, typ, value, opts):
        self.type, self.v, self.opts, self.results = typ, value.strip(), opts or {}, {}
        v = self.v
        digits = re.sub(r"\D", "", v)
        if len(digits) == 10: digits = "1" + digits
        self.digits, self.e164 = digits, "+" + digits
        self.forms = [self.e164]
        if digits.startswith("1") and len(digits) == 11:
            a, b, c = digits[1:4], digits[4:7], digits[7:]
            self.forms += [f"{a}-{b}-{c}", f"({a}) {b}-{c}", f"{a}.{b}.{c}", f"{a}{b}{c}", f"1-{a}-{b}-{c}", f"+1 {a} {b} {c}"]
        self.email = v.lower(); self.local, _, self.dom = self.email.partition("@")
        self.ip = v
        self.domain = re.sub(r"^https?://", "", v.lower()).split("/")[0]
        self.user = v.lstrip("@"); self.name = v; self.q = v
        m = re.match(r"^\s*(-?\d+(?:\.\d+)?)\s*[, ]\s*(-?\d+(?:\.\d+)?)\s*$", v)
        self.latlon = (m.group(1), m.group(2)) if m else None

def gh_headers():
    h = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if KEYS.get("GITHUB_TOKEN"): h["Authorization"] = f"Bearer {KEYS['GITHUB_TOKEN']}"
    return h

def opencage(q, **kw):
    p = {"q": q, "key": key("OPENCAGE_KEY"), "no_annotations": 0, "limit": 5}; p.update(kw)
    return GET("https://api.opencagedata.com/geocode/v1/json", params=p)

def basic(user, pw):
    import base64
    return "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()

# ---------------------------------------------------------------- summarising
def flat(d, prefix="", out=None, depth=0):
    out = {} if out is None else out
    if isinstance(d, dict):
        for k, v in d.items():
            if depth < 3: flat(v, f"{prefix}{k}.", out, depth + 1)
    elif isinstance(d, list):
        if d and all(not isinstance(x, (dict, list)) for x in d): out[prefix[:-1]] = ", ".join(map(str, d[:15])) + (" …" if len(d) > 15 else "")
        else: out[prefix[:-1]] = f"[{len(d)} items]"
    else:
        out[prefix[:-1]] = d
    return out

def trunc(x, n=140):
    s = str(x).replace("\n", " ")
    return s if len(s) <= n else s[: n - 1] + "…"

def md_flat(d, limit=40):
    rows = [(k, v) for k, v in flat(d).items() if v not in (None, "", [], {}) ]
    return "\n".join(f"- **{k}**: {trunc(v)}" for k, v in rows[:limit]) + (f"\n- … ({len(rows)-limit} more fields in raw JSON)" if len(rows) > limit else "")

def md_search(d, n=8):
    items = d.get("organic") or d.get("organic_results") or []
    lines = []
    for it in items[:n]:
        lines.append(f"- [{trunc(it.get('title',''),90)}]({it.get('link')}) — {trunc(it.get('snippet',''),160)}")
    if not items: lines.append("- no organic results")
    extra = d.get("knowledgeGraph") or d.get("knowledge_graph")
    if extra: lines.append(f"- knowledge graph: {trunc(json.dumps(extra), 200)}")
    return "\n".join(lines)

def summarize(name, d):
    for src in SOURCES:
        if src["name"] == name and src.get("summ"):
            try: return src["summ"](d)
            except Exception as e: return f"- (custom summarizer error {type(e).__name__}; see raw JSON)"
    if isinstance(d, dict) and d.get("_not_found"): return "- no record found (HTTP 404)"
    try:
        if name.startswith(("serper", "serpapi")) and isinstance(d, dict): return md_search(d)
        if name.startswith("hudsonrock") and isinstance(d, dict):
            st = d.get("stealers")
            if st is not None:
                lines = [f"- {trunc(d.get('message',''),200)}", f"- stealer infections: {len(st)}"]
                for s in st[:5]:
                    lines.append(f"  - {s.get('date_compromised','?')[:10]} {s.get('stealer_family')} on {s.get('operating_system')} (computer: {s.get('computer_name')}, ip: {s.get('ip')}); top logins: {trunc(s.get('top_logins'),100)}")
                return "\n".join(lines)
            if "total" in d:
                return f"- total compromised: {d.get('total')} (employees {d.get('employees')}, users {d.get('users')}, third parties {d.get('third_parties')})\n" + md_flat({k: v for k, v in d.items() if k not in ('data','logo')}, 10)
        if name == "crtsh": return f"- {d['cert_count']} certificates; {len(d['unique_names'])} unique names\n" + "\n".join(f"  - {n}" for n in d["unique_names"][:40])
        if name.startswith("xposedornot_breaches") and isinstance(d, dict):
            b = [x for g in d.get("breaches", []) for x in (g if isinstance(g, list) else [g])]
            return f"- {len(b)} breaches: " + ", ".join(b[:60]) if b else "- no breaches listed"
        if name == "leakcheck_public" and isinstance(d, dict):
            if d.get("success") is False: return "- not found in LeakCheck's public index"
            srcs = d.get("sources", [])
            return f"- found in {d.get('found')} leak records; exposed fields: {', '.join(d.get('fields', []))}\n- sample sources: " + ", ".join(f"{s['name']} ({s.get('date')})" for s in srcs[:20])
        if name == "dnsdumpster" and isinstance(d, dict):
            lines = []
            for rec in ("a", "ns", "mx", "txt", "cname"):
                items = d.get(rec) or []
                if items: lines.append(f"- {rec.upper()}: {len(items)} records")
            for h in (d.get("a") or [])[:30]:
                ips = ", ".join(i.get("ip", "") for i in h.get("ips", []))
                lines.append(f"  - {h.get('host')} → {ips}")
            return "\n".join(lines) or md_flat(d, 20)
        if name.startswith("bevigil") and isinstance(d, dict):
            subs = d.get("subdomains") or d.get("urls") or []
            return f"- {len(subs)} entries\n" + "\n".join(f"  - {s}" for s in subs[:30])
        if name == "github_user" and isinstance(d, dict) and d.get("profile"):
            p = d["profile"]
            if p.get("_not_found"): return "- no such GitHub user"
            base = md_flat({k: p.get(k) for k in ("login","name","company","blog","location","email","bio","twitter_username","public_repos","followers","created_at")})
            em = d.get("emails_seen_in_public_push_events")
            return base + (f"\n- **emails in public push events**: {trunc(em, 300)}" if em else "") + "\n- recent repos: " + ", ".join(r["full_name"] for r in d.get("repos_recent", [])[:8])
        if name.startswith("github_commit_search"):
            items = d.get("items", [])
            lines = [f"- {d.get('total_count',0)} commits"]
            for c in items[:8]:
                lines.append(f"  - {c['repository']['full_name']}: {trunc(c['commit']['message'],70)} (author: {c['commit']['author'].get('name')} <{c['commit']['author'].get('email')}>)")
            return "\n".join(lines)
        if name.startswith("github_user_search"):
            return f"- {d.get('total_count',0)} users\n" + "\n".join(f"  - {u['login']} {u['html_url']}" for u in d.get("items", [])[:10])
        if name.startswith("stackexchange_users"):
            return f"- {len(d.get('items', []))} users (quota remaining {d.get('quota_remaining')})\n" + "\n".join(f"  - {u.get('display_name')} rep {u.get('reputation')} {u.get('location','')} {u.get('link')}" for u in d.get("items", [])[:10])
        if name == "site_probe":
            cf = d.get("confirmed_exists", []); uc = [x for x in d.get("unreliable_check_items", []) if x.get("confirmed")]
            lines = [f"- **confirmed ({len(cf)})** (public existence check, or the exact handle is named in the page title/description):"] + [f"  - {x['site']}: {x['url']} - \"{x.get('title','')[:70]}\" [{x.get('method','')}]" for x in cf]
            lines.append(f"- probe-only ({len(d.get('likely_exists', []))}): 200 and differs from a control handle, but nothing names the user: " + ", ".join(x['site'] for x in d.get("likely_exists", [])))
            if uc: lines.append(f"- 200-for-anyone sites whose title still names the user ({len(uc)}): " + ", ".join(x['site'] for x in uc))
            lines.append(f"- unverifiable ({len(d.get('unverifiable', []))}): generic page or login wall for every handle, no public check, so a 200 means nothing: " + ", ".join(d.get("unverifiable", [])))
            lines.append(f"- unreliable checks: {', '.join(d['unreliable_check'])}")
            lines.append(f"- not found/blocked: {', '.join(d['not_found_or_blocked'])}")
            return "\n".join(lines)
        if name.startswith("opencage") and isinstance(d, dict):
            lines = [f"- total results: {d.get('total_results')}"]
            for r in d.get("results", [])[:5]:
                c = r.get("components", {}); g = r.get("geometry", {})
                lines.append(f"  - {r.get('formatted')} (conf {r.get('confidence')}, {g.get('lat')},{g.get('lng')}, tz {r.get('annotations',{}).get('timezone',{}).get('name')})")
            return "\n".join(lines)
        if name == "pdl_person_enrich" and isinstance(d, dict) and d.get("data"):
            p = d["data"]; keep = ("full_name","gender","birth_year","job_title","job_company_name","location_name","linkedin_url","facebook_url","twitter_url","github_url","emails","phone_numbers","mobile_phone","skills","education","experience")
            lk = d.get('likelihood') or 0
            warn = " ⚠ LOW-CONFIDENCE match - verify before relying on it" if lk < 6 else ""
            return f"- likelihood {lk}/10{warn}\n" + md_flat({k: p.get(k) for k in keep}, 30)
        if name.startswith("leaklookup") and isinstance(d, dict):
            m = d.get("message")
            if isinstance(m, dict):
                hits = {k: v for k, v in m.items() if v}
                return f"- {len(hits)} of {len(m)} databases hit: " + ", ".join(hits) if hits else f"- no hits in {len(m)} databases checked"
            return f"- {trunc(m, 200)}"
        if name == "wpscan": return md_flat(d, 30)
        if name == "dns_records": return "\n".join(f"- **{k}**: {trunc(v, 300)}" for k, v in d.items() if v)
        if isinstance(d, (dict, list)): return md_flat(d if isinstance(d, dict) else {"items": d})
    except Exception as e:
        return f"- (summary formatter error {type(e).__name__}; see raw JSON)\n" + md_flat(d if isinstance(d, dict) else {"data": d}, 20)
    return f"- {trunc(d, 300)}"



# ---------------------------------------------------------------- public-records helpers
US_STATES = {"alabama": "AL", "alaska": "AK", "arizona": "AZ", "arkansas": "AR", "california": "CA", "colorado": "CO", "connecticut": "CT", "delaware": "DE", "florida": "FL", "georgia": "GA", "hawaii": "HI", "idaho": "ID",
 "illinois": "IL", "indiana": "IN", "iowa": "IA", "kansas": "KS", "kentucky": "KY", "louisiana": "LA", "maine": "ME", "maryland": "MD", "massachusetts": "MA", "michigan": "MI", "minnesota": "MN", "mississippi": "MS",
 "missouri": "MO", "montana": "MT", "nebraska": "NE", "nevada": "NV", "new hampshire": "NH", "new jersey": "NJ", "new mexico": "NM", "new york": "NY", "north carolina": "NC", "north dakota": "ND", "ohio": "OH",
 "oklahoma": "OK", "oregon": "OR", "pennsylvania": "PA", "rhode island": "RI", "south carolina": "SC", "south dakota": "SD", "tennessee": "TN", "texas": "TX", "utah": "UT", "vermont": "VT", "virginia": "VA",
 "washington": "WA", "west virginia": "WV", "wisconsin": "WI", "wyoming": "WY", "district of columbia": "DC"}
def parse_loc(loc):
    """'Asheboro, NC' / 'Asheboro NC' / 'Asheboro, North Carolina' / 'NC' -> (city or None, 'NC' or None)."""
    if not loc: return None, None
    s = loc.strip().strip(",")
    m = re.match(r"^(?:(.*?)[,\s]+)?([A-Za-z]{2})$", s)
    if m and m.group(2).upper() in US_STATES.values(): return (m.group(1) or "").strip() or None, m.group(2).upper()
    low = s.lower()
    for name, ab in sorted(US_STATES.items(), key=lambda kv: -len(kv[0])):
        if low == name or low.endswith(" " + name) or low.endswith("," + name):
            city = s[: len(s) - len(name)].strip(" ,")
            return city or None, ab
    return s, None

def name_parts(name):
    """'Jane Doe' / 'Doe, Jane' / 'Jane M. Doe' -> (first, last)."""
    n = re.sub(r"\s+", " ", name.strip())
    if "," in n:
        last, _, first = n.partition(","); return first.strip().split(" ")[0], last.strip()
    p = [x for x in n.split(" ") if x]
    return (p[0], p[-1]) if len(p) >= 2 else (p[0] if p else "", "")

def socrata_headers():
    h = {"Accept": "application/json"}
    if KEYS.get("SOCRATA_APP_TOKEN"): h["X-App-Token"] = KEYS["SOCRATA_APP_TOKEN"]
    return h

def socrata_discover(q, domain=None, limit=10, only="dataset"):
    """Discovery API: find datasets across Socrata portals (api.us.socrata.com/api/catalog/v1)."""
    p = {"q": q, "limit": limit, "only": only}
    if domain: p["domains"] = domain
    d = GET("https://api.us.socrata.com/api/catalog/v1", params=p, headers=socrata_headers())
    return {"total": d.get("resultSetSize"), "datasets": [{"name": r["resource"].get("name"), "id": r["resource"].get("id"), "domain": r["metadata"].get("domain"), "updated": r["resource"].get("updatedAt", "")[:10],
             "columns": (r["resource"].get("columns_name") or [])[:12], "link": r.get("link"), "description": (r["resource"].get("description") or "")[:160]} for r in d.get("results", [])]}

def socrata_query(domain, dataset_id, where=None, q=None, select=None, limit=25, order=None):
    """Query one dataset through SODA: https://<domain>/resource/<id>.json  ($where is SoQL; $q is full-text)."""
    p = {"$limit": limit}
    if where: p["$where"] = where
    if q: p["$q"] = q
    if select: p["$select"] = select
    if order: p["$order"] = order
    return GET(f"https://{domain}/resource/{dataset_id}.json", params=p, headers=socrata_headers())


def addr_pattern(addr):
    """'12 Oak Hill Cir, Springfield, IL 62701' -> regex for '12 oak hill' (house number + street name words, suffix ignored)."""
    if not addr: return None
    street = addr.split(",")[0].lower()
    street = re.sub(r"[^a-z0-9 ]", " ", street)
    w = [x for x in street.split() if x]
    if len(w) < 2 or not w[0].isdigit(): return None
    SUF = {"st", "street", "ave", "avenue", "rd", "road", "dr", "drive", "ln", "lane", "cir", "circle", "ct", "court", "blvd", "boulevard", "way", "pl", "place", "trl", "trail", "hwy", "pkwy"}
    name = [x for x in w[1:] if x not in SUF] or w[1:]
    return re.compile(r"\b" + re.escape(w[0]) + r"\s+" + r"\s+".join(re.escape(x) for x in name) + r"\b", re.I)

def addr_match(text, addr):
    p = addr_pattern(addr)
    return bool(p and text and p.search(re.sub(r"[^A-Za-z0-9 ]", " ", str(text))))
