import concurrent.futures as cf, re, random, string, requests, urllib.parse as up
from osintlib import source, GET, POST, key, hudson, serper, serpapi, gh_headers, SourceError, UA

T = "username"
PROBES = {
 "GitHub": "https://github.com/{u}", "GitLab": "https://gitlab.com/{u}", "Bitbucket": "https://bitbucket.org/{u}/", "Keybase": "https://keybase.io/{u}",
 "DEV.to": "https://dev.to/{u}", "Medium": "https://medium.com/@{u}", "Reddit": "https://www.reddit.com/user/{u}/", "HackerNews": "https://news.ycombinator.com/user?id={u}",
 "Docker Hub": "https://hub.docker.com/v2/users/{u}/", "npm": "https://www.npmjs.com/~{u}", "PyPI": "https://pypi.org/user/{u}/", "Replit": "https://replit.com/@{u}",
 "CodePen": "https://codepen.io/{u}", "Pastebin": "https://pastebin.com/u/{u}", "Steam": "https://steamcommunity.com/id/{u}", "Twitch": "https://www.twitch.tv/{u}",
 "YouTube": "https://www.youtube.com/@{u}", "TikTok": "https://www.tiktok.com/@{u}", "Instagram": "https://www.instagram.com/{u}/", "X/Twitter": "https://x.com/{u}",
 "Mastodon.social": "https://mastodon.social/@{u}", "SoundCloud": "https://soundcloud.com/{u}", "Flickr": "https://www.flickr.com/people/{u}", "Vimeo": "https://vimeo.com/{u}",
 "Behance": "https://www.behance.net/{u}", "Dribbble": "https://dribbble.com/{u}", "About.me": "https://about.me/{u}", "Gravatar": "https://gravatar.com/{u}",
 "Linktree": "https://linktr.ee/{u}", "Patreon": "https://www.patreon.com/{u}", "Chess.com": "https://api.chess.com/pub/player/{u}", "Lichess": "https://lichess.org/api/user/{u}",
 "TryHackMe": "https://tryhackme.com/p/{u}", "HackTheBox": "https://app.hackthebox.com/users/{u}", "LeetCode": "https://leetcode.com/u/{u}/", "Telegram": "https://t.me/{u}",
 "Pinterest": "https://www.pinterest.com/{u}/", "Spotify": "https://open.spotify.com/user/{u}", "Fiverr": "https://www.fiverr.com/{u}", "Wikipedia": "https://en.wikipedia.org/wiki/User:{u}",
 "Etsy": "https://www.etsy.com/people/{u}", "ProductHunt": "https://www.producthunt.com/@{u}", "HuggingFace": "https://huggingface.co/{u}", "Kaggle": "https://www.kaggle.com/{u}",
 "Archive.org": "https://archive.org/details/@{u}", "Venmo": "https://account.venmo.com/u/{u}", "CashApp": "https://cash.app/${u}", "Snapchat": "https://www.snapchat.com/add/{u}",
}
def _probe(tpl, u):
    try:
        r = requests.get(tpl.format(u=up.quote(u)), headers={"User-Agent": UA}, timeout=15, allow_redirects=True)
        m = re.search(r"<title[^>]*>([^<]{0,120})", r.text, re.I); d = re.search(r'<meta[^>]+(?:property="og:description"|name="description")[^>]+content="([^"]{0,200})"', r.text, re.I)
        return {"status": r.status_code, "len": len(r.text), "title": (m.group(1).strip() if m else ""), "desc": (d.group(1).strip() if d else "")}
    except requests.RequestException as e: return {"status": None, "error": type(e).__name__}

# ---- reliable existence checks (public oEmbed / JSON / XML endpoints) used instead of page scraping -------------------------
def _get(url, **kw):
    try: return requests.get(url, headers={"User-Agent": UA}, timeout=15, **kw)
    except requests.RequestException: return None
def _chk_tiktok(u):
    r = _get(f"https://www.tiktok.com/oembed?url=https://www.tiktok.com/@{up.quote(u)}")
    if r is None or r.status_code not in (200, 400): return None
    return (r.status_code == 200, (r.json().get("title", "") if r.status_code == 200 else ""))
def _chk_steam(u):
    r = _get(f"https://steamcommunity.com/id/{up.quote(u)}?xml=1")
    if r is None or r.status_code != 200: return None
    return ("<steamID64>" in r.text, (re.search(r"<steamID><!\[CDATA\[(.*?)\]\]>", r.text) or [None, ""])[1])
def _chk_mastodon(u):
    r = _get(f"https://mastodon.social/api/v1/accounts/lookup?acct={up.quote(u)}")
    if r is None or r.status_code not in (200, 404): return None
    return (r.status_code == 200, r.json().get("display_name", "") if r.status_code == 200 else "")
def _chk_telegram(u):
    r = _get(f"https://t.me/{up.quote(u)}")
    if r is None or r.status_code != 200: return None
    m = re.search(r'<meta property="og:title" content="([^"]*)"', r.text)
    return ("tgme_page_title" in r.text, m.group(1) if m else "")
def _chk_hn(u):
    r = _get(f"https://hacker-news.firebaseio.com/v0/user/{up.quote(u)}.json")
    if r is None or r.status_code != 200: return None
    return (r.text.strip() != "null", "")
def _chk_gitlab(u):
    r = _get(f"https://gitlab.com/api/v4/users?username={up.quote(u)}")
    if r is None or r.status_code != 200: return None
    j = r.json(); return (bool(j), j[0].get("name", "") if j else "")
CHECKERS = {"TikTok": _chk_tiktok, "Steam": _chk_steam, "Mastodon.social": _chk_mastodon, "Telegram": _chk_telegram, "HackerNews": _chk_hn, "GitLab": _chk_gitlab}
# sites that return the same generic page (or a login wall / bot challenge) for every handle and have no cheap public check:
# a 200 there is NOT evidence, so they go to an "unverifiable" bucket instead of counting as probe-only hits.
UNVERIFIABLE = {"Instagram", "Spotify", "Twitch", "Replit", "Reddit", "PyPI", "Medium", "Kaggle"}  # Kaggle: bot challenge page
# reliable, cheap subset used for generated-variant probing (checker-verified or title-confirmed)
VARIANT_SITES = ["GitHub", "X/Twitter", "Pinterest", "Snapchat", "Venmo", "SoundCloud", "TikTok", "Steam", "Mastodon.social", "GitLab", "Telegram", "HackerNews"]
_CTRL = {}

def probe_handle(u, sites=None):
    """Probe one handle. Returns dict with confirmed_exists (checker-verified, or exact handle named in page title/description), likely_exists
    (200 and differs from a control handle, but nothing names the user = probe-only), unverifiable, unreliable_check, not_found_or_blocked."""
    sites = [s for s in (sites or PROBES) if s in PROBES]; ul = u.lower()
    out = {"confirmed_exists": [], "likely_exists": [], "unreliable_check": [], "unreliable_check_items": [], "unverifiable": [], "not_found_or_blocked": []}
    ctrl = "zz" + "".join(random.choice(string.ascii_lowercase) for _ in range(14))
    def named(x):
        blob = (x.get("title", "") + " " + x.get("desc", "")).lower(); return ul in blob
    def one(n):
        url = PROBES[n].format(u=up.quote(u))
        if n in CHECKERS:
            res = CHECKERS[n](u)
            if res is None: return n, "blocked", None
            return n, ("confirmed" if res[0] else "absent"), {"site": n, "url": url, "title": res[1], "desc": "", "method": "public check"}
        if n in UNVERIFIABLE: return n, "unverifiable", {"site": n, "url": url}
        t = _probe(PROBES[n], u)
        if n not in _CTRL: _CTRL[n] = _probe(PROBES[n], ctrl)
        k = _CTRL[n]
        x = {"site": n, "url": url, "title": t.get("title", ""), "desc": t.get("desc", ""), "method": "page title"}
        if t.get("status") == 200 and k.get("status") == 200:
            x["confirmed"] = named(x); return n, ("unreliable" if abs(t["len"] - k["len"]) < 60 else ("confirmed" if x["confirmed"] else "likely")), x
        if t.get("status") == 200: return n, ("confirmed" if named(x) else "likely"), x
        return n, "absent", x
    with cf.ThreadPoolExecutor(12) as ex:
        for n, kind, x in ex.map(one, sites):
            if kind == "confirmed": out["confirmed_exists"].append(x)
            elif kind == "likely": out["likely_exists"].append(x)
            elif kind == "unreliable":
                out["unreliable_check"].append(n); out["unreliable_check_items"].append(dict(x, confirmed=named(x)))
            elif kind == "unverifiable": out["unverifiable"].append(n)
            else: out["not_found_or_blocked"].append(n)
    return out

import osintlib as _L
_L.probe_handle = probe_handle; _L.VARIANT_SITES = VARIANT_SITES

@source(T, "site_probe")
def _(c):
    r = probe_handle(c.user)
    r["likely_exists"] = r["likely_exists"]   # kept for backwards compatibility of the report format: probe-only hits
    return r

@source(T, "github_user")
def _(c):
    u = c.user
    out = {"profile": GET(f"https://api.github.com/users/{u}", headers=gh_headers(), ok_404=True)}
    if out["profile"].get("_not_found"): return out
    out["orgs"] = GET(f"https://api.github.com/users/{u}/orgs", headers=gh_headers())
    out["repos_recent"] = [{k: r.get(k) for k in ("full_name", "description", "language", "pushed_at", "fork", "stargazers_count")} for r in GET(f"https://api.github.com/users/{u}/repos", params={"sort": "pushed", "per_page": 15}, headers=gh_headers())]
    try:
        emails = {}
        for e in GET(f"https://api.github.com/users/{u}/events/public", params={"per_page": 100}, headers=gh_headers()):
            for cm in (e.get("payload") or {}).get("commits", []) or []:
                a = cm.get("author") or {}
                if a.get("email"): emails.setdefault(a["email"], a.get("name"))
        out["emails_seen_in_public_push_events"] = emails
    except SourceError as e: out["events_error"] = str(e)
    return out

@source(T, "github_user_search")
def _(c): return GET("https://api.github.com/search/users", params={"q": f"{c.user} in:login"}, headers=gh_headers())

@source(T, "stackexchange_users", keys=["STACKEXCHANGE_KEY"])
def _(c): return GET("https://api.stackexchange.com/2.3/users", params={"inname": c.user, "site": "stackoverflow", "pagesize": 20, "key": key("STACKEXCHANGE_KEY")})

@source(T, "stackexchange_network_accounts", keys=["STACKEXCHANGE_KEY"])
def _(c):
    users = GET("https://api.stackexchange.com/2.3/users", params={"inname": c.user, "site": "stackoverflow", "pagesize": 5, "key": key("STACKEXCHANGE_KEY")})
    ex = [x for x in users.get("items", []) if x.get("display_name", "").lower() == c.user.lower()]
    if not ex: return {"note": "no exact display_name match on StackOverflow"}
    return GET(f"https://api.stackexchange.com/2.3/users/{ex[0].get('account_id')}/associated", params={"key": key("STACKEXCHANGE_KEY")})

@source(T, "hudsonrock_username")
def _(c): return hudson("username", c.user)

@source(T, "gravatar_username")
def _(c): return GET(f"https://en.gravatar.com/{up.quote(c.user)}.json", ok_404=True)

@source(T, "keybase")
def _(c):
    if not re.fullmatch(r"[A-Za-z0-9_]{2,16}", c.user): return {"skipped": True, "reason": "not a valid Keybase username format"}
    return GET("https://keybase.io/_/api/1.0/user/lookup.json", params={"usernames": c.user, "fields": "basics,profile,proofs_summary,cryptocurrency_addresses"})

@source(T, "leakcheck_public")
def _(c): return GET("https://leakcheck.io/api/public", params={"check": c.user})

@source(T, "leaklookup_username", keys=["LEAKLOOKUP_KEY"])
def _(c): return POST("https://leak-lookup.com/api/search", data={"key": key("LEAKLOOKUP_KEY"), "type": "username", "query": c.user})

@source(T, "serper_web", keys=["SERPER_KEY"])
def _(c): return serper(f'"{c.user}"')

@source(T, "serpapi_web", keys=["SERPAPI_KEY"])
def _(c): return serpapi(f'"{c.user}" -site:github.com')
