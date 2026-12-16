"""Pivot extraction: pull new identifiers (emails, phones, usernames, domains, IPs, names) out of source results."""
import ipaddress, json, re
from collections import defaultdict
import profileurl

EMAIL_RE = re.compile(r"(?<![\w.+-])[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24}(?![\w-])")
IPV4_RE = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])")
PHONE_RE = re.compile(r"(?<![\w.])(?:\+?1[ .-])?\(?[2-9]\d{2}\)?[ .-]\d{3}[ .-]\d{4}(?![\w])|(?<![\w])\+[1-9]\d{9,14}(?![\w])")
URL_USER_RE = [  # profile URLs -> username
    re.compile(r"https?://(?:www\.)?github\.com/([A-Za-z0-9-]{1,39})(?:[/?#\"' ]|$)"),
    re.compile(r"https?://(?:www\.)?(?:twitter|x)\.com/([A-Za-z0-9_]{1,15})(?:[/?#\"' ]|$)"),
    re.compile(r"https?://(?:www\.)?instagram\.com/([A-Za-z0-9_.]{1,30})(?:[/?#\"' ]|$)"),
    re.compile(r"https?://(?:www\.)?(?:reddit\.com/(?:user|u)|keybase\.io|gitlab\.com|dev\.to|medium\.com/@|tiktok\.com/@|youtube\.com/@|t\.me|linktr\.ee|about\.me)/?([A-Za-z0-9_.-]{2,40})(?:[/?#\"' ]|$)"),
]
SKIP_SOURCES = {"site_probe", "reverse_dns", "sunrise_sunset", "opencage", "nominatim_reverse", "nominatim_search", "opencage_reverse_of_ip_coords"}
BREACH_PREFIXES = ("xposedornot", "leakcheck", "leaklookup", "hudsonrock", "abstract_email", "ipqualityscore_email", "mailboxvalidator", "hunter_verifier", "whoisxml_email", "intelx", "emailrep")  # no domain pivots from breach-site lists   # results we generated ourselves / no identifiers
USER_KEYS = {"login", "username", "screen_name", "user_name", "handle", "preferred_username", "profile_name"}
NAME_KEYS = {"full_name", "displayname", "display_name", "real_name", "person_name"}
PHONE_KEYS = {"phone", "phones", "phone_number", "phone_numbers", "mobile_phone", "mobile", "telephone", "tel"}
DOMAIN_KEYS = {"blog", "website", "url", "homepage", "company_url", "domain", "personal_website"}

ROLE_LOCAL_RE = re.compile(r"abuse|arin|ripe|apnic|noc$|noc[-_.]|hostmaster|dns-?admin|netops|network-|nsadmin|registrar|postmaster|spam|domains?$|whois|tech(nical)?$|billing")
JUNK_EMAIL_LOCAL = {"cursoragent", "copilot", "claude", "github-actions", "dependabot", "devin-ai-integration", "renovate", "web-flow", "noreply", "no-reply", "donotreply", "do-not-reply", "postmaster", "hostmaster", "webmaster", "abuse", "root", "mailer-daemon", "bounce", "bounces",
                    "security", "privacy", "legal", "admin", "administrator", "support", "info", "contact", "sales", "help", "hello", "test", "user", "email", "name", "you", "your", "example", "someone", "me", "john.doe", "jane.doe"}
JUNK_DOMAINS = {"cursor.com", "anthropic.com", "noreply.github.com", "example.com", "example.org", "example.net", "example.edu", "test.com", "localhost", "invalid", "domain.com", "email.com", "yourdomain.com", "mydomain.com", "sentry.io", "w3.org", "schema.org",
                "users.noreply.github.com", "noreply.github.com", "wixpress.com", "godaddy.com", "namecheap.com", "cloudflare.com", "amazonaws.com", "googleusercontent.com"}
BIG_PROVIDERS = {"blogspot.com", "blogger.com", "github.io", "herokuapp.com", "vercel.app", "netlify.app", "pages.dev", "workers.dev", "wixsite.com", "weebly.com", "tumblr.com", "myshopify.com", "shopify.com", "cloudfront.net", "azurewebsites.net", "appspot.com", "firebaseapp.com", "web.app", "000webhostapp.com", "wordpress.com", "typepad.com", "livejournal.com", "substack.com", "carrd.co", "notion.site", "gmx.net", "gmx.de", "mail.ru", "qq.com", "163.com", "126.com", "rediffmail.com", "comcast.net", "att.net", "sbcglobal.net", "verizon.net", "cox.net", "charter.net", "bellsouth.net", "earthlink.net", "protonmail.ch", "pm.me", "hey.com", "fastmail.com", "tutanota.com", "lemon8-app.com", "tiktok.com", "snapchat.com", "pinterest.com", "soundcloud.com", "spotify.com", "steampowered.com", "google.com", "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com", "microsoft.com", "office365.com", "yahoo.com", "ymail.com", "aol.com", "icloud.com", "me.com",
                 "apple.com", "protonmail.com", "proton.me", "amazon.com", "facebook.com", "twitter.com", "x.com", "github.com", "linkedin.com", "wikipedia.org", "youtube.com", "cloudflare.net", "akamai.net",
                 "akamaiedge.net", "fastly.net", "azure.com", "windows.net", "googlehosted.com", "mail.com", "gmx.com", "zoho.com", "yandex.com", "wordpress.com", "wordpress.org", "wix.com", "squarespace.com",
                 "reddit.com", "instagram.com", "pinterest.com", "medium.com", "archive.org", "mozilla.org", "gravatar.com", "bing.com", "duckduckgo.com", "t.me", "sslmate.com", "letsencrypt.org", "digicert.com",
                 "networksdb.io", "urlscan.io", "shodan.io", "censys.io", "censys.com", "abuseipdb.com", "virustotal.com", "alienvault.com", "greynoise.io", "ipinfo.io", "ipdata.co", "ip2location.io", "ipgeolocation.io", "whoisxmlapi.com", "hostio.com", "host.io", "pulsedive.com", "leakix.net", "hudsonrock.com", "gitlab.com", "bitbucket.org", "stackoverflow.com", "stackexchange.com", "keybase.io", "dev.to", "npmjs.com", "pypi.org", "docker.com", "hub.docker.com", "huggingface.co", "kaggle.com", "tiktok.com", "twitch.tv", "steamcommunity.com", "spotify.com", "soundcloud.com", "vimeo.com", "flickr.com", "behance.net", "dribbble.com", "patreon.com", "linktr.ee", "about.me", "fiverr.com", "etsy.com", "producthunt.com", "replit.com", "codepen.io", "pastebin.com", "news.ycombinator.com", "ycombinator.com", "mastodon.social", "telegram.org", "snapchat.com", "venmo.com", "cash.app", "tryhackme.com", "hackthebox.com", "leetcode.com", "chess.com", "lichess.org", "w3.org", "dns.google", "opendns.com", "level3.net", "he.net", "ns1.com", "awsdns.com"}
BAD_TLDS = {"png", "jpg", "jpeg", "gif", "svg", "webp", "js", "css", "ico", "woff", "woff2", "ttf", "map", "json", "xml", "html", "php", "pdf", "txt", "zip", "gz", "exe", "dll", "local", "internal", "lan", "arpa", "onion", "test", "example", "invalid"}
# static CIDRs of CDNs / big clouds / public resolvers - not interesting as pivot targets
PROVIDER_NETS = [ipaddress.ip_network(n) for n in (
    "1.1.1.0/24", "1.0.0.0/24", "8.8.8.0/24", "8.8.4.0/24", "9.9.9.0/24", "208.67.222.0/24", "208.67.220.0/24",
    "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "162.158.0.0/15", "188.114.96.0/20", "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "197.234.240.0/22", "198.41.128.0/17", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "131.0.72.0/22",
    "151.101.0.0/16", "199.232.0.0/16", "146.75.0.0/16",
    "13.32.0.0/12", "13.224.0.0/14", "52.84.0.0/15", "54.192.0.0/12", "3.0.0.0/9", "18.0.0.0/8", "34.0.0.0/8", "35.0.0.0/8", "52.0.0.0/10", "54.0.0.0/8",
    "142.250.0.0/15", "172.217.0.0/16", "216.58.192.0/19", "74.125.0.0/16", "64.233.160.0/19", "209.85.128.0/17", "172.253.0.0/16", "108.177.0.0/17", "173.194.0.0/16", "142.251.0.0/16",
    "20.0.0.0/8", "40.64.0.0/10", "13.64.0.0/11", "104.40.0.0/13", "23.32.0.0/11", "23.192.0.0/11", "184.24.0.0/13", "2.16.0.0/13", "104.64.0.0/10", "192.0.78.0/24", "185.199.108.0/22", "140.82.112.0/20", "192.30.252.0/22",
    "69.171.224.0/19", "31.13.24.0/21", "157.240.0.0/16", "17.0.0.0/8", "199.59.148.0/22", "162.159.0.0/16", "76.76.21.0/24", "75.2.0.0/17", "99.83.128.0/17")]

def reg_domain(h):
    h = h.lower().strip(".")
    parts = h.split(".")
    if len(parts) <= 2: return h
    if parts[-2] in {"co", "com", "org", "net", "gov", "ac", "edu"} and len(parts[-1]) == 2: return ".".join(parts[-3:])
    return ".".join(parts[-2:])

def norm(typ, v):
    v = v.strip()
    if typ == "email": return v.lower()
    if typ == "domain": return re.sub(r"^https?://", "", v.lower()).split("/")[0].strip(".")
    if typ == "phone":
        d = re.sub(r"\D", "", v); d = "1" + d if len(d) == 10 else d; return "+" + d
    if typ == "username": return v.lstrip("@").lower()
    if typ == "name": return re.sub(r"\s+", " ", v).title()
    if typ == "social_profile_url":
        parsed = profileurl.parse_profile_url(v)
        return parsed.get("canonical") or v.strip()
    return v

def good_email(e):
    """A complete address. `user@` and `user@schools` (no dotted domain) are truncated snippets, not addresses."""
    e = (e or "").strip().lower()
    if e.count("@") != 1: return False
    local, _, dom = e.partition("@")
    if not local or local.startswith(".") or local.endswith(".") or ".." in local or ".." in dom: return False
    if not re.fullmatch(r"[a-z0-9._%+-]{1,64}", local): return False
    if not re.fullmatch(r"(?:[a-z0-9-]{1,63}\.)+[a-z]{2,24}", dom): return False
    if any(part.startswith("-") or part.endswith("-") for part in dom.split(".")): return False
    tld = dom.rsplit(".", 1)[-1]
    if tld in BAD_TLDS or dom in JUNK_DOMAINS or dom.endswith((".example.com", ".invalid")): return False
    base = local.split("+")[0]
    if base in JUNK_EMAIL_LOCAL or ROLE_LOCAL_RE.search(base) or re.fullmatch(r"[0-9a-f]{16,}", local) or re.search(r"\d{8,}", local) or local.startswith(("noreply", "no-reply", "donotreply")): return False
    if re.search(r"@\d+x\.", e) or "%" in e: return False
    return True

# Account sites Maigret and similar tools link to that are not already in BIG_PROVIDERS.
# A profile URL on one of these is the account, not the person's own website.
EXTRA_ACCOUNT_DOMAINS = {"duolingo.com", "discord.com", "discord.gg", "roblox.com", "strava.com", "goodreads.com", "letterboxd.com", "vk.com", "ok.ru", "weibo.com", "quora.com", "deviantart.com", "artstation.com", "xbox.com", "playstation.com", "epicgames.com", "slack.com", "last.fm", "mixcloud.com", "bandcamp.com", "itch.io", "codewars.com", "hackerrank.com", "ko-fi.com", "buymeacoffee.com", "paypal.com", "paypal.me", "upwork.com", "notion.so", "speedrun.com", "myanimelist.net", "fandom.com", "wattpad.com", "vsco.co", "tellonym.me", "genius.com", "trakt.tv", "anilist.co", "smule.com", "curiouscat.me", "linktr.ee", "beacons.ai", "solo.to", "bio.link", "carrd.co", "about.me", "t.me", "telegram.me", "telegram.dog"}
_PROFILE_PATH = re.compile(r"/(?:profile|profiles|users|user|u|channel|people|members|member|id)/[^/]+|/@", re.I)

def platform_domains():
    """Registrable domains of known profile hosts, shorteners, and other account sites."""
    hosts = list(EXTRA_ACCOUNT_DOMAINS)
    for row in profileurl.PLATFORMS:
        hosts.extend(row["hosts"])
    hosts.extend(profileurl.SHORTENERS)
    out = set()
    for host in hosts:
        host = host.lower().strip(".")
        if host.startswith("www."): host = host[4:]
        out.add(host)
        try: out.add(reg_domain(host))
        except Exception: pass
    return out

_PLATFORM_DOMAINS = None
def is_platform_domain(host):
    global _PLATFORM_DOMAINS
    if _PLATFORM_DOMAINS is None: _PLATFORM_DOMAINS = platform_domains()
    host = (host or "").lower().strip(".").split("/")[0]
    if host.startswith("www."): host = host[4:]
    if not host: return False
    if host in _PLATFORM_DOMAINS or host in BIG_PROVIDERS or host in JUNK_DOMAINS: return True
    try: rd = reg_domain(host)
    except Exception: return False
    return rd in _PLATFORM_DOMAINS or rd in BIG_PROVIDERS or rd in JUNK_DOMAINS

def good_domain(d):
    if not re.fullmatch(r"(?:[a-z0-9-]{1,63}\.)+[a-z]{2,24}", d): return False
    if d.rsplit(".", 1)[-1] in BAD_TLDS: return False
    if is_platform_domain(d): return False
    rd = reg_domain(d)
    return rd not in JUNK_DOMAINS and rd not in BIG_PROVIDERS and d not in JUNK_DOMAINS

def personal_domain(value):
    """Registrable domain of the target's own site, or None.

    A profile/account URL (known platform, big account site, or a /profile/ /user/ /@ path)
    is the account, not a personal domain, and must not be pivoted."""
    raw = str(value or "").strip()
    if not raw or raw.startswith("{") or len(raw) > 500: return None
    looks_url = "://" in raw or raw.startswith("//") or raw.startswith("www.") or "/" in raw
    if looks_url:
        parsed = profileurl.parse_profile_url(raw if "://" in raw or raw.startswith("//") else "https://" + raw)
        if parsed.get("error") or parsed.get("platform"): return None
        if _PROFILE_PATH.search(parsed.get("path") or ""): return None
        host = parsed.get("host") or ""
        if not host or is_platform_domain(host) or not good_domain(host): return None
        return reg_domain(host)
    d = norm("domain", raw)
    if not d or is_platform_domain(d) or not good_domain(d): return None
    return reg_domain(d)

def good_ip(ip):
    try: a = ipaddress.ip_address(ip)
    except ValueError: return False
    if not a.is_global or a.is_multicast: return False
    return not any(a in n for n in PROVIDER_NETS if n.version == a.version)

def good_phone(p):
    d = re.sub(r"\D", "", p)
    if not 10 <= len(d) <= 15: return False
    if d.startswith("1") and len(d) == 11 and (d[4:7] == "555" and d[7:9] == "01"): return False   # fictional 555-01xx
    if len(set(d)) < 4: return False
    return not d.startswith(("1800", "1888", "1877", "1866", "1855", "1844", "1833"))   # toll-free = business lines

def good_user(u):
    u = u.lower()
    if not 3 <= len(u) <= 39 or u in {"github", "gitlab", "twitter", "facebook", "google", "microsoft", "linkedin", "youtube", "instagram", "reddit", "wikipedia", "stackoverflow", "stackexchange", "home", "login", "signup", "explore", "search", "about", "settings", "help", "privacy", "terms", "share", "intent", "i", "hashtag", "watch", "channel", "user", "users", "pages", "orgs", "topics", "sponsors", "features", "pricing", "marketplace", "notifications", "pulls", "issues", "in", "company", "p", "reel", "reels", "explore", "feed", "groups", "events", "photo", "photos", "tag", "dashboard", "support", "security", "enterprise", "collections", "trending", "readme", "apps", "solutions", "resources", "customer-stories", "contact", "blog", "web-flow", "github-actions", "dependabot", "renovate", "ghost", "noreply", "root", "admin", "administrator", "webmaster", "postmaster", "info", "mail", "test", "unknown", "anonymous"}: return False
    if u.endswith(("[bot]", "-bot")) or u.startswith("dependabot"): return False
    return bool(re.fullmatch(r"[a-z0-9][a-z0-9_.-]*[a-z0-9]", u)) and not u.isdigit() and not re.search(r"-(arin|ripe|apnic|lacnic|afrinic)$", u)

def good_name(n):
    toks = n.split()
    return 2 <= len(toks) <= 5 and all(re.fullmatch(r"[A-Za-z][A-Za-z.'-]+", t) for t in toks) and not any(t.lower() in {"inc", "llc", "ltd", "corp", "support", "team", "admin", "unknown", "google", "github"} for t in toks)

NOWALK = {"version", "flags", "control", "unreliable_check", "error_reasons"}   # tool metadata / false-positive-control data: never identifiers
def _walk(obj, path, key=None):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in NOWALK: continue
            yield from _walk(v, f"{path}.{k}" if path else k, str(k).lower())
    elif isinstance(obj, list):
        for i, v in enumerate(obj[:300]): yield from _walk(v, f"{path}[{i}]", key)
    elif isinstance(obj, (str, int)) and not isinstance(obj, bool):
        yield path, key, str(obj)


FUZZY = {"github_user_search", "stackexchange_users"}   # fuzzy name/login matches = other people, except for exact-email searches
SEARCH_PREFIXES = ("serper", "serpapi", "tavily", "exa")
# list-style sources: they return many things loosely related to the target (reverse-IP, subdomain, cert, passive-DNS lists)
LIST_PREFIXES = ("sherlock", "maigret", "user_scanner", "holehe", "hostio", "urlscan", "otx_passive_dns", "crtsh", "certspotter", "wayback", "fullhunt", "dnsdumpster", "bevigil", "whoisxml_subdomains", "securitytrails_subdomains",
                 "virustotal_subdomains", "netlas", "zoomeye", "censys", "viewdns_reverse", "pulsedive", "otx", "leakix", "shodan_dns", "builtwith", "hybridanalysis", "networksdb", "onyphe", "criminalip", "grayhat")
MIN_CONF_DEFAULT = 60
CONF_STRUCT, CONF_LIST, CONF_SEARCH_NEAR, CONF_SEARCH_ITEM, CONF_SEARCH_NONE = 80, 40, 70, 40, 10

def ckey(typ, v):
    """Canonical dedupe key. Gmail ignores dots and +tags, so a.b@gmail.com == ab@gmail.com."""
    v = norm(typ, v)
    if typ == "email":
        l, _, d = v.partition("@")
        if d in ("gmail.com", "googlemail.com"): return l.split("+")[0].replace(".", "") + "@gmail.com"
        return l.split("+")[0] + "@" + d
    return v

def distinctive(local):
    """A local-part/username distinctive enough to search on its own (not a common word or short name)."""
    l = local.lower()
    if len(l) < 8 or l in JUNK_EMAIL_LOCAL: return False
    return bool(re.search(r"\d", l) or re.search(r"[._-]", l) or len(l) >= 12)

def needles_for(typ, val):
    v = val.strip()
    if typ == "email":
        out = [v.lower()]; l = v.split("@")[0].lower()
        if distinctive(l): out.append(l)
        return out
    if typ == "username": return [v.lstrip("@").lower()]
    if typ == "social_profile_url":
        parsed = profileurl.parse_profile_url(v)
        out = []
        if parsed.get("username"): out.append(parsed["username"].lower())
        if parsed.get("candidate_username"): out.append(parsed["candidate_username"].lower())
        if parsed.get("canonical"): out.append(parsed["canonical"].lower())
        return out or [v.lower()]
    if typ == "phone":
        d = re.sub(r"\D", "", v); d = d[1:] if len(d) == 11 and d.startswith("1") else d
        return [d] + ([f"{d[:3]}-{d[3:6]}-{d[6:]}", f"({d[:3]}) {d[3:6]}-{d[6:]}", f"{d[:3]}.{d[3:6]}.{d[6:]}"] if len(d) == 10 else [])
    if typ == "name": return [re.sub(r"\s+", " ", v).lower()]
    return [v.lower()]

def username_variants(local):
    """Plausible handle variants of an email local part (separators removed / swapped)."""
    l = local.lower().split("+")[0]; out = []
    for c in (l, re.sub(r"[._-]", "", l), l.replace(".", "_"), l.replace(".", "-"), l.replace("_", "."), l.replace("-", ".")):
        if c not in out and good_user(c): out.append(c)
    return out

def _find_items(obj, depth=0):
    """Yield search-result-like dicts (have a url/link plus some text)."""
    if isinstance(obj, dict):
        if (obj.get("link") or obj.get("url")) and any(obj.get(k) for k in ("title", "snippet", "content", "text", "description")):
            yield obj
        for v in obj.values():
            if depth < 4 and isinstance(v, (dict, list)): yield from _find_items(v, depth + 1)
    elif isinstance(obj, list):
        for v in obj[:100]: yield from _find_items(v, depth + 1)

def _item_text(it):
    parts = []
    for k, v in it.items():
        if isinstance(v, str): parts.append(v)
        elif isinstance(v, (dict, list)): parts.append(json.dumps(v)[:800])
    return " | ".join(parts)[:4000]

def extract(results, exclude=frozenset(), ptype=None, needles=(), target=None):
    """results: {source: json}. Returns {(type, canonical): {"val","sources","via","conf","why"}}.
    Confidence model: structured sources 80; list-style sources 40; search hits 70 only when the result text contains
    the exact target string and the identifier sits within 100 chars of it (40 if elsewhere in that item, 10 if the
    item never mentions the target). Corroboration by another source adds +8 per source (cap 95)."""
    found = {}
    needles = [n for n in needles if n]
    def add(typ, val, src, path, conf, why, search_email=False):
        val = norm(typ, val); k = (typ, ckey(typ, val))
        if k in exclude: return
        e = found.get(k)
        if e is None:
            e = found[k] = {"val": val, "sources": set(), "via": [], "conf": conf, "why": why, "search_only": bool(search_email)}
        elif search_email and e.get("search_only"):
            # Another snippet of the same address is not corroboration. Stay under the pivot threshold.
            e["conf"] = min(e["conf"], conf)
        elif search_email:
            pass
        elif e.get("search_only"):
            # A structured source is the first real observation. The snippet does not raise it by itself.
            e["search_only"] = False
            e["conf"] = conf
            e["why"] = why
        elif src not in e["sources"]:
            e["conf"] = min(95, max(e["conf"], conf) + 8)
        else:
            e["conf"] = max(e["conf"], conf)
        if not search_email and conf >= e["conf"] - 8: e["why"] = why
        e["sources"].add(src)
        if len(e["via"]) < 3: e["via"].append((src, path))
    def _compact(s): return re.sub(r"[._+-]", "", (s or "").lower())
    def related_local(local):
        """True when the mailbox name is the target handle (or its separator-stripped form), not a different person nearby."""
        loc = local.lower().split("+")[0]
        if len(loc) < 3: return False
        for n in needles:
            n = n.strip().lower().lstrip("@")
            if "://" in n or "/" in n: continue
            if "@" in n: n = n.split("@", 1)[0].split("+")[0]
            if not re.fullmatch(r"[a-z0-9._-]{3,40}", n): continue
            if loc == n or _compact(loc) == _compact(n): return True
        if target and ptype in ("username", "email", "social_profile_url"):
            t = target.strip().lower()
            if ptype == "email" and "@" in t: t = t.split("@", 1)[0].split("+")[0]
            elif ptype == "social_profile_url":
                parsed = profileurl.parse_profile_url(target)
                t = (parsed.get("username") or parsed.get("candidate_username") or "").lower()
            else: t = t.lstrip("@")
            if len(t) >= 3 and (loc == t or _compact(loc) == _compact(t)): return True
        return False
    no_ident = ptype in ("ip", "domain", "latlon", "address", "phone")
    for src, data in results.items():
        if src in SKIP_SOURCES or src.startswith("rec_"): continue   # public-record name matches are other people until proven otherwise
        if src in FUZZY and ptype in ("username", "name"): continue
        is_search = src.startswith(SEARCH_PREFIXES)
        breach = src.startswith(BREACH_PREFIXES)
        is_list = src.startswith(LIST_PREFIXES)
        if is_search:
            for it in _find_items(data):
                text = _item_text(it); low = text.lower(); url = str(it.get("link") or it.get("url") or "")
                hits = [m.start() for n in needles for m in re.finditer(re.escape(n), low)]
                def conf_at(pos):
                    if not hits: return CONF_SEARCH_NONE, "search result never mentions the target string"
                    if ptype == "name": return CONF_SEARCH_ITEM, "a name is not unique: identifiers next to the same name in search results belong to namesakes"
                    if any(abs(pos - h) <= 100 for h in hits): return CONF_SEARCH_NEAR, "within 100 chars of the exact target string in a search result"
                    return CONF_SEARCH_ITEM, "search result mentions the target, identifier is not adjacent"
                for m in EMAIL_RE.finditer(text):
                    addr = m.group(0).lower()
                    if not good_email(addr): continue
                    local = addr.split("@", 1)[0]
                    if related_local(local):
                        # One snippet is not enough to follow, even when the mailbox name is the handle. A later structured source can raise it.
                        add("email", addr, src, url[:70], 52, "search snippet only; local part matches the target but nothing else confirms the address", search_email=True)
                    else:
                        add("email", addr, src, url[:70], 20, "search snippet email whose local part does not match the target", search_email=True)
                if not no_ident or ptype == "phone":
                    for m in PHONE_RE.finditer(text):
                        if good_phone(m.group(0)):
                            c, why = conf_at(m.start()); add("phone", m.group(0), src, url[:70], c, why)
                if not no_ident:
                    for rx in URL_USER_RE:
                        for u in rx.findall(url):
                            if good_user(u):
                                c = (CONF_SEARCH_ITEM if ptype == "name" else CONF_SEARCH_NEAR - 5) if hits else CONF_SEARCH_NONE
                                add("username", u, src, url[:70], c, "profile URL of a search result that mentions the exact target string" if hits else "search result never mentions the target string")
            continue
        base = CONF_LIST if is_list else CONF_STRUCT
        why0 = "list-style source (loosely related)" if is_list else "structured source about the target"
        scan = data
        if src == "profile_page" and isinstance(data, dict):
            # The profile URL, avatar and ids are not handles. A numeric id must not become a username.
            scan = {k: v for k, v in data.items() if k not in {"profile_url", "submitted_url", "canonical", "avatar_url", "numeric_id", "channel_id", "opaque_id"}}
        for path, key, sval in _walk(scan, ""):
            if len(sval) > 4000: sval = sval[:4000]
            for m in EMAIL_RE.findall(sval):
                if good_email(m.lower()): add("email", m, src, path, base, why0)
            if key in PHONE_KEYS or src.startswith(("pdl", "github", "hunter")):
                for m in PHONE_RE.findall(sval):
                    if good_phone(m): add("phone", m, src, path, base, why0)
            for m in IPV4_RE.findall(sval):
                if good_ip(m):
                    c = 60 if (src == "dns_records" and ptype == "domain") else min(base, CONF_LIST)
                    add("ip", m, src, path, c, "A record of the target domain" if c == 60 else "IP seen in a result (not clearly the target's)")
            if key in USER_KEYS and not no_ident and good_user(sval): add("username", sval, src, path, base, why0)
            if key in NAME_KEYS and not no_ident and good_name(sval): add("name", sval, src, path, base, why0)
            if key == "name" and src == "github_user" and path.startswith("profile") and not no_ident and good_name(sval): add("name", sval, src, path, base, why0)
            if "http" in sval and not no_ident:
                for rx in URL_USER_RE:
                    for m in rx.findall(sval):
                        if good_user(m): add("username", m, src, path, base if not is_list else CONF_LIST, why0)
            if key in DOMAIN_KEYS and not breach and sval and not sval.startswith("{"):
                d = personal_domain(sval)
                if d: add("domain", d, src, path, base if not is_list else CONF_LIST, why0)
        if src == "profile_page" and isinstance(data, dict):
            cu = data.get("candidate_username")
            if cu and not data.get("username") and good_user(str(cu)):
                add("username", str(cu), src, "candidate_username", profileurl.CANDIDATE_CONF, "last path segment of an unrecognized URL, not a known profile platform")
    if ptype == "email" and target:
        local = target.split("@")[0]
        for i, v in enumerate(username_variants(local)):
            add("username", v, "(derived from email local part)", target, 80 if i == 0 else 62, "local part of the target email" if i == 0 else "handle variant of the target email local part")
    for (t, ck), e in list(found.items()):
        if t == "email":
            d = e["val"].split("@", 1)[1]
            if good_domain(d) and e["conf"] >= 75: add("domain", reg_domain(d), "(from email domain)", e["val"], e["conf"] - 15, "domain of a pivot email")
    return found

def rank(cands, cap, min_conf=MIN_CONF_DEFAULT, per_type=None):
    """Split into (picked, dropped). Picked: conf >= min_conf, best first, round-robin across types up to cap."""
    per_type = per_type or max(3, cap // 2)
    keep, drop = defaultdict(list), []
    for (t, ck), e in cands.items():
        if e["conf"] >= min_conf: keep[t].append(e)
        else: drop.append((t, e))
    for t in keep: keep[t].sort(key=lambda e: (-e["conf"], -len(e["sources"])))
    out, i = [], 0
    while len(out) < cap and any(i < len(b) for b in keep.values()):
        for t in sorted(keep, key=lambda t: -max(e["conf"] for e in keep[t])):
            b = keep[t]
            if i < len(b) and i < per_type and len(out) < cap: out.append((t, b[i]["val"], b[i]))
        i += 1
    picked_keys = {(t, ckey(t, v)) for t, v, _ in out}
    for t, b in keep.items():
        for e in b:
            if (t, ckey(t, e["val"])) not in picked_keys: drop.append((t, dict(e, why=e["why"] + " (over per-hop cap)")))
    drop.sort(key=lambda x: -x[1]["conf"])
    return out, drop
