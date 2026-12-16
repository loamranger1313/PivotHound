"""Parse a social or profile URL into a platform and a handle or numeric id.

PLATFORMS is the table to extend: add a host or a path pattern and the parser,
the profile source, pivots and the entity map pick it up. Patterns are tried
in order. A captured `user` that is all digits is stored as a numeric id and
is not a username. A captured `id` is never a username.

Nothing in this module contacts the network unless investigate() is called
without a fake `get`/`api` (the profile source does that once, politely).
"""
import html as htmlmod, ipaddress, json, re, urllib.parse, warnings
from osintlib import GET, SourceError, UA, gh_headers

# Query keys that are trackers, not identity. Dropped before matching and from the canonical URL.
TRACKING_PARAMS = {
    "igshid", "igsh", "ig_rid", "si", "s", "fbclid", "gclid", "mc_cid", "mc_eid", "ref", "ref_src", "ref_url",
    "feature", "share_id", "trk", "trkinfo", "lipi", "_r", "mibextid", "rdt_cid", "yclid", "twclid", "ttclid",
    "ndclid", "context", "sk", "tab", "source", "c", "d", "e", "f",
}
TRACKING_PREFIXES = ("utm_",)
# Kept when present: they identify a post or a numeric profile, they are not a username.
KEEP_PARAMS = {"id", "v", "list"}
GENERIC_RESERVED = {
    "login", "signup", "sign-up", "share", "about", "help", "privacy", "terms", "search", "explore", "settings",
    "home", "index", "index.html", "www", "api", "static", "assets", "wp-content", "wp-admin", "favicon.ico",
    "robots.txt", "sitemap.xml",
}
FILE_EXT = {"html", "htm", "php", "asp", "aspx", "jsp", "json", "xml", "jpg", "jpeg", "png", "gif", "webp", "svg", "css", "js", "pdf", "zip", "txt"}
# Labels stripped only when what remains is already a known profile host (m.facebook.com -> facebook.com).
HOST_PREFIXES = {"m", "mobile", "old", "np", "new", "web", "mbasic", "touch"}
CANDIDATE_CONF = 35          # unrecognized site: last path segment, below the default pivot threshold (60)
EMAIL_RE = re.compile(r"(?<![\w.+-])[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24}(?![\w-])")
PHONE_RE = re.compile(r"(?<![\w.])(?:\+?1[ .-])?\(?[2-9]\d{2}\)?[ .-]\d{3}[ .-]\d{4}(?![\w])|(?<![\w])\+[1-9]\d{9,14}(?![\w])")
MASTODON_RE = re.compile(r"^/@(?P<user>[A-Za-z0-9_]{1,64})(?:@(?P<domain>[A-Za-z0-9.-]+))?(?:/(?P<status>\d+))?$")
ANCHOR_RE = re.compile(r"<a\b([^>]*)>", re.I)
META_RE = re.compile(r"<meta\b([^>]*)>", re.I)
ATTR_RE = re.compile(r"""([\w:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))""", re.I)
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
TAG_RE = re.compile(r"<[^>]+>")
MAX_HOPS = 5
MAX_BYTES = 800_000
FETCH_TIMEOUT = 15

def _row(platform, hosts, paths, reserved=(), link_hub=False, short=False):
    return {"platform": platform, "hosts": hosts, "paths": paths, "reserved": reserved, "link_hub": link_hub, "short": short}

def _user(seg):
    """One path segment that can be a handle. All-digit segments are ids, matched separately."""
    return rf"(?P<user>{seg})"

# GitHub logins: 1-39 of alnum or hyphen, not leading or trailing hyphen.
_GH = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?"
_TW = r"[A-Za-z0-9_]{1,15}"
_IG = r"[A-Za-z0-9_.]{1,30}"
_RD = r"[A-Za-z0-9_-]{2,21}"
_LI = r"[A-Za-z0-9][A-Za-z0-9_-]{1,98}[A-Za-z0-9]"
_GEN = r"[A-Za-z0-9][A-Za-z0-9._-]{0,38}[A-Za-z0-9]"

PLATFORMS = [
    _row("GitHub", ["github.com"], [
        {"re": rf"^/{_user(_GH)}/?$", "kind": "profile"},
        {"re": rf"^/{_user(_GH)}/.+", "kind": "post"},
    ], reserved=["explore", "marketplace", "settings", "features", "topics", "collections", "orgs", "organizations", "notifications", "login", "signup", "about", "pricing", "apps", "sponsors", "new", "codespaces", "account", "sessions", "security", "site", "readme", "dashboard", "search", "contact", "enterprise", "pulls", "issues", "trending", "events", "customer-stories", "solutions", "resources", "org", "home", "join"]),
    _row("X/Twitter", ["x.com", "twitter.com", "mobile.twitter.com"], [
        {"re": rf"^/@(?:{_user(_TW)})/?$", "kind": "profile"},
        {"re": rf"^/{_user(_TW)}/?$", "kind": "profile"},
        {"re": rf"^/{_user(_TW)}/(?:status|statuses)/\d+.*", "kind": "post"},
        {"re": rf"^/{_user(_TW)}/(?:with_replies|media|likes|followers|following|highlights)/?$", "kind": "profile"},
    ], reserved=["home", "explore", "search", "settings", "i", "intent", "share", "compose", "messages", "notifications", "tos", "privacy", "login", "signup", "hashtag", "download", "jobs", "about", "account", "oauth", "sessions"]),
    _row("Instagram", ["instagram.com"], [
        {"re": rf"^/{_user(_IG)}/?$", "kind": "profile"},
        {"re": rf"^/{_user(_IG)}/(?:reels?|tagged|channel)/?$", "kind": "profile"},
    ], reserved=["p", "reel", "reels", "stories", "explore", "accounts", "about", "directory", "emails", "legal", "developer", "direct", "tv", "api"]),
    _row("Facebook", ["facebook.com", "m.facebook.com", "mbasic.facebook.com", "web.facebook.com", "fb.com"], [
        {"re": r"^/profile\.php/?$", "kind": "profile", "id_param": "id"},
        {"re": r"^/people/(?P<name>[^/]+)/(?P<id>\d+)/?$", "kind": "profile"},
        {"re": rf"^/{_user(_GEN)}/?$", "kind": "profile"},
        {"re": rf"^/{_user(_GEN)}/.+", "kind": "post"},
    ], reserved=["profile.php", "people", "pages", "groups", "watch", "share", "sharer", "sharer.php", "login", "login.php", "help", "privacy", "policies", "stories", "reel", "reels", "marketplace", "gaming", "photo.php", "story.php", "permalink.php", "dialog", "settings", "messages", "notifications", "events", "hashtag", "bookmarks", "friends", "memories", "saved", "fundraisers", "ads", "business", "legal", "checkpoint", "recover", "recover.php", "media"]),
    _row("TikTok", ["tiktok.com"], [
        {"re": r"^/t/(?P<opaque>[A-Za-z0-9]+)/?$", "kind": "short"},
        {"re": rf"^/@({_user(r'[A-Za-z0-9._]{1,24}')})(?:/(?:video|photo)/\d+.*)?$", "kind": "profile"},
        {"re": rf"^/{_user(r'[A-Za-z0-9._]{2,24}')}/?$", "kind": "profile"},
    ], reserved=["explore", "following", "live", "tag", "music", "discover", "legal", "about", "login", "foryou", "embed", "search"]),
    _row("Reddit", ["reddit.com", "old.reddit.com", "np.reddit.com", "new.reddit.com", "m.reddit.com"], [
        {"re": rf"^/(?:user|u)/{_user(_RD)}/?$", "kind": "profile"},
        {"re": rf"^/(?:user|u)/{_user(_RD)}/.+", "kind": "post"},
    ], reserved=[]),
    _row("YouTube", ["youtube.com", "m.youtube.com", "music.youtube.com"], [
        {"re": rf"^/@({_user(r'[A-Za-z0-9._-]{2,80}')})(?:/.*)?$", "kind": "profile"},
        {"re": rf"^/(?:c|user)/{_user(r'[A-Za-z0-9._-]{2,80}')}/?.*", "kind": "profile"},
        {"re": r"^/channel/(?P<id>UC[A-Za-z0-9_-]{10,})/?.*", "kind": "profile"},
        {"re": r"^/watch/?$", "kind": "post", "opaque_param": "v"},
        {"re": r"^/(?:shorts|embed|live|playlist)/(?P<opaque>[A-Za-z0-9_-]+)/?.*", "kind": "post"},
    ], reserved=["feed", "results", "premium", "account", "gaming", "redirect", "attribution_link", "iframe_api", "about", "howyoutubeworks", "jobs", "t", "s", "playlist", "watch", "shorts", "embed", "live", "channel", "c", "user"]),
    _row("LinkedIn", ["linkedin.com"], [
        {"re": rf"^/in/{_user(_LI)}/?.*", "kind": "profile"},
        {"re": rf"^/pub/{_user(_LI)}(?:/[A-Za-z0-9]+)*/?$", "kind": "profile"},
    ], reserved=["company", "jobs", "feed", "posts", "school", "showcase", "learning", "pulse", "pub", "in"]),
    _row("Twitch", ["twitch.tv", "m.twitch.tv"], [
        {"re": rf"^/{_user(r'[A-Za-z0-9_]{4,25}')}/?$", "kind": "profile"},
        {"re": rf"^/{_user(r'[A-Za-z0-9_]{4,25}')}/(?:about|videos|schedule|clips)/?$", "kind": "profile"},
    ], reserved=["directory", "downloads", "jobs", "settings", "videos", "login", "signup", "subscriptions", "search", "products", "turbo", "wallet", "p"]),
    _row("Steam", ["steamcommunity.com"], [
        {"re": rf"^/id/{_user(r'[A-Za-z0-9_-]{2,32}')}/?.*", "kind": "profile"},
        {"re": r"^/profiles/(?P<id>\d{15,20})/?.*", "kind": "profile"},
    ], reserved=["id", "profiles", "sharedfiles", "app", "groups", "workshop", "market", "discussions", "linkfilter"]),
    _row("Telegram", ["t.me", "telegram.me", "telegram.dog"], [
        {"re": rf"^/s/{_user(r'[A-Za-z0-9_]{4,32}')}/?.*", "kind": "post"},
        {"re": rf"^/{_user(r'[A-Za-z0-9_]{4,32}')}/?$", "kind": "profile"},
        {"re": rf"^/{_user(r'[A-Za-z0-9_]{4,32}')}/\d+/?$", "kind": "post"},
    ], reserved=["share", "iv", "login", "proxy", "addstickers", "joinchat", "addtheme", "s"]),
    _row("GitLab", ["gitlab.com"], [
        {"re": rf"^/{_user(_GH)}/?$", "kind": "profile"},
        {"re": rf"^/{_user(_GH)}/.+", "kind": "post"},
    ], reserved=["explore", "help", "users", "dashboard", "search", "public", "groups", "projects", "admin"]),
    _row("Keybase", ["keybase.io"], [
        {"re": rf"^/{_user(r'[A-Za-z0-9_]{2,16}')}/?$", "kind": "profile"},
    ], reserved=["docs", "download", "blog", "a"]),
    _row("Medium", ["medium.com"], [
        {"re": rf"^/@({_user(r'[A-Za-z0-9_.]{2,40}')})(?:/.*)?$", "kind": "profile"},
    ], reserved=["m", "tag", "search"]),
    _row("Linktree", ["linktr.ee", "linktree.com"], [
        {"re": rf"^/{_user(_GEN)}/?$", "kind": "profile"},
    ], reserved=["s", "register", "login", "pricing", "blog", "marketplace"], link_hub=True),
    _row("Beacons", ["beacons.ai"], [{"re": rf"^/{_user(_GEN)}/?$", "kind": "profile"}], reserved=["signup", "login", "pricing"], link_hub=True),
    _row("Bio.link", ["bio.link"], [{"re": rf"^/{_user(_GEN)}/?$", "kind": "profile"}], reserved=["login", "signup"], link_hub=True),
    _row("Solo.to", ["solo.to"], [{"re": rf"^/{_user(_GEN)}/?$", "kind": "profile"}], reserved=["login", "signup"], link_hub=True),
    _row("About.me", ["about.me"], [{"re": rf"^/{_user(_GEN)}/?$", "kind": "profile"}], reserved=["login", "signup", "pricing"], link_hub=True),
    _row("AllMyLinks", ["allmylinks.com"], [{"re": rf"^/{_user(_GEN)}/?$", "kind": "profile"}], reserved=["login", "signup"], link_hub=True),
    _row("Campsite", ["campsite.bio"], [{"re": rf"^/{_user(_GEN)}/?$", "kind": "profile"}], reserved=["login", "signup"], link_hub=True),
]

# Hosts that only identify a platform after a redirect. The path is a short code, never a username.
SHORTENERS = {
    "vm.tiktok.com": "TikTok", "vt.tiktok.com": "TikTok", "youtu.be": "YouTube", "t.co": "X/Twitter",
    "bit.ly": None, "tinyurl.com": None, "goo.gl": None, "ow.ly": None, "buff.ly": None, "cutt.ly": None,
    "rebrand.ly": None, "shorturl.at": None, "is.gd": None, "fb.me": "Facebook", "fb.watch": "Facebook",
    "lnkd.in": "LinkedIn", "instagr.am": "Instagram",
}

def _compile():
    rows, index = [], {}
    for row in PLATFORMS:
        paths = []
        for spec in row["paths"]:
            item = dict(spec)
            item["re"] = re.compile(spec["re"])
            paths.append(item)
        compiled = dict(row, paths=paths, reserved=frozenset(x.lower() for x in row["reserved"]) | GENERIC_RESERVED)
        rows.append(compiled)
        for host in row["hosts"]:
            index[host.lower()] = compiled
    return rows, index

_ROWS, HOST_INDEX = _compile()

def _attrs(blob):
    out = {}
    for key, a, b, c in ATTR_RE.findall(blob):
        out[key.lower()] = htmlmod.unescape(a or b or c or "")
    return out

def split_url(raw):
    """Return (host, path, query, canonical_input) or None. Host has no leading www."""
    s = (raw or "").strip().strip("<>").strip()
    if not s or re.search(r"\s", s):
        return None
    if s.startswith("//"):
        s = "https:" + s
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", s):
        s = "https://" + s
    parts = urllib.parse.urlsplit(s)
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        return None
    host = parts.hostname.lower().rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    path = re.sub(r"/{2,}", "/", urllib.parse.unquote(parts.path or ""))
    if not path:
        path = "/"
    if len(path) > 1 and path.endswith("/"):
        path = path[:-1]
    query = {}
    for key, vals in urllib.parse.parse_qs(parts.query, keep_blank_values=False).items():
        lk = key.lower()
        if lk in TRACKING_PARAMS or lk.startswith(TRACKING_PREFIXES):
            continue
        if vals:
            query[lk] = vals[0]
    return host, path, query, s

def public_http_url(url):
    """True for http(s) names that are not an IP literal on a non-public range, and not localhost."""
    parts = urllib.parse.urlsplit(url if "://" in url else "https://" + url)
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        return False
    host = parts.hostname.lower().rstrip(".")
    if host in {"localhost"} or host.endswith(".localhost") or host.endswith(".local"):
        return False
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return True
    return bool(ip.is_global)

def _lookup_host(host):
    if host in HOST_INDEX:
        return HOST_INDEX[host]
    parts = host.split(".")
    for i in range(1, len(parts) - 1):
        if parts[i - 1] in HOST_PREFIXES and ".".join(parts[i:]) in HOST_INDEX:
            return HOST_INDEX[".".join(parts[i:])]
    return None

def _digits(value):
    return bool(value) and value.isdigit()

def _canonical(host, path, query, keep):
    q = {k: v for k, v in query.items() if k in keep and k in KEEP_PARAMS}
    tail = ("?" + urllib.parse.urlencode(sorted(q.items()))) if q else ""
    path = path if path != "/" else ""
    return f"https://{host}{path}{tail}"

def _base(host, path, query, platform, kind, **extra):
    keep = set()
    if extra.get("numeric_id") and "id" in query:
        keep.add("id")
    if extra.get("opaque_id") and query.get("v"):
        keep.add("v")
    rec = {
        "platform": platform, "host": host, "kind": kind, "username": None, "numeric_id": None, "channel_id": None,
        "opaque_id": None, "display_name": None, "candidate_username": None, "link_hub": False, "short": kind == "short",
        "canonical": _canonical(host, path, query, keep), "path": path,
    }
    rec.update(extra)
    if rec.get("numeric_id") or rec.get("opaque_id") or (rec.get("channel_id") and query.get("v")):
        rec["canonical"] = _canonical(host, path, query, {"id"} if rec.get("numeric_id") else {"v"})
    return rec

def _from_match(row, spec, match, host, path, query):
    gd = match.groupdict()
    user = (gd.get("user") or "").lstrip("@").strip()
    ident = (gd.get("id") or "").strip()
    name = (gd.get("name") or "").strip()
    opaque = (gd.get("opaque") or "").strip()
    if spec.get("id_param"):
        ident = query.get(spec["id_param"].lower(), "")
        if not _digits(ident):
            return None
    if spec.get("opaque_param"):
        opaque = query.get(spec["opaque_param"].lower(), "") or opaque
    if user and user.lower() in row["reserved"]:
        return None
    kind = spec.get("kind") or "profile"
    # TikTok @-pattern sets kind profile even when a /video/ id follows; call that a post.
    if kind == "profile" and re.search(r"/(?:video|photo|status|statuses)/\d+", path):
        kind = "post"
    rec = {"username": None, "numeric_id": None, "channel_id": None, "opaque_id": opaque or None, "display_name": None}
    if ident and _digits(ident):
        rec["numeric_id"] = ident
    elif ident and ident.startswith("UC"):
        rec["channel_id"] = ident
    elif user and _digits(user):
        rec["numeric_id"] = user
    elif user:
        rec["username"] = user
    if name:
        pretty = re.sub(r"[-_]+", " ", urllib.parse.unquote(name)).strip()
        rec["display_name"] = pretty or None
    if kind == "short":
        rec["username"] = None
    return _base(host, path, query, row["platform"], kind, link_hub=row["link_hub"], **rec)

def parse_profile_url(raw):
    """Parse one URL. No network. Always returns a dict; `error` is set when it is not an http(s) URL."""
    split = split_url(raw)
    if not split:
        return {"error": "not a URL", "input": "" if raw is None else str(raw)}
    host, path, query, original = split
    common = {"input": original, "submitted_url": original, "error": None}
    if host in SHORTENERS:
        opaque = path.strip("/").split("/")[0] if path != "/" else ""
        rec = _base(host, path, {}, SHORTENERS[host], "short", opaque_id=opaque or None, short=True)
        rec.update(common)
        return rec
    # name.carrd.co is the profile; the path is usually empty.
    labels = host.split(".")
    if len(labels) >= 3 and labels[-2:] == ["carrd", "co"] and labels[0] not in HOST_PREFIXES | {"www"}:
        user = labels[0]
        rec = _base(host, path if path != "/" else "", {}, "Carrd", "profile", username=None if _digits(user) else user, numeric_id=user if _digits(user) else None, link_hub=True)
        rec.update(common)
        return rec
    row = _lookup_host(host)
    if row:
        for spec in row["paths"]:
            match = spec["re"].match(path)
            if not match:
                continue
            rec = _from_match(row, spec, match, host, path, query)
            if rec:
                # @-form on TikTok is a post when the path continues into /video/.
                if row["platform"] == "TikTok" and "/video/" in path or (row["platform"] == "TikTok" and "/photo/" in path):
                    rec["kind"] = "post"
                rec.update(common)
                return rec
        rec = _base(host, path, query, row["platform"], "non_profile", link_hub=row["link_hub"])
        rec.update(common)
        return rec
    mast = MASTODON_RE.match(path)
    if mast and "." in host:
        user = mast.group("user")
        kind = "post" if mast.group("status") else "profile"
        rec = _base(host, path, {}, "Mastodon", kind, username=None if _digits(user) else user, numeric_id=user if _digits(user) else None)
        rec.update(common)
        return rec
    rec = _base(host, path, {}, None, "unknown")
    segs = [s for s in path.split("/") if s]
    last = segs[-1].lstrip("@") if segs else ""
    ext = last.rsplit(".", 1)[-1].lower() if "." in last else ""
    if last and not _digits(last) and last.lower() not in GENERIC_RESERVED and ext not in FILE_EXT and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{1,38}[A-Za-z0-9]", last):
        rec["candidate_username"] = last
    rec.update(common)
    return rec

def _abs_link(base, href):
    if not href or href.startswith(("#", "javascript:", "mailto:", "tel:")):
        return None
    absolute = urllib.parse.urljoin(base, href.strip())
    parts = urllib.parse.urlsplit(absolute)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, ""))

_GENERIC_LABELS = {
    "instagram", "facebook", "meta", "tiktok", "linkedin", "x", "twitter", "x/twitter", "youtube", "reddit",
    "twitch", "telegram", "steam", "github", "gitlab", "login", "log in", "sign up", "signup", "sign in",
    "log in to instagram", "sign up for instagram", "instagram photos and videos",
}
_LOGIN_BITS = ("log in", "log into", "login", "sign up", "sign in", "create an account", "create account", "forgot password", "reset your password")

def junk_label(text, platform=None):
    """True for a login-wall title or a bare platform name ('Instagram'), not a person's display name."""
    raw = re.sub(r"\s+", " ", htmlmod.unescape(text or "")).strip(" .•|-–—")
    if not raw: return True
    low = raw.lower()
    names = set(_GENERIC_LABELS)
    if platform:
        names.add(platform.lower())
        names.add(platform.split("/")[0].strip().lower())
    if low in names: return True
    if any(bit in low for bit in _LOGIN_BITS) and (len(low) < 80 or low in names): return True
    if any(low.startswith(p + " ") or low.endswith(" " + p) for p in ("instagram", "facebook", "tiktok", "linkedin", "youtube", "reddit", "twitter")) and len(low.split()) <= 4 and any(bit in low for bit in _LOGIN_BITS + ("photos and videos",)):
        return True
    return False

def _json_string(blob):
    try: return json.loads('"' + blob + '"')
    except Exception: return None

def embedded_profile(text):
    """Name and bio from public JSON-LD or an embedded profile object. No login, no private API."""
    found = {}
    for match in re.finditer(r'<script[^>]+type=["\']application/ld\+json["\'][^>]*>(.*?)</script>', text or "", re.I | re.S):
        raw = htmlmod.unescape(match.group(1)).strip()
        try: data = json.loads(raw)
        except Exception: continue
        nodes = data if isinstance(data, list) else [data]
        if isinstance(data, dict) and isinstance(data.get("@graph"), list): nodes = data["@graph"]
        for node in nodes:
            if not isinstance(node, dict): continue
            name, desc = node.get("name"), node.get("description")
            if isinstance(name, str) and name.strip() and not found.get("display_name"): found["display_name"] = name.strip()
            if isinstance(desc, str) and desc.strip() and not found.get("bio"): found["bio"] = desc.strip()
    for key, field in (("full_name", "display_name"), ("fullName", "display_name"), ("biography", "bio")):
        match = re.search(rf'"{key}"\s*:\s*"((?:\\.|[^"\\]){{0,400}})"', text or "")
        if not match or found.get(field): continue
        value = _json_string(match.group(1))
        if isinstance(value, str) and value.strip(): found[field] = value.strip()
    return found

def _name_from_og(desc):
    """Instagram-style public description: '... from Ada Lovelace (@handle)'."""
    match = re.search(r"\bfrom\s+(.{2,80}?)\s+\(@[^)]+\)", desc or "")
    if not match: return None
    name = match.group(1).strip(" .")
    return None if junk_label(name) else name

def extract_html(text, base_url, link_hub=False, platform=None):
    """Title, description, avatar and links from a public HTML page. Does not walk the whole document for addresses."""
    text = text or ""
    meta = {}
    for blob in META_RE.findall(text):
        attrs = _attrs(blob)
        key = (attrs.get("property") or attrs.get("name") or "").lower()
        content = attrs.get("content")
        if key and content:
            meta[key] = content
    title = meta.get("og:title") or meta.get("twitter:title") or ""
    if not title:
        found = TITLE_RE.search(text)
        title = TAG_RE.sub("", found.group(1)).strip() if found else ""
    bio = meta.get("og:description") or meta.get("description") or meta.get("twitter:description") or ""
    image = meta.get("og:image") or meta.get("twitter:image") or ""
    blob = "\n".join([title, bio])
    emails = []
    for match in EMAIL_RE.findall(blob):
        if match.lower() not in emails:
            emails.append(match)
    for match in re.findall(r"mailto:([^\"'\s>?#]+)", text, re.I):
        addr = urllib.parse.unquote(match).split("?")[0]
        if EMAIL_RE.fullmatch(addr) and addr.lower() not in {e.lower() for e in emails}:
            emails.append(addr)
    phones = []
    for match in PHONE_RE.findall(blob):
        if match not in phones:
            phones.append(match)
    links, seen = [], set()
    base_host = (urllib.parse.urlsplit(base_url).hostname or "").lower()
    if base_host.startswith("www."):
        base_host = base_host[4:]
    for blob_a in ANCHOR_RE.findall(text):
        attrs = _attrs(blob_a)
        href = _abs_link(base_url, attrs.get("href", ""))
        if not href:
            continue
        rel = attrs.get("rel", "").lower()
        host = (urllib.parse.urlsplit(href).hostname or "").lower()
        if host.startswith("www."):
            host = host[4:]
        take = "me" in rel.split() or (link_hub and host and host != base_host)
        if not take or href in seen:
            continue
        seen.add(href)
        links.append(href)
        if len(links) >= 30:
            break
    for match in EMAIL_RE.findall(" ".join(links)):
        if match.lower() not in {e.lower() for e in emails}:
            emails.append(match)
    title = htmlmod.unescape(TAG_RE.sub("", title)).strip()
    bio = htmlmod.unescape(TAG_RE.sub("", bio)).strip()
    embedded = embedded_profile(text)
    og_name = _name_from_og(bio)
    display = None
    for cand in (embedded.get("display_name"), og_name, title):
        if cand and not junk_label(cand, platform):
            display = cand
            break
    bio_out = None
    for cand in (embedded.get("bio"), bio):
        if cand and not junk_label(cand, platform):
            bio_out = cand
            break
    wall = bool(title or bio) and not display and not bio_out and (junk_label(title, platform) or junk_label(bio, platform))
    if wall:
        emails, phones, links, image = [], [], [], ""
    return {"display_name": display, "bio": bio_out, "avatar_url": image or None, "emails": emails, "phones": phones,
            "outbound_links": links, "login_wall": wall}

def _merge_api(rec, api):
    if not api:
        return
    if api.get("username") and not _digits(str(api["username"])):
        # A handle the platform's own public API names is the profile, not a guess.
        if not rec.get("username"):
            rec["username"] = str(api["username"]).lstrip("@")
        rec["candidate_username"] = None
    for key in ("display_name", "bio", "avatar_url", "website", "location"):
        if api.get(key):
            rec[key] = api[key]
    for key in ("emails", "phones", "outbound_links"):
        for item in api.get(key) or []:
            if item and item not in rec[key]:
                rec[key].append(item)
    if api.get("channel_id"):
        rec["channel_id"] = api["channel_id"]
    if api.get("numeric_id") and not rec.get("numeric_id"):
        rec["numeric_id"] = str(api["numeric_id"])

def to_result(parsed, html_meta=None, api=None, page_error=None):
    """The dict the profile source returns and the pivot walker reads. No network."""
    if parsed.get("error"):
        return {"skipped": True, "reason": parsed["error"]}
    html_meta = html_meta or {}
    rec = {
        "submitted_url": parsed.get("submitted_url") or parsed.get("input"),
        "profile_url": parsed.get("canonical"),
        "canonical": parsed.get("canonical"),
        "platform": parsed.get("platform"),
        "host": parsed.get("host"),
        "kind": parsed.get("kind"),
        "username": parsed.get("username"),
        "candidate_username": None if parsed.get("username") else parsed.get("candidate_username"),
        "numeric_id": parsed.get("numeric_id"),
        "channel_id": parsed.get("channel_id"),
        "opaque_id": parsed.get("opaque_id"),
        "display_name": None if junk_label(parsed.get("display_name") or html_meta.get("display_name"), parsed.get("platform")) else (parsed.get("display_name") or html_meta.get("display_name")),
        "bio": None if junk_label(html_meta.get("bio"), parsed.get("platform")) else html_meta.get("bio"),
        "avatar_url": html_meta.get("avatar_url"),
        "website": None,
        "location": None,
        "emails": list(html_meta.get("emails") or []),
        "phones": list(html_meta.get("phones") or []),
        "outbound_links": list(html_meta.get("outbound_links") or []),
        "link_hub": bool(parsed.get("link_hub")),
        "login_wall": bool(parsed.get("login_wall") or html_meta.get("login_wall")),
        "page_error": page_error,
    }
    _merge_api(rec, api)
    if rec["username"]:
        rec["candidate_username"] = None
    return rec

def follow_redirects(url, get, max_hops=MAX_HOPS):
    """Follow redirects with an injected get(url) -> (status, headers, text). Refuses non-public hops."""
    current = url
    seen = set()
    for _ in range(max_hops + 1):
        if not public_http_url(current):
            raise ValueError("refusing non-public URL")
        if current in seen:
            raise ValueError("redirect loop")
        seen.add(current)
        status, headers, text = get(current)
        loc = None
        for key, value in (headers or {}).items():
            if key.lower() == "location":
                loc = value
        if status in (301, 302, 303, 307, 308) and loc:
            current = urllib.parse.urljoin(current, loc.strip())
            continue
        ctype = ""
        for key, value in (headers or {}).items():
            if key.lower() == "content-type":
                ctype = value
        return {"final_url": current, "status": status, "content_type": ctype, "text": text or ""}
    raise ValueError("too many redirects")

def _strip_tags(value):
    return htmlmod.unescape(TAG_RE.sub(" ", value or "")).strip()

def map_github(data):
    if not isinstance(data, dict) or data.get("_not_found") or data.get("message"):
        return None
    out = {"username": data.get("login")}
    if data.get("name"):
        out["display_name"] = data["name"]
    if data.get("bio"):
        out["bio"] = data["bio"]
    if data.get("avatar_url"):
        out["avatar_url"] = data["avatar_url"]
    if data.get("blog"):
        out["website"] = data["blog"] if "://" in str(data["blog"]) else "https://" + str(data["blog"]).lstrip("/")
    if data.get("email"):
        out["emails"] = [data["email"]]
    if data.get("location"):
        out["location"] = data["location"]
    tw = (data.get("twitter_username") or "").lstrip("@")
    if tw:
        out["outbound_links"] = [f"https://x.com/{tw}"]
    return out

def map_reddit(data):
    body = (data or {}).get("data") if isinstance(data, dict) else None
    if not isinstance(body, dict):
        return None
    sub = body.get("subreddit") if isinstance(body.get("subreddit"), dict) else {}
    out = {}
    if body.get("name") and not str(body["name"]).startswith("t2_"):
        out["username"] = body["name"]
    title = sub.get("title") or body.get("subreddit_title")
    if title:
        out["display_name"] = title
    bio = sub.get("public_description") or body.get("public_description")
    if bio:
        out["bio"] = bio
    icon = body.get("icon_img") or body.get("snoovatar_img")
    if icon:
        out["avatar_url"] = str(icon).split("?")[0]
    return out or None

def map_mastodon(data):
    if not isinstance(data, dict) or not data.get("username"):
        return None
    links = []
    for field in data.get("fields") or []:
        value = field.get("value") or ""
        for href in re.findall(r"""href=["']([^"']+)["']""", value):
            links.append(htmlmod.unescape(href))
    note = _strip_tags(data.get("note") or "")
    out = {"username": data["username"], "bio": note or None, "avatar_url": data.get("avatar"), "outbound_links": links}
    if data.get("display_name"):
        out["display_name"] = _strip_tags(data["display_name"])
    return out

def map_youtube_oembed(data):
    if not isinstance(data, dict) or not data.get("author_url"):
        return None
    parsed = parse_profile_url(data["author_url"])
    out = {"display_name": data.get("author_name"), "avatar_url": data.get("thumbnail_url"), "outbound_links": [data["author_url"]]}
    if parsed.get("username"):
        out["username"] = parsed["username"]
    if parsed.get("channel_id"):
        out["channel_id"] = parsed["channel_id"]
    return out

def map_gitlab(data):
    if not isinstance(data, list) or not data:
        return None
    user = data[0]
    if not isinstance(user, dict):
        return None
    return {"username": user.get("username"), "display_name": user.get("name"), "avatar_url": user.get("avatar_url"), "website": user.get("website_url"), "location": user.get("location")}

def _safe_get_json(url, headers=None, params=None):
    try:
        data = GET(url, headers=headers, params=params, ok_404=True, timeout=FETCH_TIMEOUT, retries=0)
    except SourceError:
        return None
    if isinstance(data, dict) and data.get("_not_found"):
        return None
    return data

def default_api(parsed):
    """One public, no-login request for platforms that already have a free API. Failures return None."""
    if not public_http_url("https://" + (parsed.get("host") or "") + "/"):
        return None
    platform, user = parsed.get("platform"), parsed.get("username")
    try:
        if platform == "GitHub" and user:
            return map_github(_safe_get_json(f"https://api.github.com/users/{urllib.parse.quote(user)}", headers=gh_headers()))
        if platform == "GitLab" and user:
            return map_gitlab(_safe_get_json("https://gitlab.com/api/v4/users", params={"username": user}))
        if platform == "Reddit" and user:
            return map_reddit(_safe_get_json(f"https://old.reddit.com/user/{urllib.parse.quote(user)}/about.json", headers={"Accept": "application/json"}))
        if platform == "Mastodon" and user and parsed.get("host"):
            return map_mastodon(_safe_get_json(f"https://{parsed['host']}/api/v1/accounts/lookup", params={"acct": user}))
        if platform == "YouTube":
            target = parsed.get("canonical")
            if target:
                return map_youtube_oembed(_safe_get_json("https://www.youtube.com/oembed", params={"url": target, "format": "json"}))
    except Exception:
        return None
    return None

def decode_bytes(raw, encoding="utf-8"):
    """Decode a response body. Bad or undeclared charsets fall back to UTF-8 with replacement, without a warning."""
    if isinstance(raw, str): return raw
    enc = (encoding or "utf-8").strip().strip('"\'').lower() or "utf-8"
    if enc in {"utf8", "utf-8"}: enc = "utf-8"
    def once(name):
        with warnings.catch_warnings():
            warnings.filterwarnings("ignore", message="(?i).*could not be decoded.*")
            return raw.decode(name, errors="replace")
    try: return once(enc)
    except LookupError: return once("utf-8")

def default_get(url):
    """One GET, no redirect following, capped body. User-Agent is the same browser UA as the rest of the tool."""
    import requests
    if not public_http_url(url):
        raise ValueError("refusing non-public URL")
    response = requests.get(url, allow_redirects=False, timeout=FETCH_TIMEOUT, stream=True,
                            headers={"User-Agent": UA, "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8", "Accept-Encoding": "gzip, deflate"})
    try:
        raw = b""
        for chunk in response.iter_content(65536):
            if not chunk:
                continue
            raw += chunk
            if len(raw) >= MAX_BYTES:
                break
        ctype = response.headers.get("Content-Type", "")
        match = re.search(r"charset=\s*[\"']?([\w.-]+)", ctype, re.I)
        text = decode_bytes(raw, match.group(1) if match else "utf-8")
        if "html" not in ctype.lower() and not text.lstrip().startswith("<"):
            if "json" not in ctype.lower() and "text" not in ctype.lower():
                text = ""
        return response.status_code, {k: v for k, v in response.headers.items()}, text
    finally:
        response.close()

def _login_wall(final_url, status):
    path = (urllib.parse.urlsplit(final_url).path or "").lower()
    return status in (401, 403) or any(bit in path for bit in ("/login", "/accounts/login", "/i/flow/login", "/checkpoint"))

def investigate(url, get=None, api=None):
    """Parse `url`, follow redirects, and attach public page/API metadata.

    Pass `get` and `api` in tests so nothing is fetched. `get` matches follow_redirects:
    get(url) -> (status, headers, text). `api(parsed) -> dict or None`.
    """
    parsed = parse_profile_url(url)
    if parsed.get("error"):
        return {"skipped": True, "reason": parsed["error"]}
    getter = get or default_get
    apier = default_api if api is None else api
    page_error = None
    html_meta = None
    final = parsed
    submitted = parsed.get("submitted_url")
    try:
        if not public_http_url(parsed["canonical"]):
            raise ValueError("refusing non-public URL")
        fetched = follow_redirects(parsed["canonical"], getter)
        again = parse_profile_url(fetched["final_url"])
        wall = _login_wall(fetched["final_url"], fetched["status"])
        if not again.get("error"):
            # A redirect to a real profile replaces a short link. A login wall keeps the handle parsed from the URL the user gave.
            if not wall:
                final = again
            elif again.get("username") and not parsed.get("username"):
                final = dict(parsed, username=again["username"], candidate_username=None)
        final["login_wall"] = wall
        final["submitted_url"] = submitted
        ctype = (fetched.get("content_type") or "").lower()
        body = fetched.get("text") or ""
        if "html" in ctype or body.lstrip().startswith("<"):
            html_meta = extract_html(body, fetched["final_url"], link_hub=bool(final.get("link_hub")), platform=final.get("platform"))
            if html_meta.get("login_wall"):
                final["login_wall"] = True
        if fetched["status"] >= 400 and not html_meta:
            page_error = f"HTTP {fetched['status']}"
    except Exception as exc:
        page_error = f"{type(exc).__name__}: {exc}"[:200]
    extra = None
    if apier and public_http_url(final.get("canonical") or ""):
        try:
            extra = apier(final)
        except Exception as exc:
            page_error = page_error or f"{type(exc).__name__}: {exc}"[:200]
    return to_result(final, html_meta, extra, page_error)
