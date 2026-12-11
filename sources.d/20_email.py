import requests, time
from osintlib import source, GET, POST, key, hudson, serper, serpapi, md5, sha256, gh_headers, SourceError, UA, TIMEOUT
import urllib.parse as up

T = "email"
@source(T, "pdl_person_enrich", keys=["PDL_KEY"])
def _(c): return GET("https://api.peopledatalabs.com/v5/person/enrich", params={"email": c.email, "min_likelihood": 1, "pretty": "false"}, headers={"X-Api-Key": key("PDL_KEY")}, ok_404=True)

@source(T, "abstract_email", keys=["ABSTRACT_EMAIL_KEY"])
def _(c): return GET("https://emailreputation.abstractapi.com/v1/", params={"api_key": key("ABSTRACT_EMAIL_KEY"), "email": c.email})

@source(T, "mailboxvalidator", keys=["MAILBOXVALIDATOR_KEY"])
def _(c): return GET("https://api.mailboxvalidator.com/v2/validation/single", params={"key": key("MAILBOXVALIDATOR_KEY"), "email": c.email, "format": "json"})

@source(T, "hunter_verifier", keys=["HUNTER_KEY"])
def _(c): return GET("https://api.hunter.io/v2/email-verifier", params={"email": c.email, "api_key": key("HUNTER_KEY")})

@source(T, "ipqualityscore_email", keys=["IPQS_KEY"])
def _(c): return GET(f"https://ipqualityscore.com/api/json/email/{key('IPQS_KEY')}/{up.quote(c.email)}", params={"timeout": 7, "abuse_strictness": 1})

@source(T, "whoisxml_email_verification", keys=["WHOISXML_KEY"])
def _(c): return GET("https://emailverification.whoisxmlapi.com/api/v3", params={"apiKey": key("WHOISXML_KEY"), "emailAddress": c.email})

@source(T, "emailrep", keys=["EMAILREP_KEY"])
def _(c): return GET(f"https://emailrep.io/{up.quote(c.email)}", headers={"Key": key("EMAILREP_KEY")})

@source(T, "leaklookup", keys=["LEAKLOOKUP_KEY"])
def _(c): return POST("https://leak-lookup.com/api/search", data={"key": key("LEAKLOOKUP_KEY"), "type": "email_address", "query": c.email})

@source(T, "hudsonrock_email")
def _(c): return hudson("email", c.email)

@source(T, "xposedornot_breaches")
def _(c): return GET(f"https://api.xposedornot.com/v1/check-email/{up.quote(c.email)}", ok_404=True)

@source(T, "xposedornot_analytics")
def _(c): return GET("https://api.xposedornot.com/v1/breach-analytics", params={"email": c.email}, ok_404=True)

@source(T, "leakcheck_public")
def _(c): return GET("https://leakcheck.io/api/public", params={"check": c.email})

@source(T, "gravatar")
def _(c):
    d = {"md5": md5(c.email), "sha256": sha256(c.email)}
    h = {"User-Agent": UA}
    r = requests.get(f"https://gravatar.com/{d['sha256']}.json", headers=h, timeout=TIMEOUT)
    if r.status_code == 404: r = requests.get(f"https://en.gravatar.com/{d['md5']}.json", headers=h, timeout=TIMEOUT)
    if r.status_code == 404: d["profile"] = None; d["note"] = "no public Gravatar profile"
    elif r.ok:
        try: d["profile"] = r.json()
        except ValueError: d["profile"] = r.text[:300]
    else: raise SourceError(f"HTTP {r.status_code}")
    d["avatar_exists"] = requests.head(f"https://gravatar.com/avatar/{d['sha256']}?d=404", headers=h, timeout=TIMEOUT).status_code == 200
    d["avatar_url"] = f"https://gravatar.com/avatar/{d['sha256']}?s=400"
    return d

@source(T, "github_user_search")
def _(c): return GET("https://api.github.com/search/users", params={"q": f"{c.email} in:email"}, headers=gh_headers())

@source(T, "github_commit_search_author")
def _(c): return GET("https://api.github.com/search/commits", params={"q": f"author-email:{c.email}", "per_page": 20}, headers=gh_headers())

@source(T, "github_commit_search_committer")
def _(c): return GET("https://api.github.com/search/commits", params={"q": f"committer-email:{c.email}", "per_page": 20}, headers=gh_headers())

@source(T, "serper_web", keys=["SERPER_KEY"])
def _(c): return serper(f'"{c.email}"')

import pivot as _P
@source(T, "serper_local_part", keys=["SERPER_KEY"])
def _(c):
    if not _P.distinctive(c.local): return {"skipped": True, "reason": f"local part '{c.local}' is not distinctive enough to search on its own"}
    return serper(f'"{c.local}"')

@source(T, "serpapi_web", keys=["SERPAPI_KEY"])
def _(c): return serpapi(f'"{c.email}" OR "{c.local}" "{c.dom}"')

@source(T, "intelx", keys=["INTELX_KEY"])     # active once an IntelX key is stored in intelx.txt (key: ...)
def _(c):
    h = {"x-key": key("INTELX_KEY")}
    s = POST("https://2.intelx.io/intelligent/search", headers=h, json_body={"term": c.email, "maxresults": 50, "media": 0, "sort": 4, "terminate": []})
    time.sleep(2)
    return GET("https://2.intelx.io/intelligent/search/result", params={"id": s.get("id"), "limit": 50}, headers=h)
