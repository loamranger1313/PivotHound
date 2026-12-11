"""Sources for newly added keys: Tavily, Exa (web search), ipapi.com (IP geo), RapidAPI BreachDirectory."""
from osintlib import source, GET, POST, key

def _tv_summ(d):
    rs = d.get("results", [])
    return "\n".join(f"- [{(r.get('title') or '')[:90]}]({r.get('url')}) — {(r.get('content') or '').replace(chr(10),' ')[:160]}" for r in rs[:8]) or "- no results"

def _exa_summ(d):
    rs = d.get("results", [])
    return "\n".join(f"- [{(r.get('title') or '')[:90]}]({r.get('url')})" for r in rs[:8]) or "- no results"

def tavily(q, n=10):
    return POST("https://api.tavily.com/search", headers={"Authorization": f"Bearer {key('TAVILY_KEY')}", "Content-Type": "application/json"}, json_body={"query": q, "max_results": n})

def exa(q, n=10):
    return POST("https://api.exa.ai/search", headers={"x-api-key": key("EXA_KEY"), "Content-Type": "application/json"}, json_body={"query": q, "numResults": n})

def _q_phone(c): return " OR ".join(f'"{f}"' for f in c.forms[1:5] + [c.e164])

# ---- Tavily
@source("phone", "tavily_web", keys=["TAVILY_KEY"], summ=_tv_summ)
def _(c): return tavily(_q_phone(c))
@source("email", "tavily_web", keys=["TAVILY_KEY"], summ=_tv_summ)
def _(c): return tavily(f'"{c.email}"')
@source("email", "tavily_local_part", keys=["TAVILY_KEY"], summ=_tv_summ)
def _(c):
    import pivot as _P
    if not _P.distinctive(c.local): return {"skipped": True, "reason": f"local part '{c.local}' is not distinctive enough to search on its own"}
    return tavily(f'"{c.local}"')
@source("username", "tavily_web", keys=["TAVILY_KEY"], summ=_tv_summ)
def _(c): return tavily(f'"{c.user}"')
@source("name", "tavily_web", keys=["TAVILY_KEY"], summ=_tv_summ)
def _(c): return tavily(f'"{c.name}" ' + " ".join(x for x in (c.opts.get("loc"), c.opts.get("company")) if x))
@source("domain", "tavily_web", keys=["TAVILY_KEY"], summ=_tv_summ)
def _(c): return tavily(f'"{c.domain}"')
@source("ip", "tavily_web", keys=["TAVILY_KEY"], summ=_tv_summ)
def _(c): return tavily(f'"{c.ip}"')
@source(("latlon", "address"), "tavily_web", keys=["TAVILY_KEY"], summ=_tv_summ)
def _(c): return tavily(f'"{c.q}"')

# ---- Exa
@source("email", "exa_web", keys=["EXA_KEY"], summ=_exa_summ)
def _(c): return exa(f'"{c.email}"')
@source("username", "exa_web", keys=["EXA_KEY"], summ=_exa_summ)
def _(c): return exa(f'"{c.user}"')
@source("name", "exa_web", keys=["EXA_KEY"], summ=_exa_summ)
def _(c): return exa(f'"{c.name}"')
@source("phone", "exa_web", keys=["EXA_KEY"], summ=_exa_summ)
def _(c): return exa(_q_phone(c))
@source("domain", "exa_web", keys=["EXA_KEY"], summ=_exa_summ)
def _(c): return exa(f'"{c.domain}"')

# ---- ipapi.com (APILayer)
@source("ip", "ipapi_com", keys=["IPAPI_KEY"])
def _(c): return GET(f"https://api.ipapi.com/api/{c.ip}", params={"access_key": key("IPAPI_KEY")})

# ---- BreachDirectory via RapidAPI (free Basic: 10 req/month)
def _bd_summ(d):
    if not isinstance(d, dict): return f"- {d}"
    if d.get("success") is False: return f"- {d.get('message')}"
    res = d.get("result") or []
    lines = [f"- found: {d.get('found', len(res))}"]
    for r in res[:15]:
        if isinstance(r, dict): lines.append(f"  - sources: {r.get('sources')} | has_password: {r.get('has_password')} | sha1: {'yes' if r.get('sha1') else 'no'}")
    return "\n".join(lines)

@source(("email", "username", "domain"), "breachdirectory", keys=["RAPIDAPI_KEY"], summ=_bd_summ)
def _(c):
    term = c.email if c.type == "email" else (c.user if c.type == "username" else c.domain)
    return GET("https://breachdirectory.p.rapidapi.com/", params={"func": "auto", "term": term}, headers={"X-RapidAPI-Key": key("RAPIDAPI_KEY"), "X-RapidAPI-Host": "breachdirectory.p.rapidapi.com"}, timeout=45)
