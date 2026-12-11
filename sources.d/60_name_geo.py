from osintlib import source, GET, POST, key, serper, serpapi, gh_headers, opencage, basic

N = "name"
@source(N, "nameapi_parse", keys=["NAMEAPI_KEY"])
def _(c): return POST("https://api.nameapi.org/rest/v5.3/parser/personnameparser", params={"apiKey": key("NAMEAPI_KEY")}, json_body={"inputPerson": {"type": "NaturalInputPerson", "personName": {"nameFields": [{"string": c.name, "fieldType": "FULLNAME"}]}}})

@source(N, "pdl_person_enrich", keys=["PDL_KEY"])
def _(c):
    if not (c.opts.get("loc") or c.opts.get("company")):
        return {"skipped": True, "reason": "PDL enrich needs name + (--loc or --company); pdl_person_search covers the name-only case"}
    p = {"name": c.name, "min_likelihood": 1, "pretty": "false"}
    if c.opts.get("loc"): p["location"] = c.opts["loc"]
    _d = c.opts.get("dob") or {}
    if _d.get("y") and _d.get("m") and _d.get("d"): p["birth_date"] = f"{_d['y']}-{_d['m']}-{_d['d']}"
    if c.opts.get("company"): p["company"] = c.opts["company"]
    return GET("https://api.peopledatalabs.com/v5/person/enrich", params=p, headers={"X-Api-Key": key("PDL_KEY")}, ok_404=True)

def _pdl_sum(d):
    rows = d.get("data") or []
    out = [f"- {len(rows)} record(s) returned (PDL charges 1 credit per record; free plan is small)"]
    for r in rows[:5]:
        out.append(f"  - **{r.get('full_name')}** | {r.get('job_title')} @ {r.get('job_company_name')} | {r.get('location_name')} | {r.get('linkedin_url')} | emails: {r.get('emails') or r.get('personal_emails')}")
    return "\n".join(out)

@source(N, "pdl_person_search", keys=["PDL_KEY"], summ=_pdl_sum)
def _(c):
    sql = "SELECT * FROM person WHERE full_name='%s'" % c.name.lower().replace("'", "''")
    if c.opts.get("loc"): sql += " AND location_name LIKE '%%%s%%'" % c.opts["loc"].lower().replace("'", "''")
    if c.opts.get("company"): sql += " AND job_company_name LIKE '%%%s%%'" % c.opts["company"].lower().replace("'", "''")
    return GET("https://api.peopledatalabs.com/v5/person/search", params={"sql": sql, "size": 3, "pretty": "false"}, headers={"X-Api-Key": key("PDL_KEY")}, ok_404=True)

def _ctx(c): return " ".join(x for x in (c.opts.get("loc"), c.opts.get("company")) if x)
@source(N, "serper_web", keys=["SERPER_KEY"])
def _(c): return serper(f'"{c.name}" {_ctx(c)}'.strip())
@source(N, "serper_social", keys=["SERPER_KEY"])
def _(c): return serper(f'"{c.name}" (site:linkedin.com/in OR site:facebook.com OR site:x.com OR site:instagram.com) {_ctx(c)}'.strip())
@source(N, "serpapi_web", keys=["SERPAPI_KEY"])
def _(c): return serpapi(f'"{c.name}" {_ctx(c)}'.strip())
@source(N, "github_user_search")
def _(c): return GET("https://api.github.com/search/users", params={"q": f"{c.name} in:name"}, headers=gh_headers())
@source(N, "stackexchange_users", keys=["STACKEXCHANGE_KEY"])
def _(c): return GET("https://api.stackexchange.com/2.3/users", params={"inname": c.name, "site": "stackoverflow", "pagesize": 15, "key": key("STACKEXCHANGE_KEY")})

G = ("latlon", "address")
NOM = {"User-Agent": "pivothound/1.1 (OSINT research tool)"}
@source(G, "opencage", keys=["OPENCAGE_KEY"])
def _(c): return opencage(c.q)

@source(G, "nominatim_reverse")
def _(c):
    if not c.latlon: return {"skipped": True, "reason": "input is not lat,lon"}
    return GET("https://nominatim.openstreetmap.org/reverse", params={"lat": c.latlon[0], "lon": c.latlon[1], "format": "jsonv2", "addressdetails": 1, "extratags": 1, "namedetails": 1}, headers=NOM)

@source(G, "nominatim_search")
def _(c):
    if c.latlon: return {"skipped": True, "reason": "input is lat,lon"}
    return GET("https://nominatim.openstreetmap.org/search", params={"q": c.q, "format": "jsonv2", "addressdetails": 1, "extratags": 1, "limit": 5}, headers=NOM)

@source(G, "sunrise_sunset")
def _(c):
    if not c.latlon: return {"skipped": True, "reason": "input is not lat,lon"}
    return GET("https://api.sunrise-sunset.org/json", params={"lat": c.latlon[0], "lng": c.latlon[1], "formatted": 0})

@source(G, "serper_web", keys=["SERPER_KEY"])
def _(c): return serper(f'"{c.q}"')

@source(G, "serpapi_web", keys=["SERPAPI_KEY"])
def _(c): return serpapi(f'"{c.q}"') if not c.latlon else {"skipped": True, "reason": "lat/lon input: web search not useful"}

@source(G, "wigle_networks_nearby", keys=["WIGLE_API_NAME", "WIGLE_API_TOKEN"])
def _(c):
    if not c.latlon: return {"skipped": True, "reason": "needs lat,lon"}
    la, lo = float(c.latlon[0]), float(c.latlon[1]); d = 0.003
    return GET("https://api.wigle.net/api/v2/network/search", params={"latrange1": la - d, "latrange2": la + d, "longrange1": lo - d, "longrange2": lo + d, "resultsPerPage": 25}, headers={"Authorization": basic(key("WIGLE_API_NAME"), key("WIGLE_API_TOKEN"))})
