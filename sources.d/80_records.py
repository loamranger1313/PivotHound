"""Public-records sources for NAME lookups (and name + --loc). All are named rec_* so the report groups them under "## Records".
Matches are by name (and state/city when --loc is given), so other people with the same name will appear. Nothing here is used for pivoting."""
import csv, html, os, re
from osintlib import source, GET, key, parse_loc, name_parts, socrata_discover, socrata_query, SourceError, KEYS, addr_match

N = "name"
FF_UA = "Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0"


def _names(c):
    """Target name + any --alias values (Casey-supplied aliases/maiden names), de-duplicated, order kept."""
    out = []
    for n in [c.name] + list(c.opts.get("aliases") or []):
        if n and n.lower() not in [x.lower() for x in out] and len(n.split()) >= 2: out.append(n)
    return out or [c.name]

def _locs(c):
    """--loc values -> [(city, state)]; one entry per --loc / ';'-separated value."""
    raw = c.opts.get("locs") or ([c.opts["loc"]] if c.opts.get("loc") else [])
    out = []
    for r in raw:
        t = parse_loc(r)
        if t not in out and (t[0] or t[1]): out.append(t)
    return out

def _states(c): return sorted({st for _, st in _locs(c) if st})
def _cities(c): return {ct.lower() for ct, _ in _locs(c) if ct}

def _rank(r, c, birth=None, street=None):
    """Confidence label for a records row: location signals + age/DOB consistency. Labels never print the DOB itself."""
    pts, why = 0, []
    if r.get("city") and r["city"].lower() in _cities(c): pts += 2; why.append("city matches a --loc city")
    if r.get("state") and r["state"].upper() in _states(c): pts += 1; why.append("state matches")
    y = (c.opts.get("dob") or {}).get("y")
    if birth and y and str(birth).isdigit() and str(y).isdigit():
        bv, yv = int(birth), int(y)
        if (bv > 1900 and abs(bv - yv) <= 1) or (bv <= 120 and abs((2026 - yv) - bv) <= 1): pts += 3; why.append("age/DOB consistent")
    if street and c.opts.get("addr") and addr_match(street, c.opts["addr"]): pts += 4; why.append("address matches")
    r["match"] = ("HIGH" if pts >= 4 else "medium" if pts >= 2 else "low") + (": " + ", ".join(why) if why else ": name only")
    r["_pts"] = pts
    return r

def _agg(rows, key):
    seen, out = set(), []
    for r in sorted(rows, key=lambda r: -r.get("_pts", 0)):
        k = tuple(r.get(x) for x in key)
        if k in seen: continue
        seen.add(k); out.append(r)
    return out

def _tab(rows, cols, limit=15):
    if not rows: return "- no rows"
    out = ["| " + " | ".join(cols) + " |", "|" + "---|" * len(cols)]
    for r in rows[:limit]: out.append("| " + " | ".join(str(r.get(c, "") if r.get(c) is not None else "")[:48].replace("|", "/") for c in cols) + " |")
    if len(rows) > limit: out.append(f"| ... {len(rows) - limit} more in raw JSON |" + " |" * (len(cols) - 1))
    return "\n".join(out)

# ---- FEC individual contributions (Schedule A) via api.data.gov -------------------------------------------------------------
def _fec_sum(d):
    return f"- {d.get('total')} FEC record(s) returned over {d.get('calls')} queries ({d.get('filter')}); {len(d.get('rows', []))} exact-name rows kept, best match first\n" + _tab(d.get("rows", []), ["match", "name", "city", "state", "employer", "occupation", "date", "amount", "committee"], 25)

@source(N, "rec_fec_contributions", keys=["APIDATAGOV_API_KEY"], summ=_fec_sum)
def _(c):
    states = _states(c) or [None]; rows, total, calls = [], 0, 0
    for nm in _names(c):
        first, last = name_parts(nm)
        if not last: continue
        for st in states:
            p = {"api_key": key("APIDATAGOV_API_KEY"), "contributor_name": f"{last}, {first}", "per_page": 30, "sort": "-contribution_receipt_date", "is_individual": "true"}
            if st: p["contributor_state"] = st
            d = GET("https://api.open.fec.gov/v1/schedules/schedule_a/", params=p); calls += 1
            total += (d.get("pagination") or {}).get("count") or 0
            for r in d.get("results", []):
                n2 = (r.get("contributor_name") or "").lower()
                if first.lower() not in n2 or last.lower() not in n2: continue   # FEC search is fuzzy; keep exact first+last token matches only
                rows.append(_rank({"name": r.get("contributor_name"), "city": r.get("contributor_city"), "state": r.get("contributor_state"), "employer": r.get("contributor_employer"),
                     "occupation": r.get("contributor_occupation"), "date": (r.get("contribution_receipt_date") or "")[:10], "amount": r.get("contribution_receipt_amount"), "committee": (r.get("committee") or {}).get("name")}, c, street=r.get("contributor_street_1")))
    # recurring donations create dozens of identical rows: collapse by donor + committee (count, date range, total)
    groups = {}
    for x in sorted(rows, key=lambda x: -x.get("_pts", 0)):
        g = groups.setdefault((x["name"], x["city"], x["state"], x["employer"], x["occupation"], x["committee"]), dict(x, n=0, total_amount=0.0, dates=[]))
        g["n"] += 1; g["total_amount"] += float(x.get("amount") or 0); g["dates"].append(x.get("date") or "")
    rows = []
    for g in groups.values():
        ds = sorted(d for d in g["dates"] if d)
        g["date"] = (ds[0] + (".." + ds[-1] if len(ds) > 1 and ds[-1] != ds[0] else "")) if ds else ""
        g["amount"] = f"{g['total_amount']:.2f} ({g['n']}x)"; del g["dates"], g["total_amount"], g["n"]
        rows.append(g)
    rows.sort(key=lambda x: -x.get("_pts", 0))
    return {"total": total, "calls": calls, "filter": f"states={','.join(x for x in states if x) or 'none'}, {len(_names(c))} name(s)", "rows": rows[:60]}

# ---- NPI Registry (health-care providers), no key -----------------------------------------------------------------------------
def _npi_sum(d):
    return f"- {d.get('result_count')} provider record(s) with that exact first name ({d.get('dropped_prefix_matches', 0)} prefix matches dropped)" + (" (street address and phone omitted here; see raw JSON)" if d.get("rows") else "") + "\n" + _tab(d.get("rows", []), ["match", "npi", "name", "credential", "taxonomy", "city", "state", "last_updated"])

@source(N, "rec_npi_registry", summ=_npi_sum)
def _(c):
    states = _states(c) or [None]; rows, dropped = [], 0
    for nm in _names(c):
        first, last = name_parts(nm)
        if not last: continue
        for st in states:
            p = {"version": "2.1", "first_name": first, "last_name": last, "limit": 20, "use_first_name_alias": "true"}
            if st: p["state"] = st
            d = GET("https://npiregistry.cms.hhs.gov/api/", params=p)
            if d.get("Errors"): raise SourceError("; ".join(e.get("description", "") for e in d["Errors"])[:200])
            for r in d.get("results", []):
                b = r.get("basic", {})
                if (b.get("first_name") or "").lower() != first.lower(): dropped += 1; continue   # registry matches name prefixes (Jo -> Joanna)
                a = next((x for x in r.get("addresses", []) if x.get("address_purpose") == "LOCATION"), (r.get("addresses") or [{}])[0])
                t = next((x for x in r.get("taxonomies", []) if x.get("primary")), (r.get("taxonomies") or [{}])[0])
                rows.append(_rank({"npi": r.get("number"), "name": f"{b.get('first_name', '')} {b.get('last_name', '')}".strip(), "credential": b.get("credential"), "taxonomy": t.get("desc"), "city": a.get("city"), "state": a.get("state"), "last_updated": b.get("last_updated")}, c, street=a.get("address_1")))
    rows = _agg(rows, ("npi",))
    return {"result_count": len(rows), "dropped_prefix_matches": dropped, "rows": rows}

# ---- FAA aircraft registry (owner-name search, HTML scrape), no key ---------------------------------------------------------
def _faa_sum(d):
    return f"- {len(d.get('rows', []))} aircraft registered to owner names starting with the searched name(s) ({d.get('query')})" + (" (state cannot be filtered: the name search page shows no address)" if d.get("rows") else "") + "\n" + _tab(d.get("rows", []), ["match", "n_number", "owner", "make_model"])

@source(N, "rec_faa_aircraft", summ=_faa_sum)
def _(c):
    rows, qs = [], []
    for nm in _names(c):
        first, last = name_parts(nm)
        if not last: continue
        q = f"{last} {first}".upper(); qs.append(q)
        t = GET("https://registry.faa.gov/aircraftinquiry/Search/NameResult", params={"Nametxt": q, "sort_option": 1, "PageNo": 1}, headers={"User-Agent": FF_UA, "Accept": "text/html"}, as_text=True)
        for tr in re.findall(r"<tr class=\"devkit-table-row\" scope=\"row\">(.*?)</tr>", t, re.S):
            cells = re.findall(r"<td data-label=\"([^\"]+)\">(.*?)</td>", tr, re.S)
            v = {k: re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", "", re.sub(r"<br\s*/?>", " / ", x)))).strip() for k, x in cells}
            if v.get("N-Number"): rows.append({"match": "low: name only (page shows no address)", "n_number": v.get("N-Number"), "owner": v.get("Name / Address"), "make_model": v.get("Manufacturer Name / Model")})
    return {"query": f"{len(qs)} name(s)", "rows": _agg(rows, ("n_number",))}

# ---- CourtListener v4 search (party names). Anonymous search returns 401, so this needs COURTLISTENER_TOKEN -------------------
def _cl_sum(d):
    return f"- {d.get('count')} RECAP docket(s) with a party named like the target\n" + _tab(d.get("rows", []), ["case", "court", "filed", "docket", "parties"])

@source(N, "rec_courtlistener", keys=["COURTLISTENER_TOKEN"], summ=_cl_sum)
def _(c):
    rows, count = [], 0
    for nm in _names(c):
        d = GET("https://www.courtlistener.com/api/rest/v4/search/", params={"type": "r", "party_name": f'"{nm}"', "page_size": 15, "order_by": "dateFiled desc"}, headers={"Authorization": f"Token {key('COURTLISTENER_TOKEN')}"})
        count += d.get("count") or 0
        rows += [{"match": "low: name only", "case": r.get("caseName"), "court": r.get("court"), "filed": r.get("dateFiled"), "docket": r.get("docketNumber"), "parties": ", ".join((r.get("party") or [])[:4])} for r in d.get("results", [])]
    return {"count": count, "rows": _agg(rows, ("docket", "court"))}

# ---- Socrata: discovery + configurable dataset query (nothing is searched by default) ---------------------------------------------
def _soc_disc_sum(d):
    out = [f"- {d.get('total')} dataset(s) match; top {len(d.get('datasets', []))}:"]
    for x in d.get("datasets", []): out.append(f"  - **{x['name']}** ({x['domain']}, id `{x['id']}`, updated {x['updated']}) cols: {', '.join(x['columns'][:8])}")
    return "\n".join(out)

@source(N, "rec_socrata_discover", summ=_soc_disc_sum)
def _(c):
    q = c.opts.get("socrata_q")
    if not q: return {"skipped": True, "reason": "off by default: pass --socrata-q 'search terms' to search the Socrata catalog (datasets, not people)"}
    return socrata_discover(q, limit=10)

def _soc_q_sum(d):
    rows = d.get("rows", [])
    cols = list(rows[0].keys())[:7] if rows else []
    return f"- dataset {d.get('dataset')}: {len(rows)} row(s) ({d.get('query')})\n" + (_tab(rows, cols) if rows else "")

@source(N, "rec_socrata_dataset", summ=_soc_q_sum)
def _(c):
    ds = c.opts.get("socrata_dataset")
    if not ds: return {"skipped": True, "reason": "off by default: pass --socrata-dataset domain/dataset-id [--socrata-where SoQL]"}
    dom, _, did = ds.partition("/")
    if not did: raise SourceError("--socrata-dataset must look like data.example.gov/abcd-1234")
    where = c.opts.get("socrata_where")
    rows = socrata_query(dom, did, where=where, q=None if where else c.name, limit=25)
    return {"dataset": ds, "query": f"$where {where}" if where else f"$q '{c.name}'", "rows": rows if isinstance(rows, list) else []}

# ---- NC voter file (optional local file; see README: free bulk download at dl.ncsbe.gov) ---------------------------------------
def _ncv_sum(d):
    return f"- {len(d.get('rows', []))} match(es) in local file {d.get('file')} ({d.get('scanned'):,} rows scanned)\n" + _tab(d.get("rows", []), ["match", "first_name", "last_name", "middle_name", "city", "county", "status", "party", "registered"], 20)

@source(N, "rec_ncvoter_file", summ=_ncv_sum)
def _(c):
    path = os.environ.get("NCVOTER_FILE") or KEYS.get("NCVOTER_FILE")
    if not path: return {"skipped": True, "reason": "set NCVOTER_FILE to a downloaded NC voter file (ncvoter_Statewide.zip/.txt or a county file) to enable"}
    path = os.path.expanduser(path)
    if not os.path.exists(path): return {"skipped": True, "reason": f"NCVOTER_FILE not found: {path}"}
    if _states(c) and "NC" not in _states(c): return {"skipped": True, "reason": "NC voter file only applies when an NC location is given (or no location)"}
    want = {(name_parts(n)[0].upper(), name_parts(n)[1].upper()) for n in _names(c) if name_parts(n)[1]}
    rows, scanned = [], 0
    import io, zipfile
    if path.lower().endswith(".zip"):
        zf = zipfile.ZipFile(path); inner = next(n for n in zf.namelist() if n.lower().endswith(".txt")); fh = io.TextIOWrapper(zf.open(inner), encoding="latin-1", newline="")
    else: fh = open(path, encoding="latin-1", newline="")
    with fh:
        rd = csv.reader(fh, delimiter="\t"); hdr = [h.strip().strip('"').lower() for h in next(rd)]
        ix = {h: i for i, h in enumerate(hdr)}
        def g(r, k): return (r[ix[k]].strip().strip('"') if k in ix and ix[k] < len(r) else "")
        for r in rd:
            scanned += 1
            if (g(r, "first_name").upper(), g(r, "last_name").upper()) not in want: continue
            row = {"first_name": g(r, "first_name"), "last_name": g(r, "last_name"), "middle_name": g(r, "middle_name"), "city": g(r, "res_city_desc"), "state": "NC", "county": g(r, "county_desc"),
                   "zip": g(r, "zip_code"), "status": g(r, "voter_status_desc") or g(r, "status_cd"), "party": g(r, "party_cd"), "registered": g(r, "registr_dt"), "birth_year": g(r, "birth_year") or g(r, "birth_age")}
            rows.append(_rank(row, c, birth=row["birth_year"], street=g(r, "res_street_address")))
            if len(rows) >= 80: break
    return {"file": os.path.basename(path), "scanned": scanned, "rows": _agg(rows, ("first_name", "last_name", "city", "zip", "registered"))}
