"""graphmap - entity connection map for PivotHound reports.

Builds a graph from data the run already has (target + pivot nodes, the pivot engine's not-followed candidates, and the structured results of every
lookup). It never queries anything. Writes into the report folder:

  graph.html     self-contained interactive map (vis-network is inlined, works offline)
  graph.graphml  for Gephi / yEd / Maltego import
  graph.json     {"meta", "nodes", "edges"}

Confidence classes: confirmed > likely > low (candidate the pivot engine did not follow) > unreliable (failed the false-positive control / denylisted).
"""
import json, os, re, datetime
from xml.sax.saxutils import escape as _xesc
import pivot as P

HERE = os.path.dirname(os.path.abspath(__file__))
VIS_JS = os.path.join(HERE, "third_party", "vis-network", "vis-network.min.js")
TEMPLATE = os.path.join(HERE, "graph_template.html")
RANK = {"unreliable": 0, "low": 1, "likely": 2, "confirmed": 3}
TYPE_MAP = {"latlon": "location", "address": "location"}
MAX_LOW, MAX_ACCOUNTS, MAX_MATCHES = 50, 400, 15
_BAD_XML = re.compile(r"[^\u0009\u000A\u000D\u0020-\uD7FF\uE000-\uFFFD]")

def _ssite(s): return re.sub(r"[^a-z0-9]", "", (s or "").lower())
def _s(v, n=300): return str(v if v is not None else "")[:n]

class Graph:
    def __init__(self, redact=None):
        self.nodes, self.edges, self.redact = {}, {}, redact or (lambda t: t)

    def _t(self, v, n=300): return self.redact(_s(v, n))

    def node(self, typ, key, label, conf="likely", score=None, hop=0, src=(), urls=(), details=None, seed=False):
        typ = TYPE_MAP.get(typ, typ)
        nid = "seed" if seed else f"{typ}:{key}"
        n = self.nodes.get(nid)
        if n is None:
            n = self.nodes[nid] = {"id": nid, "type": typ, "label": self._t(label, 80), "value": self._t(label, 300), "conf": conf, "score": score, "hop": hop,
                                   "seed": seed, "sources": [], "urls": [], "details": {}}
        else:
            if RANK[conf] > RANK[n["conf"]]: n["conf"] = conf
            if score is not None and (n["score"] is None or score > n["score"]): n["score"] = score
            n["hop"] = min(n["hop"], hop)
        for s in src:
            if s and s not in n["sources"]: n["sources"].append(self._t(s, 60))
        for u in urls:
            if u and re.match(r"https?://", str(u)) and u not in n["urls"] and len(n["urls"]) < 12: n["urls"].append(self._t(u, 500))
        for k, v in (details or {}).items():
            if v not in (None, "", [], {}) and k not in n["details"] and len(n["details"]) < 24: n["details"][self._t(k, 40)] = self._t(v if not isinstance(v, (dict, list)) else json.dumps(v, default=str), 300)
        return nid

    def edge(self, a, b, label, kind="found", srcs=(), conf="likely", note=""):
        if a == b or a not in self.nodes or b not in self.nodes: return
        k = (a, b); e = self.edges.get(k)
        if e is None: e = self.edges[k] = {"from": a, "to": b, "labels": [], "kind": kind, "conf": conf, "note": self._t(note, 200)}
        for s in list(srcs) or [label]:
            s = self._t(s, 60)
            if s and s not in e["labels"]: e["labels"].append(s)
        if RANK[conf] > RANK[e["conf"]]: e["conf"] = conf
        if kind == "pivot": e["kind"] = "pivot"

    def out(self):
        edges = [{"from": e["from"], "to": e["to"], "label": "+".join(e["labels"][:3]) + (f"+{len(e['labels'])-3}" if len(e["labels"]) > 3 else ""), "sources": e["labels"],
                  "kind": e["kind"], "conf": e["conf"], "note": e["note"]} for e in self.edges.values()]
        return list(self.nodes.values()), edges

# ------------------------------------------------------------------ enrichment from structured results
def _flat(d, keep=12):
    out = {}
    if isinstance(d, dict):
        for k, v in d.items():
            if isinstance(v, (str, int, float)) and not isinstance(v, bool) and v != "": out[k] = v
            if len(out) >= keep: break
    return out

def _enrich(g, pid, typ, hop, res, parent_conf):
    """Attach accounts, breaches, locations, images and image-search matches that this lookup found to node `pid`."""
    res = res or {}
    # ---- accounts (merged tool hits first, else site_probe)
    merged = res.get("username_hits") if isinstance(res.get("username_hits"), dict) else res.get("email_hits") if isinstance(res.get("email_hits"), dict) else None
    count = 0
    def account(site, url, conf, label_srcs, details=None, note=""):
        nonlocal count
        if count >= MAX_ACCOUNTS: return
        count += 1
        aid = g.node("account", f"{pid}|{_ssite(site)}", site, conf=conf, hop=hop, src=label_srcs, urls=[url], details=details)
        g.edge(pid, aid, "+".join(label_srcs[:3]) or "account", "found", label_srcs, conf, note)
    if merged:
        for h in merged.get("hits", []):
            account(h.get("site"), h.get("profile"), "confirmed" if h.get("confidence") == "confirmed" else "likely", list(h.get("seen_by") or ["tool"]), _flat(h.get("extra") or {}))
        for u in merged.get("unreliable_check", []):
            account(u.get("site"), u.get("profile"), "unreliable", list(u.get("tools") or ["tool"]), {"why unreliable": u.get("why")}, u.get("why", ""))
    sp = res.get("site_probe")
    if isinstance(sp, dict):
        if not merged:   # username_hits already contains site_probe's confirmed / likely hits
            for x in sp.get("confirmed_exists", []): account(x.get("site"), x.get("url"), "confirmed", ["site_probe"], {"page title": x.get("title"), "check": x.get("method")})
            for x in sp.get("likely_exists", []): account(x.get("site"), x.get("url"), "likely", ["site_probe"])
        for x in sp.get("unreliable_check_items", []):
            if not x.get("confirmed"): account(x.get("site"), x.get("url"), "unreliable", ["site_probe"], {"why unreliable": "site answers 200 for any handle"}, "site answers 200 for any handle")
    # ---- breaches / infostealers
    xb = res.get("xposedornot_breaches")
    if isinstance(xb, dict):
        for b in xb.get("breaches", []):
            for name in (b if isinstance(b, list) else [b]):
                if name: g.edge(pid, g.node("breach", _ssite(name), str(name), "likely", hop=hop, src=["xposedornot_breaches"], details={"listed by": "XposedOrNot"}), "xposedornot_breaches", "found", ["xposedornot_breaches"])
    lc = res.get("leakcheck_public")
    if isinstance(lc, dict):
        for s in lc.get("sources", []):
            nm = s.get("name") if isinstance(s, dict) else s
            if nm: g.edge(pid, g.node("breach", _ssite(nm), str(nm), "likely", hop=hop, src=["leakcheck_public"], details={"date": (s or {}).get("date") if isinstance(s, dict) else "", "fields exposed": ", ".join(lc.get("fields", [])[:8])}), "leakcheck_public", "found", ["leakcheck_public"])
    for hs in [k for k in res if k.startswith("hudsonrock")]:
        d = res[hs]
        if isinstance(d, dict) and d.get("stealers"):
            for st in d["stealers"][:5]:
                fam = st.get("stealer_family") or "infostealer"
                g.edge(pid, g.node("breach", "hr_" + _ssite(f"{fam}{st.get('date_compromised')}"), f"Infostealer log ({fam})", "likely", hop=hop, src=[hs],
                                   details={"date compromised": st.get("date_compromised"), "services (user/corporate)": f"{st.get('total_user_services')}/{st.get('total_corporate_services')}", "source": "Hudson Rock"}), hs, "found", [hs])
    # ---- locations
    def location(label, srcs, details=None, urls=()):
        if label and len(str(label).strip()) > 2:
            g.edge(pid, g.node("location", _ssite(label)[:60], str(label), "likely", hop=hop, src=srcs, urls=urls, details=details), srcs[0], "found", srcs)
    gp = ((res.get("img_exif") or {}).get("highlights") or {}).get("gps") if isinstance(res.get("img_exif"), dict) else None
    if gp: location(f"{gp.get('lat')}, {gp.get('lon')}", ["img_exif"], {"source": "embedded GPS"}, [gp.get("google_maps")])
    ip = res.get("ipwho_is")
    if isinstance(ip, dict) and ip.get("city"): location(", ".join(x for x in (ip.get("city"), ip.get("region"), ip.get("country")) if x), ["ipwho_is"], {"note": "IP geolocation is approximate"})
    for src in ("opencage", "nominatim_reverse", "nominatim_search"):
        d = res.get(src)
        if isinstance(d, dict):
            f = (d.get("results") or [{}])[0].get("formatted") if d.get("results") else d.get("display_name")
            if f: location(f, [src])
        elif isinstance(d, list) and d and isinstance(d[0], dict) and d[0].get("display_name"): location(d[0]["display_name"], [src])
    gu = (res.get("github_user") or {}).get("profile") if isinstance(res.get("github_user"), dict) else None
    if isinstance(gu, dict) and gu.get("location"): location(gu["location"], ["github_user"], {"note": "self-reported on profile"})
    gr = ((res.get("gravatar") or {}).get("profile") or {}).get("entry", [{}])[0] if isinstance(res.get("gravatar"), dict) and (res["gravatar"].get("profile") or {}).get("entry") else None
    if isinstance(gr, dict) and gr.get("currentLocation"): location(gr["currentLocation"], ["gravatar"], {"note": "self-reported on profile"})
    # ---- avatars / images
    def image(label, url, srcs):
        if url and str(url).startswith("http"): g.edge(pid, g.node("image", _ssite(url)[-60:], label, "likely", hop=hop, src=srcs, urls=[url]), srcs[0], "found", srcs)
    if isinstance(gu, dict): image("GitHub avatar", gu.get("avatar_url"), ["github_user"])
    if isinstance(gr, dict): image("Gravatar image", gr.get("thumbnailUrl"), ["gravatar"])
    # ---- social profile URL: the page itself, its handle, and what the public page said
    pp = res.get("profile_page")
    if isinstance(pp, dict):
        handle = pp.get("username") or pp.get("candidate_username")
        known = bool(pp.get("username"))
        conf = "confirmed" if known else "low"
        why = "handle in the profile URL" if known else "last path segment of an unrecognized URL"
        if handle:
            uid = g.node("username", str(handle).lower(), handle, conf, 80 if known else 35, hop, ["profile_page"],
                         urls=[pp.get("profile_url")] if pp.get("profile_url") else [], details={"platform": pp.get("platform") or "unknown", "why": why})
            g.edge(pid, uid, "profile_page", "found", ["profile_page"], conf, why)
        ident = pp.get("numeric_id") or pp.get("channel_id")
        if pp.get("platform"):
            label = pp["platform"]
            if pp.get("username"): label += " @" + str(pp["username"])
            elif ident: label += " id " + str(ident)
            account(label, pp.get("profile_url"), "confirmed" if (known or ident) else "likely", ["profile_page"],
                    {"handle": pp.get("username") or "", "numeric id": pp.get("numeric_id") or "", "channel id": pp.get("channel_id") or ""})
        for em in (pp.get("emails") or [])[:8]:
            g.edge(pid, g.node("email", str(em).lower(), em, "likely", 80, hop, ["profile_page"]), "profile_page", "found", ["profile_page"])
        for ph in (pp.get("phones") or [])[:6]:
            g.edge(pid, g.node("phone", re.sub(r"\D", "", str(ph)) or str(ph), ph, "likely", 80, hop, ["profile_page"]), "profile_page", "found", ["profile_page"])
        if pp.get("website"):
            g.edge(pid, g.node("site", _ssite(pp["website"])[-70:], str(pp["website"])[:60], "likely", hop=hop, src=["profile_page"], urls=[pp["website"]]), "profile_page", "found", ["profile_page"])
        if pp.get("avatar_url"):
            image("Profile avatar", pp["avatar_url"], ["profile_page"])
        if pp.get("location"):
            location(pp["location"], ["profile_page"], {"note": "self-reported on profile"})
        for link in (pp.get("outbound_links") or [])[:8]:
            g.edge(pid, g.node("site", _ssite(link)[-70:], str(link)[:60], "likely", hop=hop, src=["profile_page"], urls=[link]), "profile_page", "found", ["profile_page"])
    # ---- reverse-image matches (image mode)
    if typ == "image":
        for src in ("serpapi_lens", "serper_lens", "serpapi_reverse", "serpapi_yandex"):
            d = res.get(src)
            if not isinstance(d, dict): continue
            seen = 0
            for it in P._find_items(d):
                u = str(it.get("link") or it.get("url") or "")
                if u.startswith("http") and "serpapi.com" not in u and "google.com/search" not in u and seen < MAX_MATCHES:
                    seen += 1
                    g.edge(pid, g.node("site", _ssite(u)[-70:], str(it.get("title") or u)[:60], "likely", hop=hop, src=[src], urls=[u], details={"source": it.get("source")}), src, "found", [src])

# ------------------------------------------------------------------ build + write
def build(typ, val, nodes, all_res, dropped, var_rows=None, redact=None, min_conf=60, pivot_depth=1, img_meta=None):
    g = Graph(redact)
    ids = {}   # pivot-node id -> graph node id
    seed = nodes[0]
    sd = {}
    h = (all_res[0] or {}).get("img_hashes") if typ == "image" else None
    if isinstance(h, dict): sd = {"sha256": h.get("sha256"), "md5": h.get("md5"), "phash": (h.get("perceptual") or {}).get("phash"), "size": f"{h.get('width')}x{h.get('height')} {h.get('format')}"}
    seed_urls = []
    if typ == "image" and str(val).startswith("http"): seed_urls = [val]
    if typ == "social_profile_url": seed_urls = [val if str(val).startswith("http") else "https://" + str(val).lstrip("/")]
    ids[0] = g.node(typ, "", val if typ != "image" else os.path.basename(val.split("?")[0]) or val, "confirmed", 100, 0, ["target"], seed_urls, {"target type": typ, **sd}, seed=True)
    g.nodes["seed"]["value"] = g._t(val, 300)
    for i, n in enumerate(nodes):
        if i == 0: continue
        conf = "confirmed" if (n.get("conf", 0) >= 90 or len(n.get("corroborated_by", [])) >= 2) else "likely"
        srcs = n.get("corroborated_by") or []
        nid = g.node(n["type"], P.ckey(n["type"], n["value"]) if n["type"] in ("email", "username", "domain", "ip", "phone", "name") else _ssite(n["value"]), n["value"], conf, n.get("conf"), n["hop"], srcs,
                     details={"why followed": n.get("why"), "found via": n.get("via"), "pivot report": f"pivots/{os.path.basename(n['dir'])}/summary.md"})
        ids[n["id"]] = nid
        g.edge(ids.get(n["parent"], "seed"), nid, "+".join(srcs[:3]) or "pivot", "pivot", srcs or ["pivot"], conf, n.get("why", ""))
    for i, n in enumerate(nodes):
        _enrich(g, ids[n["id"]], n["type"], n["hop"], all_res[i], n.get("conf"))
    # candidates the engine saw but did not follow
    low = []
    for hop, t, e, par in dropped:
        low.append((hop, t, e, par))
    if pivot_depth == 0:
        try:
            ex = P.extract(all_res[0], exclude={(typ, P.ckey(typ, val))}, ptype=typ, needles=P.needles_for(typ, val), target=val if typ == "email" else None)
            low = [(1, t2, e, seed) for (t2, _ck), e in ex.items()]
        except Exception: low = []
    low.sort(key=lambda x: -x[2]["conf"])
    for hop, t, e, par in low[:MAX_LOW]:
        k = P.ckey(t, e["val"])
        existing = g.nodes.get(f"{t}:{k}")
        srcs = sorted(e["sources"])
        conf = "likely" if e["conf"] >= min_conf else "low"
        nid = g.node(t, k, e["val"], conf, e["conf"], hop, srcs, details={"not followed because": e.get("why")}) if not existing else existing["id"]
        g.edge(ids.get(par["id"], "seed"), nid, "+".join(srcs[:3]), "candidate", srcs, conf, e.get("why", ""))
    # generated handle variants that exist
    for v in (var_rows or []):
        if not v.get("confirmed"): continue
        strong = any(x.get("name_match") for x in v["confirmed"])
        uid = g.node("username", v["handle"].lower(), v["handle"], "likely" if strong else "low", v.get("score"), 1, ["handle variants"], details={"built from": v.get("origin")})
        g.edge("seed", uid, "handle variants", "candidate", ["handle variants"], "likely" if strong else "low", v.get("origin", ""))
        for x in v["confirmed"]:
            aid = g.node("account", f"{uid}|{_ssite(x.get('site'))}", x.get("site"), "likely" if x.get("name_match") else "low", hop=1, src=["handle variants"], urls=[x.get("url")], details={"page title": x.get("title"), "name matches": x.get("name_match")})
            g.edge(uid, aid, "handle variants", "found", ["handle variants"], "likely" if x.get("name_match") else "low")
    ns, es = g.out()
    return {"meta": {"target": g._t(val), "type": typ, "generated": datetime.datetime.now().astimezone().isoformat(timespec="seconds"), "pivot_depth": pivot_depth,
                     "counts": {"nodes": len(ns), "edges": len(es), **{c: sum(1 for n in ns if n["conf"] == c) for c in RANK}}, "tool": "PivotHound"}, "nodes": ns, "edges": es}

def _xml(s): return _xesc(_BAD_XML.sub("", str(s if s is not None else "")), {'"': "&quot;"})

def graphml(gr):
    L = ['<?xml version="1.0" encoding="UTF-8"?>', '<graphml xmlns="http://graphml.graphdrawing.org/xmlns" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:schemaLocation="http://graphml.graphdrawing.org/xmlns http://graphml.graphdrawing.org/xmlns/1.0/graphml.xsd">']
    for i, (nm, tp) in enumerate([("label", "string"), ("type", "string"), ("value", "string"), ("confidence", "string"), ("score", "double"), ("hop", "int"), ("seed", "boolean"), ("sources", "string"), ("urls", "string"), ("details", "string")]):
        L.append(f'  <key id="n_{nm}" for="node" attr.name="{nm}" attr.type="{tp}"/>')
    for nm, tp in [("label", "string"), ("sources", "string"), ("kind", "string"), ("confidence", "string"), ("note", "string")]:
        L.append(f'  <key id="e_{nm}" for="edge" attr.name="{nm}" attr.type="{tp}"/>')
    L.append('  <graph id="G" edgedefault="directed">')
    for n in gr["nodes"]:
        L.append(f'    <node id="{_xml(n["id"])}">')
        for k, v in (("label", n["label"]), ("type", n["type"]), ("value", n["value"]), ("confidence", n["conf"]), ("score", n["score"] if n["score"] is not None else ""), ("hop", n["hop"]), ("seed", str(n["seed"]).lower()),
                     ("sources", ", ".join(n["sources"])), ("urls", " ".join(n["urls"])), ("details", "; ".join(f"{a}={b}" for a, b in n["details"].items()))):
            if v != "": L.append(f'      <data key="n_{k}">{_xml(v)}</data>')
        L.append("    </node>")
    for i, e in enumerate(gr["edges"]):
        L.append(f'    <edge id="e{i}" source="{_xml(e["from"])}" target="{_xml(e["to"])}">')
        for k, v in (("label", e["label"]), ("sources", ", ".join(e["sources"])), ("kind", e["kind"]), ("confidence", e["conf"]), ("note", e["note"])):
            if v: L.append(f'      <data key="e_{k}">{_xml(v)}</data>')
        L.append("    </edge>")
    L += ["  </graph>", "</graphml>", ""]
    return "\n".join(L)

def html(gr, scrub=lambda t: t):
    tpl = open(TEMPLATE, encoding="utf-8").read()
    vis = open(VIS_JS, encoding="utf-8").read()
    data = scrub(json.dumps(gr, ensure_ascii=False)).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    title = gr["meta"]["target"].replace("<", "").replace(">", "").replace("&", "")[:80]
    # str.replace in this order: DATA/TITLE first, library last (so nothing inside the library is ever re-scanned)
    return tpl.replace("__TITLE__", title).replace("/*__DATA__*/", data).replace("/*__VIS__*/", vis)

def write(outdir, gr, scrub=lambda t: t):
    paths = {}
    for name, text in (("graph.html", html(gr, scrub)), ("graph.graphml", graphml(gr)), ("graph.json", json.dumps(gr, indent=2, ensure_ascii=False))):
        p = os.path.join(outdir, name)
        with open(p, "w", encoding="utf-8", newline="\n") as fh: fh.write(scrub(text) if name != "graph.html" else text)
        paths[name] = p
    return paths
