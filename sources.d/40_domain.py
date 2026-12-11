import re, requests, time
from osintlib import source, GET, POST, key, hudson, serper, serpapi, basic, SourceError, UA

T = "domain"
def _is_wp(d):
    for scheme in ("https", "http"):
        try: r = requests.get(f"{scheme}://{d}/", headers={"User-Agent": UA}, timeout=15)
        except requests.RequestException: continue
        t = r.text
        wp = bool(re.search(r"wp-content|wp-includes|wp-json", t)) or ('name="generator"' in t and "wordpress" in t.lower())
        m = re.search(r'<meta name="generator" content="WordPress ([0-9.]+)"', t, re.I) or re.search(r"wp-(?:includes|content)/[^\"']+\?ver=([0-9]+\.[0-9]+(?:\.[0-9]+)?)", t)
        return wp, (m.group(1) if m else None), r.url
    return False, None, None

@source(T, "wpscan", keys=["WPSCAN_KEY"])
def _(c):
    wp, ver, url = _is_wp(c.domain)
    if not wp: return {"skipped": True, "reason": f"{c.domain} does not look like WordPress (no wp-content/wp-includes/generator tag)"}
    out = {"wordpress_detected": True, "version": ver, "url": url}
    if ver: out["core_vulns"] = GET(f"https://wpscan.com/api/v3/wordpresses/{ver.replace('.', '')}", headers={"Authorization": f"Token token={key('WPSCAN_KEY')}"}, ok_404=True)
    else: out["note"] = "WordPress detected but version not found"
    return out

@source(T, "dnsdumpster", keys=["DNSDUMPSTER_KEY"])
def _(c): return GET(f"https://api.dnsdumpster.com/domain/{c.domain}", headers={"X-API-Key": key("DNSDUMPSTER_KEY")})

@source(T, "bevigil_subdomains", keys=["BEVIGIL_KEY"])
def _(c): return GET(f"https://osint.bevigil.com/api/{c.domain}/subdomains/", headers={"X-Access-Token": key("BEVIGIL_KEY")})

@source(T, "bevigil_urls", keys=["BEVIGIL_KEY"])
def _(c): return GET(f"https://osint.bevigil.com/api/{c.domain}/urls/", headers={"X-Access-Token": key("BEVIGIL_KEY")}, ok_404=True)

@source(T, "crtsh")
def _(c):
    d, last = c.domain, None
    for _i in range(3):
        try:
            r = requests.get("https://crt.sh/", params={"q": f"%.{d}", "output": "json"}, headers={"User-Agent": UA}, timeout=60)
            if r.status_code == 200:
                rows = r.json()
                names = sorted({n.strip() for row in rows for n in row.get("name_value", "").split("\n") if n.strip()})
                return {"cert_count": len(rows), "unique_names": names, "sample": rows[:25]}
            last = f"HTTP {r.status_code}"
        except (requests.RequestException, ValueError) as e: last = type(e).__name__
        time.sleep(3)
    raise SourceError(f"crt.sh failed ({last}); it is often overloaded - retry later")

@source(T, "certspotter", keys=["CERTSPOTTER_KEY"])
def _(c): return GET("https://api.certspotter.com/v1/issuances", params={"domain": c.domain, "include_subdomains": "true", "expand": "dns_names"}, headers={"Authorization": f"Bearer {key('CERTSPOTTER_KEY')}"})

@source(T, "hudsonrock_domain")
def _(c): return hudson("domain", c.domain)

@source(T, "dns_records")
def _(c):
    types = {"A": 1, "AAAA": 28, "MX": 15, "NS": 2, "TXT": 16, "SOA": 6, "CAA": 257, "CNAME": 5}; out = {}
    for t, n in types.items():
        try: out[t] = [a.get("data") for a in GET("https://dns.google/resolve", params={"name": c.domain, "type": t}).get("Answer", []) if a.get("type") == n]
        except SourceError as e: out[t] = f"error: {e}"
    return out

@source(T, "rdap_whois")
def _(c): return GET(f"https://rdap.org/domain/{c.domain}", ok_404=True)

@source(T, "wayback_cdx")
def _(c): 
    rows = GET("https://web.archive.org/cdx/search/cdx", params={"url": f"*.{c.domain}/*", "output": "json", "fl": "original,timestamp,statuscode", "collapse": "urlkey", "limit": 100})
    return {"count_returned": max(len(rows) - 1, 0), "rows": rows[1:]}

@source(T, "whoisxml_whois", keys=["WHOISXML_KEY"])
def _(c): return GET("https://www.whoisxmlapi.com/whoisserver/WhoisService", params={"apiKey": key("WHOISXML_KEY"), "domainName": c.domain, "outputFormat": "JSON"})

@source(T, "whoisxml_subdomains", keys=["WHOISXML_KEY"])
def _(c): return GET("https://subdomains.whoisxmlapi.com/api/v1", params={"apiKey": key("WHOISXML_KEY"), "domainName": c.domain})

@source(T, "securitytrails_domain", keys=["SECURITYTRAILS_KEY"])
def _(c): return GET(f"https://api.securitytrails.com/v1/domain/{c.domain}", headers={"APIKEY": key("SECURITYTRAILS_KEY")})

@source(T, "securitytrails_subdomains", keys=["SECURITYTRAILS_KEY"])
def _(c): return GET(f"https://api.securitytrails.com/v1/domain/{c.domain}/subdomains", params={"children_only": "false", "include_inactive": "true"}, headers={"APIKEY": key("SECURITYTRAILS_KEY")})

@source(T, "viewdns_reverse_ip", keys=["VIEWDNS_KEY"])
def _(c): return GET("https://api.viewdns.info/reverseip/", params={"host": c.domain, "apikey": key("VIEWDNS_KEY"), "output": "json"})

@source(T, "viewdns_whois", keys=["VIEWDNS_KEY"])
def _(c): return GET("https://api.viewdns.info/whois/", params={"domain": c.domain, "apikey": key("VIEWDNS_KEY"), "output": "json"})

@source(T, "urlscan", keys=["URLSCAN_KEY"])
def _(c): return GET("https://urlscan.io/api/v1/search/", params={"q": f"domain:{c.domain}", "size": 25}, headers={"API-Key": key("URLSCAN_KEY")})

@source(T, "otx_domain", keys=["OTX_KEY"])
def _(c): return GET(f"https://otx.alienvault.com/api/v1/indicators/domain/{c.domain}/general", headers={"X-OTX-API-KEY": key("OTX_KEY")})

@source(T, "otx_passive_dns", keys=["OTX_KEY"])
def _(c): return GET(f"https://otx.alienvault.com/api/v1/indicators/domain/{c.domain}/passive_dns", headers={"X-OTX-API-KEY": key("OTX_KEY")})

@source(T, "virustotal_domain", keys=["VIRUSTOTAL_KEY"])
def _(c): return GET(f"https://www.virustotal.com/api/v3/domains/{c.domain}", headers={"x-apikey": key("VIRUSTOTAL_KEY")}, ok_404=True)

@source(T, "virustotal_subdomains", keys=["VIRUSTOTAL_KEY"])
def _(c): return GET(f"https://www.virustotal.com/api/v3/domains/{c.domain}/subdomains", params={"limit": 40}, headers={"x-apikey": key("VIRUSTOTAL_KEY")}, ok_404=True)

@source(T, "netlas_domains", keys=["NETLAS_KEY"])
def _(c): return GET("https://app.netlas.io/api/domains/", params={"q": f"domain:*.{c.domain}", "source_type": "include", "start": 0, "fields": "domain,a,ns,mx"}, headers={"X-API-Key": key("NETLAS_KEY")})

@source(T, "zoomeye_domain", keys=["ZOOMEYE_KEY"])
def _(c): return GET("https://api.zoomeye.ai/domain/search", params={"q": c.domain, "type": 1}, headers={"API-KEY": key("ZOOMEYE_KEY")})

@source(T, "criminalip_domain", keys=["CRIMINALIP_KEY"])
def _(c): return GET("https://api.criminalip.io/v1/domain/scan", params={"query": c.domain}, headers={"x-api-key": key("CRIMINALIP_KEY")})

@source(T, "onyphe_domain", keys=["ONYPHE_KEY"])
def _(c): return GET(f"https://www.onyphe.io/api/v2/summary/domain/{c.domain}", headers={"Authorization": f"bearer {key('ONYPHE_KEY')}"}, ok_404=True)

@source(T, "hunter_domain_search", keys=["HUNTER_KEY"])
def _(c): return GET("https://api.hunter.io/v2/domain-search", params={"domain": c.domain, "api_key": key("HUNTER_KEY"), "limit": 10})

@source(T, "fullhunt", keys=["FULLHUNT_KEY"])
def _(c): return GET(f"https://fullhunt.io/api/v1/domain/{c.domain}/subdomains", headers={"X-API-KEY": key("FULLHUNT_KEY")}, ok_404=True, retries=2)

@source(T, "leakix_domain", keys=["LEAKIX_KEY"])
def _(c): return GET(f"https://leakix.net/domain/{c.domain}", headers={"api-key": key("LEAKIX_KEY"), "Accept": "application/json"}, ok_404=True)

@source(T, "pulsedive_domain", keys=["PULSEDIVE_KEY"])
def _(c): return GET("https://pulsedive.com/api/info.php", params={"indicator": c.domain, "key": key("PULSEDIVE_KEY"), "pretty": 0}, ok_404=True)

@source(T, "builtwith_free", keys=["BUILTWITH_KEY"])
def _(c): return GET("https://api.builtwith.com/free1/api.json", params={"KEY": key("BUILTWITH_KEY"), "LOOKUP": c.domain})

@source(T, "shodan_dns", keys=["SHODAN_KEY"])
def _(c): return GET(f"https://api.shodan.io/dns/domain/{c.domain}", params={"key": key("SHODAN_KEY")}, ok_404=True)

@source(T, "hostio_full", keys=["HOSTIO_TOKEN"])
def _(c): return GET(f"https://host.io/api/full/{c.domain}", params={"token": key("HOSTIO_TOKEN")}, ok_404=True)

@source(T, "xforce_url", keys=["XFORCE_KEY", "XFORCE_PASSWORD"])
def _(c): return GET(f"https://api.xforce.ibmcloud.com/url/{c.domain}", headers={"Authorization": basic(key("XFORCE_KEY"), key("XFORCE_PASSWORD"))}, ok_404=True)

@source(T, "urlhaus_host", keys=["ABUSECH_KEY"])
def _(c): return POST("https://urlhaus-api.abuse.ch/v1/host/", headers={"Auth-Key": key("ABUSECH_KEY")}, data={"host": c.domain})

@source(T, "grayhatwarfare_files", keys=["GRAYHATWARFARE_KEY"])
def _(c): return GET("https://buckets.grayhatwarfare.com/api/v2/files", params={"keywords": c.domain, "limit": 25}, headers={"Authorization": f"Bearer {key('GRAYHATWARFARE_KEY')}"})

@source(T, "hybridanalysis_domain", keys=["HYBRIDANALYSIS_KEY"])
def _(c): return POST("https://hybrid-analysis.com/api/v2/search/terms", headers={"api-key": key("HYBRIDANALYSIS_KEY"), "User-Agent": "Falcon Sandbox"}, data={"domain": c.domain})

@source(T, "leaklookup_domain", keys=["LEAKLOOKUP_KEY"])
def _(c): return POST("https://leak-lookup.com/api/search", data={"key": key("LEAKLOOKUP_KEY"), "type": "domain", "query": c.domain})

@source(T, "serper_site", keys=["SERPER_KEY"])
def _(c): return serper(f"site:{c.domain}")

@source(T, "serper_mentions", keys=["SERPER_KEY"])
def _(c): return serper(f"{c.domain} -site:{c.domain}")   # NB: Serper free tier rejects quoted bare-domain queries

@source(T, "serpapi_mentions", keys=["SERPAPI_KEY"])
def _(c): return serpapi(f'"{c.domain}" -site:{c.domain}')
