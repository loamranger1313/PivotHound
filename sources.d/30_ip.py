import socket
from osintlib import source, GET, POST, key, hudson, serper, opencage, basic

T = "ip"
@source(T, "ipdata", keys=["IPDATA_KEY"])
def _(c): return GET(f"https://api.ipdata.co/{c.ip}", params={"api-key": key("IPDATA_KEY")})

@source(T, "ip2location", keys=["IP2LOCATION_KEY"])
def _(c): return GET("https://api.ip2location.io/", params={"key": key("IP2LOCATION_KEY"), "ip": c.ip})

@source(T, "ipgeolocation", keys=["IPGEOLOCATION_KEY"])
def _(c): return GET("https://api.ipgeolocation.io/ipgeo", params={"apiKey": key("IPGEOLOCATION_KEY"), "ip": c.ip})

@source(T, "abstract_ip", keys=["ABSTRACT_IP_KEY"])
def _(c): return GET("https://ip-intelligence.abstractapi.com/v1/", params={"api_key": key("ABSTRACT_IP_KEY"), "ip_address": c.ip})

@source(T, "proxycheck", keys=["PROXYCHECK_KEY"])
def _(c): return GET(f"https://proxycheck.io/v2/{c.ip}", params={"key": key("PROXYCHECK_KEY"), "vpn": 3, "asn": 1, "risk": 1, "port": 1, "seen": 1, "days": 30})

@source(T, "ipinfo", keys=["IPINFO_TOKEN"])
def _(c): return GET(f"https://ipinfo.io/{c.ip}/json", params={"token": key("IPINFO_TOKEN")})

@source(T, "whoisxml_ip_geo", keys=["WHOISXML_KEY"])
def _(c): return GET("https://ip-geolocation.whoisxmlapi.com/api/v1", params={"apiKey": key("WHOISXML_KEY"), "ipAddress": c.ip})

@source(T, "hudsonrock_ip")
def _(c): return hudson("ip", c.ip)

@source(T, "abuseipdb", keys=["ABUSEIPDB_KEY"])
def _(c): return GET("https://api.abuseipdb.com/api/v2/check", params={"ipAddress": c.ip, "maxAgeInDays": 90, "verbose": ""}, headers={"Key": key("ABUSEIPDB_KEY")})

@source(T, "greynoise_community", keys=["GREYNOISE_KEY"])
def _(c): return GET(f"https://api.greynoise.io/v3/community/{c.ip}", headers={"key": key("GREYNOISE_KEY")}, ok_404=True)

@source(T, "ipqualityscore", keys=["IPQS_KEY"])
def _(c): return GET(f"https://ipqualityscore.com/api/json/ip/{key('IPQS_KEY')}/{c.ip}", params={"strictness": 1, "allow_public_access_points": "true"})

@source(T, "shodan_internetdb")
def _(c): return GET(f"https://internetdb.shodan.io/{c.ip}", ok_404=True)

@source(T, "shodan_host", keys=["SHODAN_KEY"])
def _(c): return GET(f"https://api.shodan.io/shodan/host/{c.ip}", params={"key": key("SHODAN_KEY")}, ok_404=True)

@source(T, "censys_host", keys=["CENSYS_TOKEN"])
def _(c): return GET(f"https://api.platform.censys.io/v3/global/asset/host/{c.ip}", headers={"Authorization": f"Bearer {key('CENSYS_TOKEN')}"}, ok_404=True)

@source(T, "otx", keys=["OTX_KEY"])
def _(c): return GET(f"https://otx.alienvault.com/api/v1/indicators/{'IPv6' if ':' in c.ip else 'IPv4'}/{c.ip}/general", headers={"X-OTX-API-KEY": key("OTX_KEY")})

@source(T, "virustotal_ip", keys=["VIRUSTOTAL_KEY"])
def _(c): return GET(f"https://www.virustotal.com/api/v3/ip_addresses/{c.ip}", headers={"x-apikey": key("VIRUSTOTAL_KEY")}, ok_404=True)

@source(T, "criminalip", keys=["CRIMINALIP_KEY"])
def _(c): return GET("https://api.criminalip.io/v1/asset/ip/report/summary", params={"ip": c.ip}, headers={"x-api-key": key("CRIMINALIP_KEY")})

@source(T, "netlas_host", keys=["NETLAS_KEY"])
def _(c): return GET(f"https://app.netlas.io/api/host/{c.ip}/", headers={"X-API-Key": key("NETLAS_KEY")}, ok_404=True)

@source(T, "zoomeye_host", keys=["ZOOMEYE_KEY"])
def _(c): return GET("https://api.zoomeye.ai/host/search", params={"query": f"ip:{c.ip}"}, headers={"API-KEY": key("ZOOMEYE_KEY")})

@source(T, "onyphe_ip", keys=["ONYPHE_KEY"])
def _(c): return GET(f"https://www.onyphe.io/api/v2/summary/ip/{c.ip}", headers={"Authorization": f"bearer {key('ONYPHE_KEY')}"}, ok_404=True)

@source(T, "pulsedive_ip", keys=["PULSEDIVE_KEY"])
def _(c): return GET("https://pulsedive.com/api/info.php", params={"indicator": c.ip, "key": key("PULSEDIVE_KEY"), "pretty": 0}, ok_404=True)

@source(T, "leakix_host", keys=["LEAKIX_KEY"])
def _(c): return GET(f"https://leakix.net/host/{c.ip}", headers={"api-key": key("LEAKIX_KEY"), "Accept": "application/json"}, ok_404=True)

@source(T, "networksdb_ip", keys=["NETWORKSDB_KEY"])
def _(c): return POST("https://networksdb.io/api/ip-info", headers={"X-Api-Key": key("NETWORKSDB_KEY")}, data={"ip": c.ip})

@source(T, "xforce_ip", keys=["XFORCE_KEY", "XFORCE_PASSWORD"])
def _(c): return GET(f"https://api.xforce.ibmcloud.com/ipr/{c.ip}", headers={"Authorization": basic(key("XFORCE_KEY"), key("XFORCE_PASSWORD"))}, ok_404=True)

@source(T, "urlscan_ip", keys=["URLSCAN_KEY"])
def _(c): return GET("https://urlscan.io/api/v1/search/", params={"q": f"page.ip:\"{c.ip}\"", "size": 20}, headers={"API-Key": key("URLSCAN_KEY")})

@source(T, "urlhaus_host", keys=["ABUSECH_KEY"])
def _(c): return POST("https://urlhaus-api.abuse.ch/v1/host/", headers={"Auth-Key": key("ABUSECH_KEY")}, data={"host": c.ip})

@source(T, "hostio_ip_domains", keys=["HOSTIO_TOKEN"])
def _(c): return GET(f"https://host.io/api/domains/ip/{c.ip}", params={"token": key("HOSTIO_TOKEN"), "limit": 50}, ok_404=True)

@source(T, "geojs")            # no key (ip-api.com is unreachable from this box's network, so geojs is used instead)
def _(c): return GET(f"https://get.geojs.io/v1/ip/geo/{c.ip}.json")

@source(T, "ipwho_is")         # no key
def _(c): return GET(f"https://ipwho.is/{c.ip}")

@source(T, "reverse_dns")
def _(c):
    try:
        h = socket.gethostbyaddr(c.ip); return {"hostname": h[0], "aliases": h[1]}
    except Exception as e:
        return {"hostname": None, "note": str(e)}

@source(T, "serper_web", keys=["SERPER_KEY"])
def _(c): return serper(f'"{c.ip}"')

def _coords(results):
    for name in ("ipdata", "ipgeolocation", "ip2location", "ipinfo", "geojs", "ipwho_is"):
        d = results.get(name)
        if not isinstance(d, dict): continue
        try:
            if "loc" in d: la, lo = d["loc"].split(","); return float(la), float(lo)
            return float(d.get("latitude", d.get("lat"))), float(d.get("longitude", d.get("lon")))
        except Exception: continue

@source(T, "opencage_reverse_of_ip_coords", keys=["OPENCAGE_KEY"], phase=2)   # without a key: nominatim reverse below
def _(c):
    co = _coords(c.results)
    if not co: return {"skipped": True, "reason": "no coordinates returned by the geo sources"}
    return opencage(f"{co[0]},{co[1]}")

@source(T, "nominatim_reverse_of_ip_coords", phase=2)   # no key
def _(c):
    co = _coords(c.results)
    if not co: return {"skipped": True, "reason": "no coordinates returned by the geo sources"}
    return GET("https://nominatim.openstreetmap.org/reverse", params={"lat": co[0], "lon": co[1], "format": "jsonv2", "zoom": 10}, headers={"User-Agent": "pivothound/1.1 (+https://github.com/loamranger1313/PivotHound)"})
