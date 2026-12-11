from osintlib import source, GET, key, hudson, serper, serpapi

T = "phone"
@source(T, "numverify", keys=["NUMVERIFY_KEY"])
def _(c): return GET("https://apilayer.net/api/validate", params={"access_key": key("NUMVERIFY_KEY"), "number": c.digits})

@source(T, "veriphone", keys=["VERIPHONE_KEY"])
def _(c): return GET("https://api.veriphone.io/v2/verify", params={"phone": c.e164, "key": key("VERIPHONE_KEY")})

@source(T, "numlookupapi", keys=["NUMLOOKUPAPI_KEY"])
def _(c): return GET(f"https://api.numlookupapi.com/v1/validate/{c.e164}", params={"apikey": key("NUMLOOKUPAPI_KEY")})

@source(T, "abstract_phone", keys=["ABSTRACT_PHONE_KEY"])
def _(c): return GET("https://phoneintelligence.abstractapi.com/v1/", params={"api_key": key("ABSTRACT_PHONE_KEY"), "phone": c.digits})

@source(T, "hudsonrock_username(phone)")
def _(c): return hudson("username", c.e164)   # Hudson Rock indexes phone numbers as usernames

@source(T, "leakcheck_public")
def _(c): return GET("https://leakcheck.io/api/public", params={"check": c.digits})

def _q(c): return " OR ".join(f'"{f}"' for f in c.forms[1:5] + [c.e164])

@source(T, "serper_web", keys=["SERPER_KEY"])
def _(c): return serper(_q(c))

@source(T, "serper_web_plain", keys=["SERPER_KEY"])
def _(c): return serper(f'"{c.forms[1] if len(c.forms) > 1 else c.e164}"')

@source(T, "serpapi_web", keys=["SERPAPI_KEY"])
def _(c): return serpapi(_q(c))

