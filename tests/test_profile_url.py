"""Profile URL parsing, pivot confidence and graph links. No network."""
import os, subprocess, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import graphmap as GM
import pivot as P
import profileurl as U

CHANNEL = "UC_x5XG1OV2P6uZZ5FSM9Ttw"
STEAM64 = "76561198000000000"

class ParseTests(unittest.TestCase):
    def check(self, url, **expect):
        got = U.parse_profile_url(url)
        for key, value in expect.items():
            self.assertEqual(got.get(key), value, f"{url} -> {key}: {got.get(key)!r} != {value!r} ({got})")

    def test_github_shapes(self):
        for url in ("https://github.com/Torvalds", "http://github.com/Torvalds/", "github.com/Torvalds",
                    "HTTPS://WWW.GitHub.com/Torvalds/", "//github.com/Torvalds", "https://github.com/Torvalds?utm_source=tw&tab=repositories#readme"):
            self.check(url, platform="GitHub", username="Torvalds", numeric_id=None, kind="profile", canonical="https://github.com/Torvalds", error=None)
        self.check("https://github.com/Torvalds/linux", platform="GitHub", username="Torvalds", kind="post")
        self.check("https://github.com/topics/python", platform="GitHub", username=None, kind="non_profile")
        self.check("https://github.com/", platform="GitHub", username=None, kind="non_profile")

    def test_x_and_twitter_shapes(self):
        for url in ("https://x.com/someone", "https://twitter.com/someone/", "https://www.twitter.com/someone",
                    "https://mobile.twitter.com/someone", "https://m.twitter.com/someone", "HTTPS://X.COM/someone?s=21&utm_source=x#frag"):
            self.check(url, platform="X/Twitter", username="someone", kind="profile")
        self.check("https://x.com/someone/status/123456", platform="X/Twitter", username="someone", numeric_id=None, kind="post")
        self.check("https://twitter.com/i/web/status/123", platform="X/Twitter", username=None, kind="non_profile")
        self.check("https://x.com/@someone", platform="X/Twitter", username="someone", kind="profile")

    def test_instagram_facebook(self):
        self.check("https://www.Instagram.com/Some.User/?igshid=abc&utm_source=ig", platform="Instagram", username="Some.User", kind="profile", canonical="https://instagram.com/Some.User")
        self.check("https://instagram.com/p/ABC123/", platform="Instagram", username=None, kind="non_profile")
        self.check("https://m.facebook.com/profile.php?id=12345&sk=about&fbclid=zzz", platform="Facebook", username=None, numeric_id="12345", kind="profile")
        self.check("https://www.facebook.com/people/Ada-Lovelace/100044/", platform="Facebook", username=None, numeric_id="100044", display_name="Ada Lovelace", kind="profile")
        self.check("https://facebook.com/zuck", platform="Facebook", username="zuck", numeric_id=None, kind="profile")
        self.check("https://www.facebook.com/100003", platform="Facebook", username=None, numeric_id="100003")

    def test_tiktok_reddit_youtube(self):
        self.check("https://www.tiktok.com/@some.user/", platform="TikTok", username="some.user", kind="profile")
        self.check("https://www.tiktok.com/@some.user/video/123", platform="TikTok", username="some.user", kind="post")
        self.check("https://vm.tiktok.com/ZMabc12", platform="TikTok", username=None, kind="short", short=True)
        self.check("https://vt.tiktok.com/ZMabc12/", platform="TikTok", username=None, kind="short")
        self.check("https://old.reddit.com/u/spez", platform="Reddit", username="spez", kind="profile")
        self.check("https://www.reddit.com/user/spez/", platform="Reddit", username="spez", kind="profile")
        self.check("https://reddit.com/user/spez/comments/abc/title", platform="Reddit", username="spez", kind="post")
        self.check("https://reddit.com/r/python", platform="Reddit", username=None, kind="non_profile", candidate_username=None)
        self.check("https://www.youtube.com/@SomeHandle", platform="YouTube", username="SomeHandle", channel_id=None, kind="profile")
        self.check("https://youtube.com/c/SomeHandle/", platform="YouTube", username="SomeHandle", kind="profile")
        self.check("https://m.youtube.com/user/SomeHandle", platform="YouTube", username="SomeHandle", kind="profile")
        self.check(f"https://www.youtube.com/channel/{CHANNEL}", platform="YouTube", username=None, channel_id=CHANNEL, kind="profile")
        self.check("https://youtube.com/watch?v=dQw4w9WgXcQ&si=tracking", platform="YouTube", username=None, opaque_id="dQw4w9WgXcQ", kind="post")
        self.check("https://youtu.be/dQw4w9WgXcQ?si=abc", platform="YouTube", username=None, kind="short")
        self.check("https://youtube.com/shorts/dQw4w9WgXcQ", platform="YouTube", username=None, kind="post")

    def test_linkedin_twitch_steam_telegram_mastodon_linkhub(self):
        self.check("https://www.linkedin.com/in/ada-lovelace/", platform="LinkedIn", username="ada-lovelace", kind="profile")
        self.check("https://linkedin.com/pub/ada-lovelace/1/2/3", platform="LinkedIn", username="ada-lovelace", kind="profile")
        self.check("https://www.twitch.tv/someuser", platform="Twitch", username="someuser", kind="profile")
        self.check("https://steamcommunity.com/id/Chet/", platform="Steam", username="Chet", kind="profile")
        self.check(f"https://steamcommunity.com/profiles/{STEAM64}", platform="Steam", username=None, numeric_id=STEAM64, kind="profile")
        self.check("https://t.me/someuser", platform="Telegram", username="someuser", kind="profile")
        self.check("https://telegram.me/someuser/", platform="Telegram", username="someuser", kind="profile")
        self.check("https://t.me/someuser/42", platform="Telegram", username="someuser", kind="post")
        self.check("https://t.me/joinchat/AAAA", platform="Telegram", username=None, kind="non_profile")
        self.check("https://infosec.exchange/@ada", platform="Mastodon", username="ada", kind="profile")
        self.check("https://chaos.social/@ada/10999", platform="Mastodon", username="ada", kind="post")
        self.check("https://linktr.ee/ada/", platform="Linktree", username="ada", kind="profile", link_hub=True)
        self.check("https://about.me/ada", platform="About.me", username="ada", link_hub=True)
        self.check("ada.carrd.co", platform="Carrd", username="ada", link_hub=True)

    def test_unknown_and_junk(self):
        self.check("https://random.example/foo/coolhandle/", platform=None, username=None, candidate_username="coolhandle", kind="unknown")
        self.check("https://random.example/123456", platform=None, username=None, candidate_username=None)
        self.check("https://random.example/index.html", platform=None, candidate_username=None)
        self.check("https://random.example/", platform=None, candidate_username=None, kind="unknown")
        self.assertEqual(U.parse_profile_url("not a url").get("error"), "not a URL")
        self.assertEqual(U.parse_profile_url("").get("error"), "not a URL")
        self.check("bit.ly/AbCd12", platform=None, username=None, kind="short")
        self.check("https://t.co/AbCd12", platform="X/Twitter", username=None, kind="short")

    def test_shortener_redirect_and_private_hop(self):
        def get(url):
            if "vm.tiktok.com" in url:
                return 302, {"Location": "https://www.tiktok.com/@real.user/video/99?utm_source=share"}, ""
            if "tiktok.com/@real.user" in url:
                html = """<html><head>
                <meta property="og:title" content="Real User">
                <meta property="og:description" content="Email me hi@lovelace.dev or +1 415-555-2671">
                <meta property="og:image" content="https://cdn.example/a.png">
                </head><body><a rel="me" href="https://github.com/ada">gh</a></body></html>"""
                return 200, {"Content-Type": "text/html; charset=utf-8"}, html
            raise AssertionError(url)
        fetched = U.follow_redirects("https://vm.tiktok.com/ZMabc12", get)
        self.assertIn("/@real.user", fetched["final_url"])
        again = U.parse_profile_url(fetched["final_url"])
        self.assertEqual(again["username"], "real.user")
        self.assertEqual(again["kind"], "post")
        def bounce(url):
            if url.startswith("https://bit.ly/"):
                return 302, {"Location": "http://127.0.0.1/latest/meta-data"}, ""
            raise AssertionError("private hop was fetched: " + url)
        with self.assertRaises(ValueError):
            U.follow_redirects("https://bit.ly/AbCd12", bounce)
        self.assertFalse(U.public_http_url("http://127.0.0.1/x"))
        self.assertFalse(U.public_http_url("http://169.254.169.254/"))
        self.assertTrue(U.public_http_url("https://github.com/someone"))

    def test_html_and_api_merge_without_network(self):
        html = U.extract_html(
            '<html><head><meta property="og:title" content="Page Title"><meta property="og:description" content="hi@lovelace.dev">'
            '<meta property="og:image" content="https://cdn.example/a.png"></head>'
            '<a rel="me" href="https://github.com/ada">x</a>'
            '<a href="https://evil.example/nav">nav</a></html>',
            "https://linktr.ee/ada", link_hub=True)
        self.assertEqual(html["display_name"], "Page Title")
        self.assertIn("hi@lovelace.dev", html["emails"])
        self.assertIn("https://github.com/ada", html["outbound_links"])
        self.assertIn("https://evil.example/nav", html["outbound_links"])
        quiet = U.extract_html(html and '<a href="https://evil.example/nav">nav</a><meta property="og:description" content="bio">', "https://github.com/ada", link_hub=False)
        self.assertEqual(quiet["outbound_links"], [])
        gh = U.map_github({"login": "ada", "name": "Ada Lovelace", "bio": "notes", "blog": "lovelace.dev", "email": "hi@lovelace.dev", "twitter_username": "ada", "avatar_url": "https://avatars.example/a", "location": "London"})
        self.assertEqual(gh["username"], "ada")
        self.assertEqual(gh["website"], "https://lovelace.dev")
        self.assertEqual(gh["outbound_links"], ["https://x.com/ada"])
        self.assertIsNone(U.map_github({"_not_found": True}))
        yt = U.map_youtube_oembed({"author_name": "Some Handle", "author_url": "https://www.youtube.com/@SomeHandle", "thumbnail_url": "https://i.example/t.jpg"})
        self.assertEqual(yt["username"], "SomeHandle")
        ch = U.map_youtube_oembed({"author_name": "Channel", "author_url": f"https://www.youtube.com/channel/{CHANNEL}"})
        self.assertIsNone(ch.get("username"))
        self.assertEqual(ch["channel_id"], CHANNEL)

    def test_investigate_uses_injected_fetch_only(self):
        def get(url):
            if "vm.tiktok.com" in url:
                return 301, {"Location": "/redirected"}, ""
            self.assertIn("tiktok.com", url)
            return 200, {"Content-Type": "text/html"}, '<meta property="og:title" content="From HTML"><meta property="og:description" content="reach me at hi@lovelace.dev">'
        calls = []
        def api(parsed):
            calls.append(parsed.get("username"))
            return {"display_name": "From API", "bio": "api bio"}
        # Location "/redirected" is joined onto the short host; give a real profile redirect instead.
        def get2(url):
            if "vm.tiktok.com" in url:
                return 302, {"Location": "https://www.tiktok.com/@real.user/video/99"}, ""
            return 200, {"Content-Type": "text/html"}, '<meta property="og:title" content="From HTML"><meta property="og:description" content="reach me at hi@lovelace.dev">'
        rec = U.investigate("https://vm.tiktok.com/ZMabc12?utm_source=share", get=get2, api=api)
        self.assertEqual(rec["username"], "real.user")
        self.assertEqual(rec["platform"], "TikTok")
        self.assertEqual(rec["kind"], "post")
        self.assertEqual(rec["display_name"], "From API")
        self.assertIn("hi@lovelace.dev", rec["emails"])
        self.assertEqual(calls, ["real.user"])
        self.assertTrue(rec["submitted_url"].startswith("https://vm.tiktok.com/"))
        def boom(url):
            raise AssertionError("fetched " + url)
        def boom_api(parsed):
            raise AssertionError("api " + str(parsed.get("host")))
        private = U.investigate("http://127.0.0.1/@ada", get=boom, api=boom_api)
        self.assertIn("non-public", private.get("page_error") or "")
        self.assertEqual(private.get("username"), "ada")


class PivotAndGraphTests(unittest.TestCase):
    def test_known_handle_is_followed_numeric_id_is_not(self):
        rec = U.to_result(U.parse_profile_url("https://github.com/Torvalds"))
        rec["bio"] = "mail hi@lovelace.dev"
        rec["phone"] = ["+1 415-555-2671"]
        rec["website"] = "https://lovelace.dev"
        found = P.extract({"profile_page": rec}, ptype="social_profile_url", needles=P.needles_for("social_profile_url", rec["profile_url"]))
        user = found[("username", "torvalds")]
        self.assertGreaterEqual(user["conf"], 60)
        self.assertIn(("email", "hi@lovelace.dev"), found)
        self.assertGreaterEqual(found[("email", "hi@lovelace.dev")]["conf"], 60)
        self.assertTrue(any(t == "phone" for t, _k in found), found)
        self.assertIn(("domain", "lovelace.dev"), found)
        num = U.to_result(U.parse_profile_url("https://www.facebook.com/profile.php?id=12345"))
        num["bio"] = "no handle here"
        found_id = P.extract({"profile_page": num}, ptype="social_profile_url")
        self.assertFalse(any(t == "username" for t, _k in found_id), found_id)
        chan = U.to_result(U.parse_profile_url(f"https://www.youtube.com/channel/{CHANNEL}"))
        found_ch = P.extract({"profile_page": chan}, ptype="social_profile_url")
        self.assertFalse(any(t == "username" for t, _k in found_ch), found_ch)
        self.assertNotIn(CHANNEL.lower(), {k[1] for k in found_ch})

    def test_post_url_uses_author_not_status_id(self):
        rec = U.to_result(U.parse_profile_url("https://x.com/someone/status/1234567890"))
        found = P.extract({"profile_page": rec}, ptype="social_profile_url")
        self.assertIn(("username", "someone"), found)
        self.assertNotIn(("username", "1234567890"), found)
        self.assertGreaterEqual(found[("username", "someone")]["conf"], 60)

    def test_unknown_site_is_low_confidence(self):
        rec = U.to_result(U.parse_profile_url("https://random.example/foo/coolhandle"))
        self.assertEqual(rec["candidate_username"], "coolhandle")
        self.assertIsNone(rec["username"])
        found = P.extract({"profile_page": rec}, ptype="social_profile_url")
        self.assertEqual(found[("username", "coolhandle")]["conf"], U.CANDIDATE_CONF)
        self.assertLess(found[("username", "coolhandle")]["conf"], P.MIN_CONF_DEFAULT)
        topics = U.to_result(U.parse_profile_url("https://github.com/topics/python"))
        found_topics = P.extract({"profile_page": topics}, ptype="social_profile_url")
        self.assertFalse(any(t == "username" for t, _k in found_topics), found_topics)

    def test_graph_links_url_to_account_and_handle(self):
        url = "https://github.com/Torvalds"
        rec = U.to_result(U.parse_profile_url(url))
        rec["emails"] = ["hi@lovelace.dev"]
        nodes = [{"id": 0, "type": "social_profile_url", "value": url, "parent": None, "hop": 0, "dir": "reports/x"}]
        gr = GM.build("social_profile_url", url, nodes, [{"profile_page": rec}], [], pivot_depth=0)
        by_id = {n["id"]: n for n in gr["nodes"]}
        seed = next(n for n in gr["nodes"] if n["seed"])
        self.assertIn("github.com/Torvalds", " ".join(seed["urls"]))
        users = [n for n in gr["nodes"] if n["type"] == "username" and n["value"].lower() == "torvalds"]
        self.assertTrue(users)
        self.assertEqual(users[0]["conf"], "confirmed")
        self.assertTrue(any(e["from"] == seed["id"] and e["to"] == users[0]["id"] for e in gr["edges"]))
        self.assertTrue(any(n["type"] == "account" and "GitHub" in n["label"] for n in gr["nodes"]))
        self.assertTrue(any(n["type"] == "email" and n["value"] == "hi@lovelace.dev" for n in gr["nodes"]))
        unknown = U.to_result(U.parse_profile_url("https://random.example/coolhandle"))
        gr2 = GM.build("social_profile_url", "https://random.example/coolhandle", nodes, [{"profile_page": unknown}], [], pivot_depth=0)
        low = [n for n in gr2["nodes"] if n["type"] == "username"]
        self.assertTrue(low)
        self.assertTrue(all(n["conf"] == "low" for n in low))
        num = U.to_result(U.parse_profile_url(f"https://steamcommunity.com/profiles/{STEAM64}"))
        gr3 = GM.build("social_profile_url", num["profile_url"], nodes, [{"profile_page": num}], [], pivot_depth=0)
        self.assertFalse(any(n["type"] == "username" and n["value"] == STEAM64 for n in gr3["nodes"]))
        self.assertTrue(any(n["type"] == "account" and STEAM64 in n["label"] for n in gr3["nodes"]))

    def test_login_wall_drops_generic_title_and_keeps_real_metadata(self):
        wall = U.extract_html(
            "<html><head><title>Instagram</title>"
            '<meta property="og:title" content="Instagram">'
            '<meta property="og:description" content="Log in to Instagram">'
            '<a rel="me" href="https://evil.example/login">x</a></head></html>',
            "https://www.instagram.com/ahenderson12", platform="Instagram")
        self.assertTrue(wall["login_wall"])
        self.assertIsNone(wall["display_name"])
        self.assertIsNone(wall["bio"])
        self.assertEqual(wall["outbound_links"], [])
        self.assertEqual(wall["emails"], [])
        real = U.extract_html(
            "<html><head><title>Instagram</title>"
            '<meta property="og:description" content="12 Followers, 3 Following, 1 Post - See Instagram photos and videos from Ada Lovelace (@ahenderson12)">'
            '<script type="application/ld+json">{"@type":"Person","name":"Ada Lovelace","description":"public bio"}</script>'
            "</head></html>",
            "https://www.instagram.com/ahenderson12", platform="Instagram")
        self.assertFalse(real["login_wall"])
        self.assertEqual(real["display_name"], "Ada Lovelace")
        self.assertEqual(real["bio"], "public bio")
        def get(url):
            return 200, {"Content-Type": "text/html; charset=utf-8"}, "<title>Instagram</title><meta property=\"og:description\" content=\"Log in to Instagram\">"
        rec = U.investigate("http://instagram.com/ahenderson12", get=get, api=lambda parsed: None)
        self.assertEqual(rec["username"], "ahenderson12")
        self.assertTrue(rec["login_wall"])
        self.assertIsNone(rec["display_name"])
        self.assertIsNone(rec["bio"])

    def test_profile_urls_are_not_personal_domains(self):
        url = "https://www.duolingo.com/profile/ahenderson12"
        maigret = {"found": [{"site": "Duolingo", "profile": url, "extra": {"username": "ahenderson12", "url": url}}]}
        hits = {"hits": [{"site": "Duolingo", "profile": url, "seen_by": ["maigret"], "extra": {"url": url}, "confidence": "confirmed"}]}
        found = P.extract({"maigret": maigret, "username_hits": hits}, ptype="username", needles=["ahenderson12"])
        self.assertNotIn(("domain", "duolingo.com"), found)
        self.assertFalse(any(k[0] == "domain" and "duolingo" in k[1] for k in found), found)
        own = P.extract({"profile_page": {"website": "https://lovelace.dev", "username": "ahenderson12"}}, ptype="username", needles=["ahenderson12"])
        self.assertIn(("domain", "lovelace.dev"), own)
        self.assertGreaterEqual(own[("domain", "lovelace.dev")]["conf"], 60)
        gh = P.extract({"profile_page": {"website": "https://github.com/ahenderson12"}}, ptype="username", needles=["ahenderson12"])
        self.assertNotIn(("domain", "github.com"), gh)

    def test_search_snippet_emails_stay_below_the_pivot_threshold(self):
        snippet = {"organic_results": [{"title": "Staff directory", "link": "https://schools.nyc.gov/staff",
                    "snippet": "ahenderson12@ rhenderson7@schools.nyc.gov and ahenderson12@schools.nyc.gov near ahenderson12"}]}
        found = P.extract({"serpapi_web": snippet}, ptype="username", needles=["ahenderson12"])
        emails = {k[1]: e for k, e in found.items() if k[0] == "email"}
        self.assertFalse(any(addr.endswith("@") or "." not in addr.split("@", 1)[-1] for addr in emails))
        self.assertIn("rhenderson7@schools.nyc.gov", emails)
        self.assertLess(emails["rhenderson7@schools.nyc.gov"]["conf"], P.MIN_CONF_DEFAULT)
        self.assertIn("ahenderson12@schools.nyc.gov", emails)
        self.assertLess(emails["ahenderson12@schools.nyc.gov"]["conf"], P.MIN_CONF_DEFAULT)
        both = P.extract({
            "serpapi_web": snippet,
            "profile_page": {"bio": "write me at ahenderson12@schools.nyc.gov", "username": "ahenderson12"},
        }, ptype="username", needles=["ahenderson12"])
        self.assertGreaterEqual(both[("email", "ahenderson12@schools.nyc.gov")]["conf"], P.MIN_CONF_DEFAULT)
        self.assertLess(both[("email", "rhenderson7@schools.nyc.gov")]["conf"], P.MIN_CONF_DEFAULT)

    def test_decode_bytes_ignores_bad_charset_without_warning(self):
        import warnings
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            text = U.decode_bytes("caf\u00e9".encode("latin-1"), "not-a-real-charset")
            noisy = U.decode_bytes(b"ok\xff", "utf-8")
        self.assertTrue(text)
        self.assertIn("ok", noisy)
        self.assertFalse(any("could not be decoded" in str(w.message).lower() for w in caught))

    def test_cli_accepts_alias_without_running_a_lookup(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        for typ in ("url", "social_profile_url"):
            proc = subprocess.run([sys.executable, "-c",
                                   "import sys; sys.argv=['pivothound.py', sys.argv[1], 'https://github.com/someone', '--version']; import pivothound; pivothound.main()",
                                   typ], cwd=root, capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("pivothound", proc.stdout)
        help_proc = subprocess.run([sys.executable, "pivothound.py", "--help"], cwd=root, capture_output=True, text=True)
        self.assertIn("social_profile_url", help_proc.stdout)
        self.assertIn("url", help_proc.stdout)


if __name__ == "__main__":
    unittest.main()
