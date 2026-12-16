"""Offline checks for the optional-tool wrappers. No network and no installed tools."""
import importlib.util, os, sys, unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

def _load():
    path = os.path.join(ROOT, "sources.d", "95_extra_tools.py")
    spec = importlib.util.spec_from_file_location("extra_tools_under_test", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

class UserScannerFlagsTests(unittest.TestCase):
    def test_flags_line_is_the_flags_string_not_the_json_file(self):
        mod = _load()
        payload = b'[\n  {\n    "status": "Not Found",\n    "site_name": "Example"\n  }\n]'
        def fake_run(tool, args, timeout, env=None):
            out = args[args.index("-o") + 1]
            open(out, "wb").write(payload)
            return 0, "ran", False
        mod._run = fake_run
        class Ctx:
            opts = {"us_args": "-v -t 20 -d 7", "loud": False}
        rows, secs, timed, to, flags = mod._us_run(Ctx(), "-u", "ahenderson12")
        self.assertIsInstance(flags, str)
        self.assertEqual(flags, "-v -t 20 -d 7")
        self.assertNotIn("status", flags)
        packed = mod._us_pack(rows, secs, timed, to, flags, ("Found",))
        self.assertEqual(packed["flags"], "-v -t 20 -d 7")
        summary = mod._us_summ(dict(packed, control={"enabled": False}, unreliable_check=[]))
        self.assertIn("flags `-v -t 20 -d 7`", summary)
        self.assertNotIn("b'[", summary)
        self.assertNotIn('"status"', summary.split("flags", 1)[1].split(":", 1)[0])

if __name__ == "__main__":
    unittest.main()
