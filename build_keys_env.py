#!/usr/bin/env python3
"""Create or update a PivotHound keys file from environment variables.

Usage:
  python3 build_keys_env.py                 # writes ./keys.env (chmod 600 on Linux/macOS)
  python3 build_keys_env.py --out ~/.config/pivothound/keys.env
  python3 build_keys_env.py --from-dir ~/my_key_files   # also read *.txt files (NAME=value or name: value lines)

Sources of values, in priority order:
  1. exported environment variables whose names appear in keys.env.example
  2. *.txt files in --from-dir: a line "<NAME>=<value>" / "<NAME>: <value>" whose NAME matches a supported variable,
     or a bare "key: <value>" line, in which case the variable is guessed from the file name (<FILE>_KEY)
Existing non-empty values in the output file are kept unless --overwrite is given.
Only variable NAMES and value lengths are printed, never the values.
"""
import argparse, glob, os, re
import sys
for _s in (sys.stdout, sys.stderr):   # Windows consoles default to cp1252 and would crash on non-ASCII output
    try: _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception: pass

HOME = os.path.dirname(os.path.abspath(__file__))

def supported():
    names = []
    p = os.path.join(HOME, "keys.env.example")
    for line in open(p, encoding="utf-8-sig"):
        m = re.match(r"^([A-Z0-9_]+)=", line)
        if m: names.append(m.group(1))
    return names

def read_existing(path):
    d = {}
    if os.path.exists(path):
        for line in open(path, encoding="utf-8-sig"):
            if "=" in line and not line.lstrip().startswith("#"):
                k, v = line.split("=", 1); d[k.strip()] = v.strip().strip("'\"")
    return d

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default=os.path.join(HOME, "keys.env"))
    ap.add_argument("--from-dir")
    ap.add_argument("--overwrite", action="store_true")
    a = ap.parse_args()
    out = os.path.expanduser(a.out)
    names = supported(); found = {}
    if a.from_dir:
        for f in sorted(glob.glob(os.path.join(os.path.expanduser(a.from_dir), "*.txt"))):
            site = re.sub(r"[^A-Za-z0-9]+", "_", os.path.basename(f)[:-4]).upper()
            for line in open(f, encoding="utf-8-sig", errors="ignore"):
                m = re.match(r"^\s*([A-Za-z_0-9]+)\s*[:=]\s*(\S+)\s*$", line)
                if not m: continue
                k, v = m.group(1).upper(), m.group(2).strip("'\"")
                if k in names: found[k] = v
                elif k in ("KEY", "API_KEY", "API_TOKEN", "TOKEN") and f"{site}_KEY" in names: found[f"{site}_KEY"] = v
    for n in names:
        if os.environ.get(n): found[n] = os.environ[n]
    cur = read_existing(out)
    merged = dict(cur)
    for k, v in found.items():
        if a.overwrite or not cur.get(k): merged[k] = v
    # write: keep example comments
    lines = []
    for line in open(os.path.join(HOME, "keys.env.example"), encoding="utf-8-sig"):
        m = re.match(r"^([A-Z0-9_]+)=(.*)$", line.rstrip("\n"))
        if m:
            k = m.group(1); rest = m.group(2).strip()
            val = merged.get(k, "")
            lines.append(f"{k}={val}" + (f"    {rest}" if rest.startswith("#") else ""))
        else: lines.append(line.rstrip("\n"))
    os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh: fh.write("\n".join(lines) + "\n")
    try: os.chmod(out, 0o600)   # POSIX only; on Windows this just clears the read-only bit - keep keys.env in your user profile
    except OSError: pass
    for n in names:
        if merged.get(n): print(f"  set    {n} (len {len(merged[n])})")
    print(f"wrote {out} ({sum(1 for n in names if merged.get(n))}/{len(names)} keys set)")

if __name__ == "__main__":
    main()
