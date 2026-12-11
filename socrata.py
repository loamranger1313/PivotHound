#!/usr/bin/env python3
"""Socrata helper CLI (discovery + dataset query). Nothing person-specific is hardcoded.

  python3 socrata.py discover "voter registration" [--domain data.cityofnewyork.us] [--limit 10]
  python3 socrata.py query data.cityofnewyork.us/erm2-nwe9 [--where "borough='QUEENS'"] [--q free text] [--select a,b] [--limit 25]

Optional key: SOCRATA_APP_TOKEN (raises rate limits). Works without it at a lower rate limit.
"""
import argparse, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from osintlib import socrata_discover, socrata_query

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("discover"); d.add_argument("terms"); d.add_argument("--domain"); d.add_argument("--limit", type=int, default=10)
    q = sub.add_parser("query"); q.add_argument("dataset", help="domain/dataset-id"); q.add_argument("--where"); q.add_argument("--q"); q.add_argument("--select"); q.add_argument("--order"); q.add_argument("--limit", type=int, default=25)
    a = ap.parse_args()
    if a.cmd == "discover": out = socrata_discover(a.terms, domain=a.domain, limit=a.limit)
    else:
        dom, _, did = a.dataset.partition("/")
        if not did: ap.error("dataset must look like data.example.gov/abcd-1234")
        out = socrata_query(dom, did, where=a.where, q=a.q, select=a.select, limit=a.limit, order=a.order)
    print(json.dumps(out, indent=2))
if __name__ == "__main__": main()
