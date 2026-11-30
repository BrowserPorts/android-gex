#!/usr/bin/env python3
# fetch.py BASEURL OUTDIR: fetch a tree from a gitiles server (its JSON
# listings and base64 file contents), recursively.
# Copyright (C) 2026 Ryan Wilson, AGPL-3.0-only.
import sys, json, base64, os, urllib.request
base, out = sys.argv[1].rstrip('/'), sys.argv[2]
def get(url):
    with urllib.request.urlopen(url, timeout=60) as r:
        return r.read()
def walk(rel):
    d = json.loads(get(f"{base}/{rel}?format=JSON".replace('//?', '/?'))[4:])
    for e in d['entries']:
        p = f"{rel}/{e['name']}" if rel else e['name']
        if e['type'] == 'tree':
            walk(p)
        elif e['type'] == 'blob':
            dst = os.path.join(out, p)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            with open(dst, 'wb') as f:
                f.write(base64.b64decode(get(f"{base}/{p}?format=TEXT")))
walk('')
