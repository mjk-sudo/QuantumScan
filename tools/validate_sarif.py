"""Validate SARIF files against the official OASIS SARIF 2.1.0 schema, offline.

Usage: python -I validate_sarif.py SCHEMA FILE_OR_DIR...

Besides the schema, checks rules of the standard that the schema cannot express and that gate.c relies on:
  - level is "none" exactly when kind is not "fail" (SARIF 3.27.10)
  - ruleIndex and artifactLocation.index name the entry with the same id / uri
  - URIs are relative, pure ASCII; no property is named like a probability or score
Exit 0 only if at least one file was found and all pass.
"""
import json
import os
import re
import sys

import jsonschema

with open(sys.argv[1], encoding="utf-8") as f:
    schema = json.load(f)
validator = jsonschema.validators.validator_for(schema)(schema)


def files(args):
    for a in args:
        if os.path.isdir(a):
            yield from (os.path.join(a, n) for n in sorted(os.listdir(a)) if n.endswith(".sarif"))
        else:
            yield a


def objects(o):
    if isinstance(o, dict):
        yield o
        for v in o.values():
            yield from objects(v)
    elif isinstance(o, list):
        for v in o:
            yield from objects(v)


def check(path):
    with open(path, "rb") as f:
        raw = f.read()
    raw.decode("ascii")
    d = json.loads(raw)
    errs = [f"{'/'.join(map(str, e.path))}: {e.message[:200]}" for e in validator.iter_errors(d)]
    for run in d.get("runs", []):
        rules = run["tool"]["driver"]["rules"]
        arts = run["artifacts"]
        for r in run["results"]:
            if (r["level"] == "none") != (r["kind"] != "fail"):
                errs.append("kind/level mismatch")
            if rules[r["ruleIndex"]]["id"] != r["ruleId"]:
                errs.append("ruleIndex names another rule")
        for o in objects(run):
            a = o.get("artifactLocation")
            if a:
                if arts[a["index"]]["location"]["uri"] != a["uri"]:
                    errs.append("artifact index names another file")
                if not re.fullmatch(r"(?:[A-Za-z0-9\-._~/]|%[0-9A-F]{2})+", a["uri"]) or a["uri"].startswith("/"):
                    errs.append(f"not a relative URI: {a['uri'][:80]}")
            if any(re.search("confidence|probab|score", k, re.I) for k in o):
                errs.append("score-like property")
    return errs


n = bad = 0
for p in files(sys.argv[2:]):
    n += 1
    e = check(p)
    if e:
        bad += 1
        print(f"FAIL {p}: {e[:5]}")
print(f"{n - bad}/{n} SARIF files valid")
sys.exit(0 if n and not bad else 1)
