"""Validate QuantumScan JSON reports against schemas/report.schema.json.

Usage: python -I validate_reports.py SCHEMA FILE_OR_DIR...
Every *.json under a directory is checked. Exit 0 only if at least one report was found and
all are valid. Also checks that each file is pure ASCII (the writer escapes everything else).
"""
import json
import os
import sys

import jsonschema


def files(args):
    for a in args:
        if os.path.isdir(a):
            for root, _, names in os.walk(a):
                for n in sorted(names):
                    if n.endswith(".json"):
                        yield os.path.join(root, n)
        else:
            yield a


def main():
    if len(sys.argv) < 3:
        sys.exit("usage: validate_reports.py SCHEMA FILE_OR_DIR...")
    with open(sys.argv[1], encoding="utf-8") as fh:
        schema = json.load(fh)
    jsonschema.Draft202012Validator.check_schema(schema)
    v = jsonschema.Draft202012Validator(schema)
    n = bad = 0
    for f in files(sys.argv[2:]):
        n += 1
        raw = open(f, "rb").read()
        try:
            raw.decode("ascii")
            doc = json.loads(raw)
        except (UnicodeDecodeError, ValueError) as e:
            print(f"INVALID {f}: not ASCII JSON: {e}")
            bad += 1
            continue
        errs = sorted(v.iter_errors(doc), key=lambda e: list(e.path))
        if errs:
            bad += 1
            print(f"INVALID {f}")
            for e in errs[:5]:
                print(f"   at /{'/'.join(map(str, e.path))}: {e.message[:200]}")
    print(f"validate_reports: {n - bad}/{n} reports valid")
    return 0 if n and not bad else 1


if __name__ == "__main__":
    sys.exit(main())
