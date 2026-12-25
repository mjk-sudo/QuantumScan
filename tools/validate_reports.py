"""Validate QuantumScan JSON reports against schemas/report.schema.json.

Usage: python -I validate_reports.py SCHEMA FILE_OR_DIR...
Every *.json under a directory is checked. Exit 0 only if at least one report was found and
all are valid. Also checks that each file is pure ASCII (the writer escapes everything else).
"""
import json
import multiprocessing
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


def validator(path):
    with open(path, encoding="utf-8") as fh:
        schema = json.load(fh)
    jsonschema.Draft202012Validator.check_schema(schema)
    return jsonschema.Draft202012Validator(schema)


def start(path):  # in each worker process
    global V
    V = validator(path)


def check(f, v=None):
    """-> the lines that say what is wrong with file f"""
    raw = open(f, "rb").read()
    try:
        raw.decode("ascii")
        doc = json.loads(raw)
    except (UnicodeDecodeError, ValueError) as e:
        return [f"INVALID {f}: not ASCII JSON: {e}"]
    errs = sorted((v or V).iter_errors(doc), key=lambda e: list(e.path))
    return [f"INVALID {f}"] * bool(errs) + [f"   at /{'/'.join(map(str, e.path))}: {e.message[:200]}" for e in errs[:5]]


def main():
    if len(sys.argv) < 3:
        sys.exit("usage: validate_reports.py SCHEMA FILE_OR_DIR...")
    v = validator(sys.argv[1])
    todo = list(files(sys.argv[2:]))
    if len(todo) < 60:
        out = [check(f, v) for f in todo]
    else:
        with multiprocessing.Pool(min(10, os.cpu_count() or 1), start, (sys.argv[1],)) as p:
            out = p.map(check, todo, 8)
    for lines in out:
        for x in lines:
            print(x)
    n, bad = len(todo), sum(map(bool, out))
    print(f"validate_reports: {n - bad}/{n} reports valid")
    return 0 if n and not bad else 1


if __name__ == "__main__":
    sys.exit(main())
