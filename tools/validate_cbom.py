"""Validate QuantumScan CBOMs against the official CycloneDX 1.6 JSON schema, offline.

Usage: python -I validate_cbom.py SCHEMA_DIR FILE_OR_DIR...

SCHEMA_DIR holds bom-1.6.schema.json, spdx.schema.json and jsf-0.82.schema.json (CycloneDX
specification tag 1.6.2, see docs/sources.md). Every *.cdx.json under a directory is checked.
Besides the schema, checks the rules QuantumScan adds (cbom.h):
  - metadata.timestamp is an RFC 3339 date-time (checked here: jsonschema checks the
    "date-time" format only when an optional package is installed, and it is not)
  - bom-refs are unique; every component is a cryptographic-asset; findings have a quantumscan:outcome
  - nothing that looks like a probability or score: no "confidence" key anywhere
  - nistQuantumSecurityLevel, when present, is 0 and comes with an IR 8547 source property
  - pure ASCII
Exit 0 only if at least one CBOM was found and all pass.
"""
import json
import os
import re
import sys

import jsonschema
from referencing import Registry, Resource

SCHEMA_DIR = sys.argv[1]
IDS = {
    "bom-1.6.schema.json": "http://cyclonedx.org/schema/bom-1.6.schema.json",
    "spdx.schema.json": "http://cyclonedx.org/schema/spdx.schema.json",
    "jsf-0.82.schema.json": "http://cyclonedx.org/schema/jsf-0.82.schema.json",
}


def load(name):
    with open(os.path.join(SCHEMA_DIR, name), encoding="utf-8") as f:
        return json.load(f)


schemas = {n: load(n) for n in IDS}
registry = Registry().with_resources(
    [(IDS[n], Resource.from_contents(s)) for n, s in schemas.items()]
    + [(n, Resource.from_contents(s)) for n, s in schemas.items()]
)
validator_cls = jsonschema.validators.validator_for(schemas["bom-1.6.schema.json"])
validator = validator_cls(
    schemas["bom-1.6.schema.json"], registry=registry, format_checker=validator_cls.FORMAT_CHECKER
)


def files(args):
    for a in args:
        if os.path.isdir(a):
            for root, _, names in os.walk(a):
                for n in sorted(names):
                    if n.endswith(".cdx.json"):
                        yield os.path.join(root, n)
        else:
            yield a


def walk_keys(o):
    if isinstance(o, dict):
        for k, v in o.items():
            yield k
            yield from walk_keys(v)
    elif isinstance(o, list):
        for v in o:
            yield from walk_keys(v)


def own_rules(bom):
    errs = []
    refs = []
    md = bom.get("metadata", {})
    ts = md.get("timestamp")
    if ts is not None and not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})", ts):
        errs.append(f"metadata.timestamp is not an RFC 3339 date-time: {ts!r}")
    if "component" in md:
        refs.append(md["component"].get("bom-ref"))
    flat = []
    for c in bom.get("components", []):
        if c.get("type") == "file":  # SPEC D67: the CBOM of a whole scan, a file with its findings inside
            refs.append(c.get("bom-ref"))
            flat += c.get("components", [])
        else:
            flat.append(c)
    for c in flat:
        refs.append(c.get("bom-ref"))
        if c.get("type") != "cryptographic-asset":
            errs.append(f"component {c.get('bom-ref')} is not a cryptographic-asset")
        props = {p["name"]: p["value"] for p in c.get("properties", [])}
        pq = re.match(r"qs-(file-\d+-)?(pq|pr)-\d+$", str(c.get("bom-ref")))  # no findings: SPEC D44 post-quantum, D76 protocols
        if str(c.get("bom-ref", "")).split("-")[-2:-1] == ["pr"] and c.get("cryptoProperties", {}).get("assetType") != "protocol":
            errs.append(f"component {c.get('bom-ref')} is no protocol")
        if "quantumscan:outcome" not in props and not pq:
            errs.append(f"component {c.get('bom-ref')} has no quantumscan:outcome")
        ap = c.get("cryptoProperties", {}).get("algorithmProperties", {})
        if pq:
            name = c["name"]
            cat = {"ML-KEM-512": 1, "ML-KEM-768": 3, "ML-KEM-1024": 5, "ML-DSA-44": 2, "ML-DSA-65": 3, "ML-DSA-87": 5}.get(
                name, {"128": 1, "192": 3, "256": 5}.get(name[-4:-1]) if name.startswith("SLH-DSA-") else None)
            if ap.get("nistQuantumSecurityLevel") != cat or not c.get("evidence", {}).get("occurrences"):
                errs.append(f"component {name}: category {ap.get('nistQuantumSecurityLevel')}, expected {cat}, or no occurrence")
        elif "nistQuantumSecurityLevel" in ap:
            if ap["nistQuantumSecurityLevel"] != 0:
                errs.append(f"component {c.get('bom-ref')}: level is not 0")
            if not props.get("quantumscan:quantum_vulnerable_source", "").startswith(("NIST IR 8547", "OMB M-26-15")):
                errs.append(f"component {c.get('bom-ref')}: level without a source")
    if len(refs) != len(set(refs)):
        errs.append("bom-ref values are not unique")
    if "confidence" in set(walk_keys(bom)):
        errs.append("a confidence value was written")
    return errs


def main():
    n = bad = 0
    for path in files(sys.argv[2:]):
        n += 1
        with open(path, "rb") as f:
            raw = f.read()
        problems = []
        try:
            raw.decode("ascii")
        except UnicodeDecodeError:
            problems.append("not ASCII")
        try:
            bom = json.loads(raw)
        except ValueError as e:
            problems.append(f"not JSON: {e}")
            bom = None
        if bom is not None:
            problems += [f"schema: {e.message} at {'/'.join(map(str, e.absolute_path))}"
                         for e in validator.iter_errors(bom)]
            problems += own_rules(bom)
        if problems:
            bad += 1
            print(f"INVALID {path}")
            for p in problems[:10]:
                print(f"    {p}")
        else:
            print(f"ok      {path}")
    print(f"{n - bad}/{n} CBOMs valid")
    sys.exit(0 if n and not bad else 1)


if __name__ == "__main__":
    main()
