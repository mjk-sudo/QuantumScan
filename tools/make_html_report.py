"""Build one self-contained HTML report from QuantumScan output (offline, no network).

usage: python -I tools/make_html_report.py OUT.html PATH...

PATH: report JSONs (--json-dir), a dependency map (--dep-map), an impact document (--compare),
or folders holding them (CBOM *.cdx.json files are skipped). The documents are embedded in a copy
of tools/viewer/report-viewer.html; the page shows them with text nodes only, as the viewer does.
"""
import glob
import json
import os
import sys

SCHEMAS = ("quantumscan-report/1", "quantumscan-depmap/1", "quantumscan-impact/1")


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    out, paths = sys.argv[1], sys.argv[2:]
    files = []
    for p in paths:
        files += sorted(glob.glob(os.path.join(p, "*.json"))) if os.path.isdir(p) else [p]
    docs = []
    for f in files:
        if f.endswith(".cdx.json"):
            continue
        try:
            d = json.load(open(f, encoding="utf-8"))
        except (OSError, ValueError) as e:
            print(f"skipped {f}: {e}")
            continue
        if isinstance(d, dict) and d.get("schema") in SCHEMAS:
            docs.append({"name": os.path.basename(f), "doc": d})
        else:
            print(f"skipped {f}: not a QuantumScan document")
    # reports first, then the dependency map and impact documents
    docs.sort(key=lambda x: SCHEMAS.index(x["doc"]["schema"]))
    viewer = os.path.join(os.path.dirname(os.path.abspath(__file__)), "viewer", "report-viewer.html")
    html = open(viewer, encoding="utf-8").read()
    data = json.dumps(docs, ensure_ascii=True).replace("</", "<\\/").replace("<!--", "<\\!--")
    tag = '<script>\n"use strict";'
    if html.count(tag) != 1:
        tag = tag.replace("\n", "\r\n")
    assert html.count(tag) == 1, "viewer script tag not found"
    html = html.replace(tag, '<script id="qs-embedded" type="application/json">' + data + "</script>\n" + tag)
    with open(out, "w", encoding="utf-8", newline="") as f:
        f.write(html)
    print(f"{out}: {len(docs)} documents embedded")


if __name__ == "__main__":
    main()
