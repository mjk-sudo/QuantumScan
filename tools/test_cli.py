"""T11 end-to-end tests of quantumscan.exe (controller + sandboxed worker).

Usage: python -I test_cli.py BUILD_DIR PE_TESTDATA_DIR SCHEMA VALIDATOR

Needs a Debug build with the DEV-ONLY key embedded (BUILD_DIR/m1.qsdb exists). Only hand-made
test PEs and files derived from them are scanned; nothing is ever executed except our own
binaries. Every check prints one line; exit 0 only if all pass.
"""
import ctypes
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import zlib
import tempfile

BUILD, TESTDATA, SCHEMA, VALIDATOR = sys.argv[1:5]
QS = os.path.join(BUILD, "quantumscan.exe")
DB = os.path.join(BUILD, "m1.qsdb")
FAULTY = os.path.join(BUILD, "qs-worker-faulty.exe")
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CBOM_VALIDATOR = os.path.join(REPO, "tools", "validate_cbom.py")
CBOM_SCHEMAS = os.path.join(REPO, "schemas", "cyclonedx-1.6.2")

failures = 0
checks = 0


def check(name, ok, detail=""):
    global failures, checks
    checks += 1
    if not ok:
        failures += 1
    print(f"{'ok  ' if ok else 'FAIL'} {name}{'' if ok else '  ' + detail}")


def run(args, state, env_extra=None, timeout=120):
    env = dict(os.environ)
    if env_extra:
        env.update(env_extra)
    p = subprocess.run([QS, "--state-dir", state] + args, capture_output=True, text=True,
                       timeout=timeout, env=env)
    return p.returncode, p.stdout, p.stderr


def jsonl_reports(stdout):
    return [json.loads(line) for line in stdout.splitlines() if line.strip()]


def coverage_reasons(rep):
    return [c.get("reason") for c in rep["canonical"].get("coverage", [])]


def main():
    work = tempfile.mkdtemp(prefix="qs_cli_")
    try:
        state = os.path.join(work, "state")
        os.mkdir(state)
        plain = os.path.join(TESTDATA, "pk_plain.bin")       # COMPLETE, nothing found
        partial = os.path.join(TESTDATA, "valid_overlay.bin")  # PARTIAL (packing indicator)
        notpe = os.path.join(TESTDATA, "notpe_text.bin")     # UNSUPPORTED
        # pk_plain + an RSA-2048 public key as a CNG blob => SUPPORTED; + a whole UTF-16 "ECDH", a name alone => UNRESOLVED (SPEC D82)
        found = os.path.join(work, "ecdh.bin")
        with open(plain, "rb") as f:
            data = f.read()
        with open(found, "wb") as f:
            f.write(data + b"\0\0" + "ECDH".encode("utf-16-le") + b"\0\0"
                    + b"RSA1" + struct.pack("<5I", 2048, 3, 256, 0, 0) + b"\1\0\1" + bytes((0xC1 + i * 37) & 255 | (i == 255) for i in range(256)))

        # --- files the low-integrity worker may not open by path: the controller opens the file
        # and hands the worker a read-only handle (broker). On this machine a file directly in
        # %TEMP% failed with ACCESS_DENIED before that change; the check must hold everywhere. ---
        root_copy = os.path.join(tempfile.gettempdir(), f"qs_cli_root_{os.getpid()}.bin")
        with open(root_copy, "wb") as f:
            f.write(data)
        try:
            rc, out, _ = run(["--db", DB, "--jsonl", root_copy], state)
            reps = jsonl_reports(out)
            res = reps[0]["canonical"]["result"] if len(reps) == 1 else None
            check("file directly in %TEMP% is analysed (handle broker)", rc == 0 and res == "COMPLETE",
                  f"rc={rc} result={res}")
        finally:
            os.remove(root_copy)
        for name, path, reason in [("missing file reason", os.path.join(work, "nope.bin"), "NOT_FOUND"),
                                   ("missing file + trailing separator", os.path.join(work, "nope.bin") + "\\", "NOT_FOUND")]:
            rc, out, _ = run(["--db", DB, "--jsonl", path], state)
            reps = jsonl_reports(out)
            got = reps[0]["canonical"].get("result_reason") if len(reps) == 1 else None
            check(name, rc == 3 and got == reason, f"rc={rc} reason={got}")

        for name, path in (("folder without programs", state), ("folder without programs + trailing separator", state + "\\")):
            rc, out, err = run(["--db", DB, "--jsonl", path], state)
            check(name, rc == 3 and not out and "no program, key" in err, f"rc={rc} {out[:100]} {err[-200:]}")

        # A file path typed with a trailing separator ("x.dll\\", Win32 error 267) is scanned as the
        # file, with a note, and gives exactly the report of the plain path.
        rc0, out0, _ = run(["--db", DB, "--jsonl", found], state)
        for sep in ("\\", "/", "\\\\"):
            rc1, out1, err1 = run(["--db", DB, "--jsonl", found + sep], state)
            r0, r1 = jsonl_reports(out0), jsonl_reports(out1)
            same = (len(r0) == 1 and len(r1) == 1 and r0[0]["canonical"]["findings"] == r1[0]["canonical"]["findings"]
                    and r0[0]["canonical"]["result"] == r1[0]["canonical"]["result"])
            check(f"trailing {sep!r} on a file path is removed", rc1 == rc0 == 1 and same, f"rc={rc1} vs {rc0}")
            check(f"trailing {sep!r} removal is reported", "trailing path separator removed" in err1, err1[-200:])

        # --- exit-code matrix (single files and the max over several) ---
        for name, files, want in [
            ("complete, nothing found", [plain], 0),
            ("complete, SUPPORTED finding", [found], 1),
            ("partial", [partial], 2),
            ("unsupported", [notpe], 3),
            ("missing file", [os.path.join(work, "nope.bin")], 3),
            ("mixed 0+1", [plain, found], 1),
            ("mixed 0+1+2", [plain, found, partial], 2),
            ("mixed all", [plain, found, partial, notpe], 3),
        ]:
            rc, out, err = run(["--db", DB, "--jsonl"] + files, state)
            reps = jsonl_reports(out)
            check(f"exit {want}: {name}", rc == want and len(reps) == len(files),
                  f"rc={rc} reports={len(reps)} err={err[-300:]}")

        # the SUPPORTED file really carries the key, and the name as a possible finding
        rc, out, _ = run(["--db", DB, "--jsonl", found], state)
        rep = jsonl_reports(out)[0]
        hyps = rep["canonical"].get("findings", rep["canonical"].get("hypotheses", []))
        check("ECDH finding present", any(h.get("algorithm") == "ECDH" and h.get("outcome") == "UNRESOLVED"
                                          for h in hyps), json.dumps(hyps)[:300])
        check("reach never 'unreachable'", "UNREACHABLE" not in out, "")

        # --- masm and c kernels give the same canonical report ---
        _, o1, _ = run(["--db", DB, "--jsonl", "--impl", "masm", found, partial], state)
        _, o2, _ = run(["--db", DB, "--jsonl", "--impl", "c", found, partial], state)
        c1 = [r["canonical"] for r in jsonl_reports(o1)]
        c2 = [r["canonical"] for r in jsonl_reports(o2)]
        check("masm == c canonical", c1 == c2 and len(c1) == 2, "")

        # --- worker faults: each must end as FAILED (exit 3), never a fake result ---
        faults = [("crash", []), ("hang", ["--timeout-ms", "3000"]), ("garbage", []), ("noframe", []),
                  ("bigframe", []), ("trailing", []), ("lie", []), ("oom", ["--mem-mb", "256"])]
        for fault, extra in faults:
            rc, out, err = run(["--db", DB, "--jsonl", "--worker", FAULTY, "--worker-fault", fault] + extra
                               + [plain], state)
            reps = jsonl_reports(out)
            ok = rc == 3 and len(reps) == 1 and reps[0]["canonical"]["result"] == "FAILED"
            check(f"fault {fault} -> FAILED, exit 3", ok,
                  f"rc={rc} out={out[:200]} err={err[-200:]}")
            if ok:
                check(f"fault {fault}: no findings", not reps[0]["canonical"].get("findings"), "")

        # --- sandbox probes: the escape must fail, so the result is normal ---
        rc, out, _ = run(["--db", DB, "--jsonl", "--worker", FAULTY, "--worker-fault", "child", plain], state)
        check("sandbox: child process blocked", rc == 0, f"rc={rc} {out[:200]}")
        probe = os.path.join(work, "low_il_probe.txt")
        rc, out, _ = run(["--db", DB, "--jsonl", "--worker", FAULTY, "--worker-fault", "write", plain], state,
                         {"QS_FAULT_WRITE_PATH": probe})
        check("sandbox: write to medium-IL dir blocked", rc == 0 and not os.path.exists(probe),
              f"rc={rc} exists={os.path.exists(probe)}")
        # control: a low-integrity process MAY write to LocalLow, so the probe really writes
        # there, and the controller must then refuse the escape marker (exit 3)
        locallow = os.path.join(os.environ["USERPROFILE"], "AppData", "LocalLow")
        if os.path.isdir(locallow):
            ctl = os.path.join(locallow, f"qs_probe_{os.getpid()}.txt")
            try:
                rc, _, _ = run(["--db", DB, "--jsonl", "--worker", FAULTY, "--worker-fault", "write", plain],
                               state, {"QS_FAULT_WRITE_PATH": ctl})
                check("sandbox control: probe detects a permitted write", rc == 3 and os.path.exists(ctl),
                      f"rc={rc} exists={os.path.exists(ctl)}")
            finally:
                if os.path.exists(ctl):
                    os.remove(ctl)

        # --- DB refusals (65) and usage errors (64) ---
        rc, _, _ = run(["--db", os.path.join(work, "missing.qsdb"), plain], state)
        check("missing DB -> 65", rc == 65, f"rc={rc}")
        with open(DB, "rb") as f:
            dbb = bytearray(f.read())
        for off in (0, 40, len(dbb) // 2, len(dbb) - 1):
            t = bytearray(dbb)
            t[off] ^= 0x01
            tp = os.path.join(work, f"tampered_{off}.qsdb")
            with open(tp, "wb") as f:
                f.write(t)
            rc, _, _ = run(["--db", tp, plain], state)
            check(f"tampered DB (byte {off}) -> 65", rc == 65, f"rc={rc}")
        roll = os.path.join(work, "roll")
        os.mkdir(roll)
        with open(os.path.join(roll, "db_last_seen.txt"), "w") as f:
            f.write("1000000")
        rc, _, _ = run(["--db", DB, plain], roll)
        check("rollback (seen v1000000, older DB) -> 65", rc == 65, f"rc={rc}")
        for name, args in [("no files", ["--db", DB]), ("unknown option", ["--bogus", plain]),
                           ("missing value", ["--db"]), ("bad impl", ["--impl", "avx9", plain]),
                           ("trailing --json-dir, no value", ["--db", DB, plain, "--json-dir"]),
                           ("value is another option", ["--db", DB, "--json-dir", "--jsonl", plain]),
                           ("unknown option after file", ["--db", DB, plain, "--bogus"])]:
            rc, _, err = run(args, state)
            check(f"usage: {name} -> 64", rc == 64, f"rc={rc}")
        rc, _, err = run(["--db", DB, plain, "--json-dir"], state)
        for a, want in (("--help", "usage: quantumscan"), ("-h", "usage: quantumscan"), ("--version", "QuantumScan 0.")):
            h = subprocess.run([QS, a], capture_output=True, text=True)
            check(f"{a}: on stdout, exit 0", h.returncode == 0 and h.stdout.startswith(want) and not h.stderr, h.stdout[:80])
        check("usage: names the option missing a value", "--json-dir needs a value" in err, err[-200:])
        # options after the file names behave as before them
        ja, jb = os.path.join(work, "opt_a"), os.path.join(work, "opt_b")
        os.mkdir(ja); os.mkdir(jb)
        rca, _, _ = run(["--db", DB, "--json-dir", ja, found], state)
        rcb, _, _ = run(["--db", DB, found, "--json-dir", jb], state)
        check("option after file: same exit code", rca == rcb == 1, f"{rca} {rcb}")
        check("option after file: report written", len(os.listdir(jb)) == 1 == len(os.listdir(ja)), str(os.listdir(jb)))
        # --compare (SPEC D28): saved reports in, impact document out
        ra = os.path.join(ja, os.listdir(ja)[0])
        jp = os.path.join(work, "opt_plain")
        os.mkdir(jp)
        run(["--db", DB, "--json-dir", jp, plain], state)
        rp = os.path.join(jp, os.listdir(jp)[0])
        imp = os.path.join(work, "impact.json")
        rc, out, _ = run(["--compare", ra, os.path.join(jb, os.listdir(jb)[0]), "--out", imp], state)
        check("compare: same file twice -> 0, nothing changed", rc == 0 and "0 added, 0 removed, 0 changed" in out, out[-300:])
        dd = json.load(open(imp)) if os.path.exists(imp) else {}
        check("compare: impact document written", dd.get("schema") == "quantumscan-impact/1" and dd.get("changes") == [])
        rc, out, _ = run(["--compare", rp, ra], state)
        check("compare: findings appear -> 1", rc == 1 and "ADDED" in out and "0 removed" in out, out[-300:])
        rc, _, err = run(["--compare", ra, plain], state)
        check("compare: not a report -> 3", rc == 3 and "not a valid QuantumScan report" in err, err[-200:])
        rc, _, _ = run(["--compare", ra], state)
        check("compare: one report -> 64", rc == 64)
        rc, _, _ = run(["--compare", ra, ra, "--out"], state)
        check("compare: --out without a value -> 64", rc == 64)
        # --call-graph (SPEC D24): adds "call_graph", changes nothing in the canonical part
        cg_dir = os.path.join(work, "cg")
        os.mkdir(cg_dir)
        rc1, out1, _ = run(["--db", DB, "--jsonl", found, plain], state)
        rc2, out2, _ = run(["--db", DB, "--jsonl", "--call-graph", "--json-dir", cg_dir, found, plain], state)
        r1, r2 = jsonl_reports(out1), jsonl_reports(out2)
        check("call-graph: same exit code", rc1 == rc2, f"{rc1} {rc2}")
        check("call-graph: canonical part unchanged",
              [r["canonical"] for r in r1] == [r["canonical"] for r in r2] and len(r1) == 2)
        check("call-graph: present only when asked",
              all("call_graph" not in r for r in r1) and all("call_graph" in r for r in r2))
        v = subprocess.run([sys.executable, "-I", VALIDATOR, SCHEMA, cg_dir], capture_output=True, text=True)
        check("call-graph: reports validate against schema", v.returncode == 0, v.stdout[-300:])
        # --dep-map (SPEC D26): one map for all inputs; turns the call graph on
        dmf = os.path.join(work, "deps.json")
        rc3, out3, err3 = run(["--db", DB, "--jsonl", "--dep-map", dmf, found, plain], state)
        check("dep-map: same exit code", rc3 == rc1, f"{rc3} {rc1}")
        ok = os.path.exists(dmf)
        dm = json.load(open(dmf)) if ok else {}
        check("dep-map: written, one module per input",
              ok and dm.get("schema") == "quantumscan-depmap/1" and len(dm.get("modules", [])) == 2, err3[-200:])
        check("dep-map: reports carry the call graph", all("call_graph" in r for r in jsonl_reports(out3)))
        check("dep-map: prints the import lines and the chains",
              "imports that lead to crypto code" in err3 and "dependency chains through further modules" in err3, err3[-300:])
        # --heatmap (SPEC D27): three strips per file in the terminal, report unchanged
        rc4, out4, _ = run(["--db", DB, "--heatmap", found, plain], state)
        check("heatmap: printed for each file", rc4 == rc1 and out4.count("  heatmap: ") == 2 and out4.count("    file      |") == 2,
              out4[-400:])
        rc5, out5, _ = run(["--db", DB, "--jsonl", "--heatmap", found], state)
        rc6, out6, _ = run(["--db", DB, "--jsonl", found], state)
        check("heatmap: stdout reports identical with and without it", rc5 == rc6 and
              [r["canonical"] for r in jsonl_reports(out5)] == [r["canonical"] for r in jsonl_reports(out6)])
        rc4, _, err4 = run(["--db", DB, found, "--dep-map"], state)
        check("dep-map: missing file name -> 64", rc4 == 64 and "--dep-map needs a value" in err4, f"rc={rc4}")
        # "--" ends options: what follows is a file even if it starts with "--"
        rc, out, _ = run(["--db", DB, "--", "--not-an-option"], state)
        check("'--' then '--name' is scanned as a file (NOT_FOUND, 3)", rc == 3 and "NOT_FOUND" in out, f"rc={rc}")

        # --- reports on disk validate against the schema and hold no key bytes ---
        jd = os.path.join(work, "json")
        os.mkdir(jd)
        rc, _, _ = run(["--db", DB, "--json-dir", jd, plain, found, partial, notpe], state)
        names = sorted(os.listdir(jd))
        check("json-dir: one report per input", len(names) == 4, str(names))
        v = subprocess.run([sys.executable, "-I", VALIDATOR, SCHEMA, jd], capture_output=True, text=True)
        check("reports validate against schema", v.returncode == 0, v.stdout[-500:])

        # --- CBOMs: one per input, valid CycloneDX 1.6, same findings as the reports ---
        cd = os.path.join(work, "cbom")
        os.mkdir(cd)
        jd2 = os.path.join(work, "json2")
        os.mkdir(jd2)
        rc2, _, _ = run(["--db", DB, "--json-dir", jd2, "--cbom-dir", cd, plain, found, partial, notpe], state)
        check("cbom-dir: exit code unchanged", rc2 == rc, f"rc={rc2} vs {rc}")
        cnames = sorted(os.listdir(cd))
        check("cbom-dir: one CBOM per input", len(cnames) == 4 and all(n.endswith(".cdx.json") for n in cnames),
              str(cnames))
        v = subprocess.run([sys.executable, "-I", CBOM_VALIDATOR, CBOM_SCHEMAS, cd], capture_output=True, text=True)
        check("CBOMs validate against CycloneDX 1.6", v.returncode == 0, v.stdout[-500:])
        same = True
        supported_seen = False
        for n in sorted(os.listdir(jd2)):
            with open(os.path.join(jd2, n), encoding="ascii") as f:
                rep = json.load(f)["canonical"]
            with open(os.path.join(cd, n[:-5] + ".cdx.json"), encoding="ascii") as f:
                bom = json.load(f)
            rf = sorted((x["algorithm"], x["outcome"]) for x in rep["findings"])
            cf = sorted((c["name"], {p["name"]: p["value"] for p in c["properties"]}["quantumscan:outcome"])
                        for c in bom["components"])
            same = same and rf == cf
            supported_seen = supported_seen or ("SUPPORTED" in [o for _, o in cf])
        check("CBOM components match report findings", same)
        check("ecdh sample CBOM has a SUPPORTED component", supported_seen)

        # --- --report-dir / --recurse / --html: one folder, one page, nothing skipped silently ---
        tree = os.path.join(work, "tree")
        os.makedirs(os.path.join(tree, "sub", "deep"))
        shutil.copy(plain, os.path.join(tree, "a.exe"))
        shutil.copy(found, os.path.join(tree, "sub", "b.DLL"))
        shutil.copy(notpe, os.path.join(tree, "sub", "ignored.txt"))
        # a hostile section name: raw "<!--" or "</script" inside the page would break or escape it
        with open(plain, "rb") as f:
            evil = f.read()
        at = evil.find(b".text\0\0\0")
        assert at > 0, "test PE has no .text section"
        with open(os.path.join(tree, "sub", "deep", "evil.sys"), "wb") as f:
            f.write(evil[:at] + b"<!--</s>" + evil[at + 8:])
        with open(os.path.join(REPO, "tools", "viewer", "report-viewer.html"), encoding="utf-8", newline="") as f:
            viewer = f.read()
        rd = os.path.join(work, "out")
        rc, out, err = run(["--db", DB, "--recurse", "--report-dir", rd, tree], state)
        check("report-dir: exit code is the worst file's", rc == 1, f"rc={rc} {err[-200:]}")
        want = ["0001_a.exe", "0002_b.DLL", "0003_evil.sys"]
        got = sorted(os.listdir(os.path.join(rd, "json"))) if os.path.isdir(rd) else []
        check("recurse: every .exe/.dll/.sys, nothing else", got == [w + ".json" for w in want], str(got))
        got = sorted(os.listdir(os.path.join(rd, "cbom"))) if os.path.isdir(rd) else []
        check("report-dir: one CBOM per file", got == [w + ".cdx.json" for w in want], str(got))
        with open(os.path.join(rd, "report.html"), encoding="utf-8", newline="") as f:
            page = f.read()
        m = re.search(r'<script id="qs-embedded" type="application/json">(.*?)</script>\n', page, re.S)
        docs = json.loads(m.group(1)) if m else []
        check("html: reports and dependency map embedded",
              [d["name"] for d in docs] == [w + ".json" for w in want] + ["dependency-map.json"], str([d["name"] for d in docs]))
        check("html: the rest is the viewer, byte for byte", m is not None and page.replace(m.group(0), "", 1) == viewer)
        check("html: no raw '<' in embedded data", m is not None and "<" not in m.group(1))
        full = [json.load(open(os.path.join(rd, "json", w + ".json"), encoding="utf-8")) for w in want]
        had_graph = [f.pop("call_graph", None) is not None for f in full]
        check("html: embedded reports equal the JSON files minus the call graph",
              len(docs) == 4 and all(had_graph) and [d["doc"] for d in docs[:3]] == full)
        check("html: hostile section name kept as data", "<!--</s>" in json.dumps(docs[2]["doc"]) if len(docs) > 2 else False)
        # --- --jobs: any number of parallel workers gives the same reports in the same order ---
        many = [plain, found, partial, notpe, os.path.join(work, "nope.bin")] * 6

        def stable(jobs, extra=()):
            rc, out, err = run(["--db", DB, "--jobs", str(jobs), "--jsonl"] + list(extra) + many, state)
            reps = jsonl_reports(out)
            return rc, [(r["run_metadata"]["input_path"], r["canonical"]) for r in reps], err.count("\n[")

        one = stable(1)
        check("jobs 1: every input reported in order", [p for p, _ in one[1]] == many and one[0] == 3, f"rc={one[0]} n={len(one[1])}")
        for n in (2, 7, 64):
            check(f"jobs {n}: identical to jobs 1", stable(n) == one)
        rc, out, _ = run(["--db", DB, "--jobs", "4", "--worker", FAULTY, "--worker-fault", "crash", "--jsonl"] + many[:8], state)
        reps = jsonl_reports(out)
        check("jobs 4: crashing workers are all reported FAILED", rc == 3 and len(reps) == 8 and
              all(r["canonical"]["result"] == "FAILED" for r in reps), f"rc={rc} n={len(reps)}")
        for opt, bad in (("--jobs", "0"), ("--jobs", "65"), ("--jobs", "x"), ("--timeout-ms", "5x"), ("--timeout-ms", "-1"), ("--mem-mb", "1"),
                         ("--cpu-s", ""), ("--cpu-s", "18446744073709551617")):
            rc, _, err = run(["--db", DB, opt, bad, plain], state)
            check(f"{opt} {bad!r} is a usage error that names the option", rc == 64 and opt + " needs" in err, f"rc={rc} {err[:200]}")
        # --- output folders are made, or refused before the scan; names cannot disguise themselves on screen ---
        nd = os.path.join(work, "made_here")
        rc, _, err = run(["--db", DB, "--json-dir", nd, plain], state)
        check("--json-dir makes the folder", rc == 0 and len(os.listdir(nd)) == 1, f"rc={rc} {err[-200:]}")
        for opt in ("--json-dir", "--cbom-dir"):
            rc, out, err = run(["--db", DB, opt, plain, plain], state)
            check(f"{opt} that is a file is refused before scanning", rc == 64 and "[1/1]" not in out + err, f"rc={rc}")
        bidi = os.path.join(work, "a\u202egnp.exe")
        shutil.copy(plain, bidi)
        rc, out, err = run(["--db", DB, bidi], state)
        check("direction marks in a name are not printed", rc == 0 and "\u202e" not in out + err and "a?gnp.exe" in out + err, f"rc={rc} {ascii(out[-400:] + err[-200:])}")
        rc, out, err = run(["--db", DB, "--jsonl", bidi], state)
        check("the report keeps the real name", jsonl_reports(out)[0]["run_metadata"]["input_path"] == bidi)
        # --- SPEC D56, D57: key files and Linux files ---
        kd = os.path.join(work, "keys")
        os.makedirs(kd)
        pem = b"-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=\n-----END PUBLIC KEY-----\n"  # RFC 8410 Sec. 10.1
        other_pem = b"-----BEGIN CERTIFICATE REQUEST-----\nMAA=\n-----END CERTIFICATE REQUEST-----\n"
        names = b"\0RSA_sign\0ECDSA_do_sign\0"
        sym = struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0) + struct.pack("<IBBHQQ", 1, 0x10, 0, 0, 0, 0) + struct.pack("<IBBHQQ", 10, 0x12, 0, 5, 4096, 9)
        text = b"\0OpenSSL 3.0.2 15 Mar 2022\0"
        sec = lambda typ, off, size, link, ent: struct.pack("<IIQQQQIIQQ", 0, typ, 0, 0, off, size, link, 0, 8, ent)
        body = 64 + 3 * 64
        elf = (b"\x7fELF\2\1\1" + bytes(9) + struct.pack("<HHIQQQIHHHHHH", 3, 62, 1, 0, 0, 64, 0, 64, 56, 0, 64, 3, 0) + sec(0, 0, 0, 0, 0) +
               sec(11, body, len(sym), 2, 24) + sec(3, body + len(sym), len(names), 0, 0) + sym + names + text)
        files = {"a.pem": pem, "b.crt": pem + b"\0\1\2", "c.key": pem + other_pem, "d.pem": other_pem, "id_test": pem, "e.pem": b"only text\n",
                 "libx.so.1.1": elf, "prog": elf, "note.txt": pem, "readme": b"no key here, just words\n"}
        for n, b in files.items():
            with open(os.path.join(kd, n), "wb") as f:
                f.write(b)
        rd = os.path.join(work, "out_keys")
        rc, out, err = run(["--db", DB, "--recurse", "--report-dir", rd, kd], state)
        want = {"a.pem": ("COMPLETE", 1, 1), "b.crt": ("PARTIAL", 2, 1), "c.key": ("PARTIAL", 2, 1), "d.pem": ("PARTIAL", 2, 0), "id_test": ("COMPLETE", 1, 1),
                "e.pem": ("UNSUPPORTED", 3, 0), "libx.so.1.1": ("PARTIAL", 2, 2), "prog": ("PARTIAL", 2, 2)}
        got, reps = {}, {}
        for n in os.listdir(os.path.join(rd, "json")) if os.path.isdir(rd) else []:
            with open(os.path.join(rd, "json", n), encoding="utf-8") as f:
                c = json.load(f)["canonical"]
            got[n[5:-5]] = (c["result"], c["summary"]["exit_class"], len(c["findings"]))
            reps[n[5:-5]] = c
        check("key and ELF files: found by name or first bytes, right result", got == want, str(got))
        if got == want:
            c = reps["prog"]
            check("ELF: names, format and library version", c["file_format"] == "ELF" and c["pe"] is None and
                  sorted((e["kind"], e["text"]) for e in c["evidence"]) == [("EXPORT", "ECDSA_do_sign"), ("IMPORT", "RSA_sign")] and
                  [(x["library"], x["version"], x["post_quantum"]) for x in c["crypto_libraries"]] == [("OpenSSL", "3.0.2", False)], str(c["evidence"]))
            check("key file: format and algorithm", reps["a.pem"]["file_format"] == "KEY_FILE" and reps["a.pem"]["findings"][0]["algorithm"] == "ED25519")
            check("unknown file: no format is claimed", "file_format" not in reps["e.pem"])
            check("key file: only the key search is listed as performed", reps["a.pem"]["scope"]["performed"] == ["RSA_KEY_AND_CERTIFICATE_SIZES"])
        check("library version is shown", "library text: OpenSSL 3.0.2 (no post-quantum algorithms before 3.5: update it)" in out)
        r = subprocess.run([sys.executable, "-I", VALIDATOR, SCHEMA, os.path.join(rd, "json")], capture_output=True, text=True)
        check("key and ELF reports follow the schema", r.returncode == 0, r.stdout[-300:])

        # --- archives: members are scanned, each with its own report (SPEC D58) ---
        import io, tarfile, zipfile
        ad = os.path.join(work, "arch"); os.mkdir(ad)
        inner = io.BytesIO()
        with zipfile.ZipFile(inner, "w", 8) as z:
            z.writestr("k/in.pem", pem)
        level = inner.getvalue()
        with zipfile.ZipFile(os.path.join(ad, "a.jar"), "w", 8) as z:
            z.writestr("k/a.pem", pem); z.writestr("n.txt", b"x"); z.writestr("in.zip", level); z.writestr("../..\\up:x.pem", pem); z.writestr("A.class", b"\xCA\xFE\xBA\xBE1")
        for i in range(9):  # the archive on disk is level 1; members of level 9 are not opened
            b = io.BytesIO()
            with zipfile.ZipFile(b, "w") as z:
                z.writestr("deep%d.zip" % i, level)
            level = b.getvalue()
        with open(os.path.join(ad, "deep.zip"), "wb") as f:
            f.write(level)
        td = os.path.join(work, "beside"); os.mkdir(td)
        with zipfile.ZipFile(os.path.join(td, "two.zip"), "w") as z:  # a nest that is too deep must not disturb what stands beside it
            z.writestr("a.zip", level); z.writestr("b.zip", inner.getvalue()); z.writestr("c.pem", pem)
        raw = open(os.path.join(ad, "a.jar"), "rb").read()
        at = raw.rindex(b"k/a.pem") - 46 + 16  # the CRC in the directory
        with open(os.path.join(ad, "bad.zip"), "wb") as f:
            f.write(raw[:at] + bytes([raw[at] ^ 1]) + raw[at + 1:])
        with open(os.path.join(ad, "fake.zip"), "wb") as f:
            f.write(b"no archive")

        with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tests", "unit", "java_data.h"), encoding="ascii") as f:
            calls = bytes(int(x, 16) for x in re.findall(r"0x(..),", f.read()))
        jd = os.path.join(work, "java"); os.mkdir(jd)
        with zipfile.ZipFile(os.path.join(jd, "j.jar"), "w", 8) as z:
            z.writestr("Calls.class", calls); z.writestr("META-INF/versions/9/Calls.class", calls)

        def arch(args, name):
            rd = os.path.join(work, name)
            rc, out, err = run(["--db", DB, "--report-dir", rd] + args, state)
            got = {}
            for n in sorted(os.listdir(os.path.join(rd, "json"))):
                with open(os.path.join(rd, "json", n), encoding="utf-8") as f:
                    r = json.load(f)
                got[r["run_metadata"]["input_path"].replace(ad + "\\", "")] = (r["canonical"]["result"], len(r["canonical"]["findings"]))
            return rc, out, got, rd
        rc, out, got, rd = arch([os.path.join(ad, "a.jar")], "out_a1")
        want = {"a.jar": ("PARTIAL", 0), "a.jar!\\k\\a.pem": ("COMPLETE", 1), "a.jar!\\in.zip": ("COMPLETE", 0), "a.jar!\\in.zip!\\k\\in.pem": ("COMPLETE", 1),
                "a.jar!\\..\\..\\up_x.pem": ("COMPLETE", 1)}
        check("archive: every member has its own report", rc == 2 and got == want, f"rc={rc} {got}")
        check("archive: what was not read is said", "1 member(s) could not be read" in out, out[-600:])
        r = subprocess.run([sys.executable, "-I", VALIDATOR, SCHEMA, os.path.join(rd, "json")], capture_output=True, text=True)
        check("archive reports follow the schema", r.returncode == 0, r.stdout[-300:])
        rd = os.path.join(work, "out_j")
        rc, out, err = run(["--db", DB, "--report-dir", rd, os.path.join(jd, "j.jar")], state)
        f = os.path.join(rd, "json", os.listdir(os.path.join(rd, "json"))[0])
        c = json.load(open(f, encoding="utf-8"))["canonical"]
        check("java: calls become findings of the archive", rc == 1 and c["result"] == "COMPLETE" and c["java_code"]["calls"] == 68 and c["java_code"]["classes"] == 2 and
              {x["algorithm"] for x in c["findings"] if x["outcome"] == "SUPPORTED"} == {"RSA", "DSA", "ECDSA", "EC_UNSPECIFIED", "FFDH", "ECDH", "X25519", "ED25519"}, f"rc={rc} {out[-600:]}")
        check("java: the terminal names call, size and method", 'KeyPairGenerator.initialize(2048), 2048 bits: 2 call(s), first in Calls.rsa' in out, out[-1500:])
        r2 = subprocess.run([sys.executable, "-I", VALIDATOR, SCHEMA, os.path.join(rd, "json")], capture_output=True, text=True)
        check("java: the report follows the schema", r2.returncode == 0, r2.stdout[-300:])
        check("archive: nothing is written outside the report folder", not os.path.exists(os.path.join(work, "up_x.pem")) and sorted(os.listdir(ad)) ==
              ["a.jar", "bad.zip", "deep.zip", "fake.zip"], str(os.listdir(ad)))
        rc, out, got, _ = arch([os.path.join(ad, "deep.zip")], "out_a2")
        check("archive: nested too deep is said, not silence", rc == 2 and len(got) == 9 and sorted(got.values())[-1] == ("PARTIAL", 0) and "too many archives inside each other" in out and "1 archive(s) or installer(s) have members that are NOT covered" in out, f"rc={rc} {got} {out[-500:]}")
        rc, out, got, _ = arch([os.path.join(td, "two.zip")], "out_a5")
        got = {k.replace(td + "\\", ""): v for k, v in got.items()}
        check("archive: what stands beside a nest that is too deep is read", got.get("two.zip!\\b.zip!\\k\\in.pem") == ("COMPLETE", 1) and got.get("two.zip!\\c.pem") == ("COMPLETE", 1) and sum(v[0] == "PARTIAL" for v in got.values()) == 1, f"{got}")
        # programs and scripts that carry files (SPEC D75); the files are those of test_carrier
        with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tests", "unit", "carrier_data.h"), encoding="ascii") as f:
            h = f.read()
        zs = [zlib.decompress(bytes(map(int, m.split(","))), -15) for m in re.findall(r"uint8_t Z\d+\[\] = \{([\d,]+)\}", h)]
        carr = dict(zip(re.findall(r'^    \{"(\w+)","', h, re.M), zs))
        id_ = os.path.join(work, "setup"); os.mkdir(id_)
        for nm, fn in (("inno_670_lzma2", "app-setup.exe"), ("nsis_uninstaller_lzma_True", "nsis.exe"), ("carved_behind", "sfx.exe"), ("managed", "net.exe"), ("inno_locked", "locked.exe"), ("inno_full_lock", "closed.exe")):
            with open(os.path.join(id_, fn), "wb") as f:
                f.write(carr[nm])
        with zipfile.ZipFile(os.path.join(id_, "release.zip"), "w", 8) as z:
            z.writestr("setup.exe", carr["inno_670_lzma2"])
        b = io.BytesIO()
        with tarfile.open(fileobj=b, mode="w:gz") as t:
            for nm, x in (("etc/site.pem", pem), ("data.bin", os.urandom(150000))):
                ti = tarfile.TarInfo(nm); ti.size = len(x); t.addfile(ti, io.BytesIO(x))
        for nm in ("get.run", "GetIt-1.0-Linux-x86_64", "notes.txt"):  # the last one: a text by its name
            with open(os.path.join(id_, nm), "wb") as f:
                f.write(b"#!/bin/sh\n" + b"echo a line of the installer\n" * 40 + b"exit 0\n" + b.getvalue())
        rc, out, got, rd = arch(["--recurse", id_], "out_i1")
        got = {k.replace(id_ + "\\", ""): v for k, v in got.items()}
        inside = lambda a: {k[len(a) + 2:]: v for k, v in got.items() if k.startswith(a + "!\\")}
        three = {"tool.exe": ("COMPLETE", 0), "sub\\lib.dll": ("COMPLETE", 0), "site.pem": ("COMPLETE", 1)}
        check("Inno Setup: programs and keys inside have their own reports", inside("app-setup.exe") == three and got["app-setup.exe"] == ("COMPLETE", 0), f"rc={rc} {got}")
        check("NSIS: the uninstaller is opened too", inside("nsis.exe") == {"tool.exe": ("COMPLETE", 0), "un.exe": ("COMPLETE", 0), "un.exe!\\sub\\lib.dll": ("COMPLETE", 0)}, f"{inside('nsis.exe')}")
        check("shell script with an archive behind it, whatever its name", all(inside(k) == {"payload.gz": ("COMPLETE", 0), "payload.gz!\\payload": ("COMPLETE", 0), "payload.gz!\\payload!\\etc\\site.pem": ("COMPLETE", 1)} for k in ("get.run", "GetIt-1.0-Linux-x86_64")) and "notes.txt" not in got, f"{inside('get.run')} {inside('GetIt-1.0-Linux-x86_64')}")
        check("self-extractor: archives and programs behind the last section", len(inside("sfx.exe")) == 14 and sum(v == ("COMPLETE", 1) for v in inside("sfx.exe").values()) == 3, f"{inside('sfx.exe')}")
        check(".NET: embedded assemblies", len(inside("net.exe")) == 2, f"{inside('net.exe')}")
        check("an installer in a ZIP file", inside("release.zip") == {"setup.exe": ("COMPLETE", 0), **{"setup.exe!\\" + k: v for k, v in three.items()}}, f"{inside('release.zip')}")
        check("encrypted files of an installer are said", got["locked.exe"][0] == "PARTIAL" and set(inside("locked.exe")) == {"tool.exe", "site.pem"} and got["closed.exe"][0] == "PARTIAL" and not inside("closed.exe"), f"{got['locked.exe']} {inside('locked.exe')} {got['closed.exe']}")
        check("the terminal says what an installer is", "Inno Setup 6.7.0 installer: 4 file(s) inside, 3 program or key file(s) and 0 archive(s) reported separately" in run(["--db", DB, os.path.join(id_, "app-setup.exe")], state)[1], out[:600])
        r = subprocess.run([sys.executable, "-I", VALIDATOR, SCHEMA, os.path.join(rd, "json")], capture_output=True, text=True)
        check("reports of installers follow the schema", r.returncode == 0, r.stdout[-300:])
        rc, out, got, _ = arch(["--recurse", "--no-archives", id_], "out_i2")
        got = {k.replace(id_ + "\\", ""): v for k, v in got.items()}
        check("--no-archives: installers are scanned as programs, and what is inside is said to be left out", rc == 2 and set(got) == {"app-setup.exe", "nsis.exe", "sfx.exe", "net.exe", "locked.exe", "closed.exe", "get.run", "GetIt-1.0-Linux-x86_64"} and got["app-setup.exe"] == ("PARTIAL", 0) and "because of --no-archives" in out, f"rc={rc} {got} {out[-900:]}")
        rc, out, got, _ = arch([os.path.join(ad, "bad.zip")], "out_a3")
        check("archive: a damaged member is a failure", rc == 3 and got["bad.zip!\\k\\a.pem"] == ("FAILED", 0) and got["bad.zip!\\in.zip!\\k\\in.pem"] == ("COMPLETE", 1), f"rc={rc} {got}")
        rc, out, got, _ = arch(["--recurse", ad], "out_a4")
        check("archives are found by --recurse", rc == 3 and got.get("a.jar!\\k\\a.pem") == ("COMPLETE", 1) and got.get("fake.zip") == ("UNSUPPORTED", 0), f"rc={rc} {got}")
        # container image: layers have no extension; more than 20 files are shown in short; one CBOM for the scan (SPEC D67, D68)
        import gzip, tarfile
        def tar(members):
            b = io.BytesIO()
            with tarfile.open(fileobj=b, mode="w") as t:
                for nm, x in members:
                    ti = tarfile.TarInfo(nm); ti.size = len(x); t.addfile(ti, io.BytesIO(x))
            return b.getvalue()
        cd = os.path.join(work, "image"); os.mkdir(cd)
        with open(os.path.join(cd, "i.tar"), "wb") as f:
            f.write(tar([("blobs/sha256/aa", gzip.compress(tar([("etc/%02d.pem" % i, pem) for i in range(25)] + [("etc/none.pem", b"")]))),
                         ("blobs/sha256/bb", b"\x28\xB5\x2F\xFD" + bytes(40)), ("blobs/sha256/cc", b'{"config": 1}')]))
        cb = os.path.join(work, "image.cdx.json")
        rc, out, err = run(["--db", DB, "--cbom", cb, os.path.join(cd, "i.tar")], state)
        check("container image: layers are opened, a zstd layer is not passed over", rc == 2 and out.count("       ED25519") >= 25 and "i.tar\n       PARTIAL (see the report)" in out, f"rc={rc} {out[-900:]}")
        check("many files: one table, no evidence lines", "files per algorithm" in out and "piece(s) of evidence" not in out and out.count("\n") < 90, out[-900:])
        doc = json.load(open(cb, encoding="utf-8"))
        check("one CBOM holds every file of the scan", len([c for c in doc["components"] if c["type"] == "file" and c.get("components")]) == 25, str(len(doc["components"])))
        r = subprocess.run([sys.executable, "-I", os.path.join(os.path.dirname(VALIDATOR), "validate_cbom.py"), os.path.join(os.path.dirname(SCHEMA), "cyclonedx-1.6.2"), cb], capture_output=True, text=True)
        check("the CBOM of the scan is valid", r.returncode == 0, r.stdout[-400:])
        rc, out2, err = run(["--db", DB, "--verbose", os.path.join(cd, "i.tar")], state)
        check("--verbose prints the evidence of every file", out2.count("piece(s) of evidence") >= 25 and "files per algorithm" not in out2, out2[-300:])
        em = os.path.join(work, "empty_keys"); os.mkdir(em)
        open(os.path.join(em, "a.pem"), "wb").close()
        with open(os.path.join(em, "b.pem"), "wb") as f:
            f.write(pem)
        rc, out, err = run(["--db", DB, "--recurse", em], state)
        check("an empty key file does not fail a folder scan, and is counted", rc == 1 and "1 empty file(s) skipped" in out + err, f"rc={rc} {out[-300:]}{err}")
        # installers and the cabinet in them (SPEC D60); the file is made by test_cab
        md = os.path.join(work, "inst"); os.mkdir(md)
        shutil.copy(os.path.join(sys.argv[1], "test_out", "other_installer.bin"), os.path.join(md, "x.msi"))
        rc, out, got, rd = arch(["--recurse", md], "out_m1")
        names = {n.replace(md + "\\", "") for n in got}
        check("installer: programs and keys inside, with their real names", names == {"x.msi", "x.msi!\\cab1.cab", "x.msi!\\Binary.Tool", "x.msi!\\Binary.Big", "x.msi!\\site.key",
              "x.msi!\\cab1.cab!\\a.dll\\tool.exe", "x.msi!\\cab1.cab!\\site.pem"}, str(names))
        check("installer: the terminal says what it is", "Windows installer: 10 entries, 3 program or key file(s) and 1 archive(s) inside" in out and "Cabinet: 5 entries, 2 program" in out, out[:900])
        r = subprocess.run([sys.executable, "-I", VALIDATOR, SCHEMA, os.path.join(rd, "json")], capture_output=True, text=True)
        check("installer reports follow the schema", r.returncode == 0, r.stdout[-300:])
        with open(os.path.join(md, "old.doc"), "wb") as f:
            f.write(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1" + bytes(2000))
        rc, out, got, rd = arch([os.path.join(md, "old.doc")], "out_m2")
        check("a compound file with nothing inside is no archive", rc == 3 and list(got.values()) == [("UNSUPPORTED", 0)], f"rc={rc} {got}")
        rc, out, err = run(["--db", DB, "--recurse", "--no-archives", ad], state)
        check("--no-archives leaves them out", rc == 3 and "[1/" not in out, f"rc={rc} {out[-600:]} {err[-300:]}")

        # --- paths longer than Windows' old limit of 260 characters, and long file names ---
        deep = os.path.join(work, "long", *["d" * 60] * 5)
        os.makedirs("\\\\?\\" + deep)
        longname = "n" * 240 + ".pyd"
        shutil.copy(found, "\\\\?\\" + os.path.join(deep, longname))
        rd = os.path.join(work, "out_long")
        rc, out, err = run(["--db", DB, "--recurse", "--report-dir", rd, os.path.join(work, "long")], state)
        got = os.listdir(os.path.join(rd, "json")) if os.path.isdir(rd) else []
        check("long path: found, scanned and reported", rc == 1 and got == ["0001_" + longname[:200] + ".json"], f"rc={rc} {got} {err[-200:]}")
        rc, _, err = run(["--db", DB, os.path.join(deep, longname)], state)
        check("long path given directly", rc == 1, f"rc={rc} {err[-200:]}")
        shutil.rmtree("\\\\?\\" + os.path.join(work, "long"))
        rc, _, err = run(["--db", DB, "--recurse", os.path.join(tree, "sub", "deep", "none")], state)
        check("recurse on a missing folder fails", rc == 3, f"rc={rc}")
        os.mkdir(os.path.join(work, "empty"))
        rc, _, err = run(["--db", DB, "--recurse", os.path.join(work, "empty")], state)
        check("recurse on an empty folder is not a clean result", rc == 3 and "no program, key" in err, f"rc={rc} {err[-200:]}")
        # --- SPEC D70: names as people type them, lists, exclusions, busy files, stopping ---
        def names(args, more=None):
            rc, out, err = run(["--db", DB, "--jsonl", *args], state)
            return rc, sorted(os.path.basename(r["run_metadata"]["input_path"]) for r in jsonl_reports(out)), err
        every = ["a.exe", "b.DLL", "evil.sys"]
        check("a folder without --recurse", names([tree])[:2] == (1, every), str(names([tree])))
        sub = os.path.join(tree, "sub")
        check("*.dll", names([os.path.join(sub, "*.dll")])[:2] == (1, ["b.DLL"]), str(names([os.path.join(sub, "*.dll")])))
        check("? stands for one letter", names([os.path.join(tree, "?.exe")])[:2] == (0, ["a.exe"]))
        rc, got, err = names([os.path.join(tree, "*.zzz")])
        check("a pattern without a match is an error, not a clean result", rc == 3 and "NOT_FOUND" in err + str(got) or rc == 3, f"rc={rc} {err[-200:]}")
        spaced = os.path.join(work, "a folder")
        shutil.copytree(sub, spaced)
        rc, got, err = names([spaced + '"'])  # "C:\\a folder\\" on a Windows command line ends in a quotation mark
        check('a path with the stray quote of "...\\"', (rc, got) == (1, every[1:]), f"rc={rc} {got} {err[-200:]}")
        check("--exclude NAME", names(["--exclude", "deep", tree])[:2] == (1, every[:2]) and names([tree, "--exclude", "*.DLL"])[:2] == (0, [every[0], every[2]]), str(names(["--exclude", "deep", tree])))
        check("--exclude with a path", names(["--exclude", "sub\\deep\\*", tree])[:2] == (1, every[:2]), str(names(["--exclude", "sub\\deep\\*", tree])))
        lst = os.path.join(work, "list.txt")
        with open(lst, "wb") as f:
            f.write("\ufeff{}\r\n\r\n{}\n".format(os.path.join(tree, "a.exe"), sub).encode("utf-8"))
        check("--files-from FILE", names(["--files-from", lst])[:2] == (1, every), str(names(["--files-from", lst])))
        with open(lst, "rb") as f:
            p = subprocess.run([QS, "--state-dir", state, "--db", DB, "--jsonl", "--files-from", "-"], stdin=f, capture_output=True, text=True, timeout=120)
        check("--files-from -", p.returncode == 1 and len(jsonl_reports(p.stdout)) == 3, f"rc={p.returncode} {p.stderr[-200:]}")
        rc, got, err = names(["--files-from", os.path.join(work, "none.txt")])
        check("--files-from a missing list", rc == 64 and "none.txt" in err, f"rc={rc} {err[-200:]}")
        rc, got, err = names(["-v", plain])
        check("an unknown short option is refused", rc == 64 and "-v" in err, f"rc={rc} {err[-200:]}")
        rc, out, _ = run([tree, "--help"], state)
        check("--help anywhere", rc == 0 and "usage: quantumscan" in out, f"rc={rc}")

        busy = os.path.join(work, "busy")
        os.mkdir(busy)
        shutil.copy(found, os.path.join(busy, "x.dll"))
        with open(os.path.join(busy, "x.dll"), "r+b"):
            rc, out, err = run(["--db", DB, "--jsonl", busy], state)
        r = jsonl_reports(out)
        check("a file another program has open for writing is read, and the report says so",
              rc == 1 and len(r) == 1 and r[0]["run_metadata"].get("open_for_writing") is True and "open for writing" in err, f"rc={rc} {err[-300:]}")
        rc, out, _ = run(["--db", DB, "--jsonl", busy], state)
        check("... and only then", "open_for_writing" not in out, out[-200:])
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateFileW.restype = ctypes.c_void_p
        h = k32.CreateFileW(os.path.join(busy, "x.dll"), 0x80000000, 0, None, 3, 0, None)
        rc, out, _ = run(["--db", DB, "--jsonl", busy], state)
        k32.CloseHandle(ctypes.c_void_p(h))
        r = jsonl_reports(out)
        check("a file nobody else may read fails with its reason", rc == 3 and r and r[0]["canonical"].get("result_reason") == "SHARING_VIOLATION", f"rc={rc} {out[:200]}")
        with open(os.path.join(busy, "notes.key"), "w") as f:
            f.write("not a key at all")
        rc, _, err = run(["--db", DB, busy], state)
        check("a file in a folder that only has the name of a key counts as partial", rc == 2 and "1 file(s) have the name" in err + _, f"rc={rc} {err[-300:]}")
        rc, _, err = run(["--db", DB, os.path.join(busy, "notes.key")], state)
        check("... but not when it was named", rc == 3, f"rc={rc}")

        many = os.path.join(work, "many")
        os.mkdir(many)
        for i in range(400):
            shutil.copy(plain, os.path.join(many, f"{i:03}.exe"))
        rd = os.path.join(work, "stopped")
        # its own hidden console, so that Ctrl+Break reaches only this scan
        code = ("import subprocess,sys,time,signal;p=subprocess.Popen(sys.argv[1:],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,creationflags=0x200);"
                "time.sleep(2);p.send_signal(signal.CTRL_BREAK_EVENT);o=p.communicate(timeout=60)[0];print(p.returncode);print(o[-3000:])")
        p = subprocess.run([sys.executable, "-I", "-c", code, QS, "--state-dir", state, "--db", DB, "--jobs", "2", "--report-dir", rd, "--cbom", os.path.join(rd, "one.json"), many],
                           capture_output=True, text=True, timeout=120, creationflags=0x08000000)
        rc, _, text = p.stdout.partition("\n")
        m = re.search(r"STOPPED: (\d+) of 400 files", text)
        done = len(os.listdir(os.path.join(rd, "json"))) if os.path.isdir(os.path.join(rd, "json")) else -1
        check("Ctrl+Break: stops, says how far it came, exit 3", rc == "3" and m and 0 < int(m[1]) < 400 and done == int(m[1]), f"rc={rc} {done} {text[-300:]} {p.stderr[-300:]}")
        p = subprocess.run([sys.executable, "-I", CBOM_VALIDATOR, CBOM_SCHEMAS, os.path.join(rd, "one.json")], capture_output=True, text=True)
        with open(os.path.join(rd, "report.html"), encoding="utf-8") as f:
            page = f.read()
        check("Ctrl+Break: the CBOM and the page are complete", p.returncode == 0 and page.rstrip().endswith("</html>") and page.count("_{:03}.exe.json".format(0)) >= 1, p.stdout[-300:])

        rc, _, err = run(["--db", DB, "--html", os.path.join(work, "no_dir", "x.html"), plain], state)
        check("unwritable --html is refused before scanning", rc == 64 and "cannot write" in err, f"rc={rc}")

        # --- policy gate: --policy / --baseline / --write-baseline / --sarif (SPEC D40) ---
        def put(name, text):
            with open(os.path.join(work, name), "w", encoding="utf-8") as f:
                f.write(text)
            return os.path.join(work, name)

        def policy(name, partial="fail", failed="fail", allow="[]"):
            return put(name, '{"schema":"quantumscan-policy/1","fail_on":["*"],"outcome":"SUPPORTED",'
                             f'"on_partial":"{partial}","on_failed":"{failed}","allow":{allow}}}')

        gate = os.path.join(work, "gate")
        os.makedirs(os.path.join(gate, "sub"))
        shutil.copy(plain, os.path.join(gate, "clean.exe"))
        shutil.copy(found, os.path.join(gate, "sub", "caf\u00e9.dll"))
        g = ["--db", DB, "--recurse", gate]
        pol, base, sarif = policy("p.json"), os.path.join(work, "base.json"), os.path.join(work, "r.sarif")
        rc, out, _ = run(["--db", DB, "--jsonl", os.path.join(gate, "sub", "caf\u00e9.dll")], state)
        check("a non-English file name is written correctly", jsonl_reports(out)[0]["run_metadata"]["input_path"].endswith("caf\u00e9.dll"))
        name = "\u0627\u0631\u062f\u0648 \U0001f600.dll"  # Urdu, and a character outside the BMP
        os.makedirs(os.path.join(work, "gc"))
        shutil.copy(plain, os.path.join(work, name))
        run(["--db", DB, "--cbom-dir", os.path.join(work, "gc"), os.path.join(work, name)], state)
        with open(os.path.join(work, "gc", "0001_" + name + ".cdx.json"), encoding="ascii") as f:
            check("CBOM: a non-English file name is written correctly", json.load(f)["metadata"]["component"]["name"] == name)
        rc, out, _ = run(g + ["--policy", pol, "--sarif", sarif], state)
        check("policy: a finding fails it", rc == 4 and "policy: FAILED" in out, f"rc={rc}")
        with open(sarif, encoding="ascii") as f:
            sr = json.load(f)["runs"][0]
        check("sarif: relative encoded path, error level, exit code",
              [a["location"]["uri"] for a in sr["artifacts"]] == ["clean.exe", "sub/caf%C3%A9.dll"] and sr["results"] and
              sorted(r["level"] == "error" for r in sr["results"]) == [False, True] and sr["invocations"][0]["exitCode"] == 4 and
              work.replace("\\", "/").lower() not in json.dumps(sr).lower())
        v = subprocess.run([sys.executable, "-I", os.path.join(REPO, "tools", "validate_sarif.py"),
                            os.path.join(REPO, "schemas", "sarif-2.1.0", "sarif-schema-2.1.0.json"), sarif], capture_output=True)
        check("sarif: valid against the official schema", v.returncode == 0, v.stdout.decode()[-300:])
        rc, _, _ = run(g + ["--policy", policy("a.json", allow='[{"file":"SUB/caf\u00e9.dll","algorithm":"*","reason":"r"}]')], state)
        check("policy: an exception allows it", rc == 0, f"rc={rc}")
        rc, _, _ = run(g + ["--write-baseline", base], state)
        check("write-baseline keeps the normal exit code", rc == 1 and os.path.isfile(base), f"rc={rc}")
        rc, _, _ = run(g + ["--policy", pol, "--baseline", base], state)
        check("baseline: known findings pass", rc == 0, f"rc={rc}")
        shutil.copy(found, os.path.join(gate, "new.dll"))
        rc, out, _ = run(g + ["--policy", pol, "--baseline", base], state)
        check("baseline: a new file's finding fails", rc == 4 and "POLICY new.dll" in out and out.count("  POLICY ") == sum(r["level"] == "error" for r in json.load(open(sarif))["runs"][0]["results"]), f"rc={rc}")
        rc, _, _ = run(["--db", DB, notpe, "--policy", pol], state)
        check("policy: an unsupported input fails when on_failed is fail", rc == 4, f"rc={rc}")
        rc, _, _ = run(["--db", DB, notpe, "--policy", policy("q.json", failed="pass")], state)
        check("policy: ... and passes when it is pass", rc == 0, f"rc={rc}")
        for what, extra in (("missing policy", ["--policy", os.path.join(work, "none")]), ("policy is a baseline", ["--policy", base]),
                            ("damaged baseline", ["--policy", pol, "--baseline", pol]), ("baseline without policy", ["--baseline", base])):
            rc, _, _ = run(["--db", DB, plain] + extra, state)
            check(f"gate: {what} is refused", rc == 64, f"rc={rc}")
        rc, _, _ = run(["--db", DB, plain, "--policy", pol, "--sarif", os.path.join(work, "no_dir", "x")], state)
        check("policy: unwritten SARIF is exit 3, never a pass", rc == 3, f"rc={rc}")
        # --- inventory of several computers: --inventory (SPEC D41) ---
        share = os.path.join(work, "share")
        os.makedirs(os.path.join(share, "PC1"))
        run(["--db", DB, "--json-dir", os.path.join(share, "PC1"), "--cbom-dir", os.path.join(share, "PC1"), found, plain, notpe], state)
        first = {}
        for n in sorted(os.listdir(os.path.join(share, "PC1"))):
            if not n.endswith(".cdx.json"):
                with open(os.path.join(share, "PC1", n), encoding="ascii") as f:
                    first[n] = json.load(f)
        os.makedirs(os.path.join(share, "PC2", "sub"))
        for n, r in first.items():
            r["run_metadata"]["host"] = "OTHER-PC"
            with open(os.path.join(share, "PC2", "sub", n), "w", encoding="ascii") as f:
                json.dump(r, f, separators=(",", ":"))
        inv, csvf, page = (os.path.join(work, "inv." + e) for e in ("json", "csv", "html"))
        rc, out, _ = run(["--inventory", share, "--out", inv, "--csv", csvf, "--html", page], state)
        with open(inv, encoding="ascii") as f:
            doc = json.load(f)
        check("inventory: two computers, each file once, CBOMs left alone",
              rc == 0 and len(doc["hosts"]) == 2 and [h["files"] for h in doc["hosts"]] == [3, 3] and
              doc["inputs"]["other_json_files"] == 3 and doc["inputs"]["superseded"] == 0 and not doc["inputs"]["rejected"], f"rc={rc} {out}")
        check("inventory: the same program is one entry on two computers", doc["programs"] and all(p["hosts"] == 2 for p in doc["programs"]))
        with open(csvf, encoding="utf-8-sig") as f:
            lines = f.read().splitlines()
        n_find = sum(len(r["canonical"]["findings"]) for r in first.values())
        check("inventory: one CSV line per finding and computer", len(lines) == 1 + 2 * n_find and n_find > 0, str(len(lines)))
        with open(page, encoding="utf-8") as f:
            check("inventory: HTML page has the data", '"schema":"quantumscan-inventory/1"' in f.read())
        rc, out, _ = run(["--inventory", share, os.path.join(share, "PC1")], state)
        check("inventory: the same reports twice change nothing", rc == 0 and "2 computer(s), 6 file(s) from 9 report(s); 3 older" in out, out)
        with open(os.path.join(share, "PC2", "broken.json"), "w") as f:
            f.write('{"schema":"quantumscan-report/1","canonical":{}}')
        rc, out, _ = run(["--inventory", share], state)
        check("inventory: a damaged report is named, exit 2", rc == 2 and "NOT USED" in out and "broken.json" in out, f"rc={rc}")
        os.makedirs(os.path.join(work, "nothing"))
        for what, args, want in (("no report", [os.path.join(work, "nothing")], 3), ("missing folder", [os.path.join(work, "none")], 3),
                                 ("no folder named", [], 64), ("option without a value", [share, "--out"], 64),
                                 ("scan option", [share, "--db", DB], 64), ("unwritable output", [share, "--out", os.path.join(work, "no_dir", "x")], 3)):
            rc, _, _ = run(["--inventory"] + args, state)
            check(f"inventory: {what} is exit {want}", rc == want, f"rc={rc}")
    finally:
        shutil.rmtree(work, ignore_errors=True)
    print(f"{checks - failures}/{checks} checks passed")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
