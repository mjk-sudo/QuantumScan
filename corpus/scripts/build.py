"""T12: build the controlled corpus (stdlib only; run inside a vcvars64 environment, see
corpus/scripts/build.cmd). NOTHING built here is ever executed.

Usage: python -I corpus/scripts/build.py [--x86] [DOWNLOADS]      (default E:\\QuantumScan-downloads)
--x86 (run by build32.cmd inside vcvarsamd64_x86) builds the same samples as 32-bit images, ids ending in -x86.

For each library (fetched and verified by fetch.py) and each optimization level /Od /O1 /O2:
compile the library's own source list (taken from its own MSVC project where it has one) into
a static library, then link each driver in corpus/drivers/ against it with /MAP and /DEBUG.
Negative controls (crypto-free drivers) are built the same way.

  DOWNLOADS/corpus/obj/<lib>/<opt>/    objects and .lib (build cache)
  DOWNLOADS/corpus/samples/<id>.exe    scan inputs
  DOWNLOADS/corpus/truth/<id>.map|pdb  ground truth, never a scan input
Then writes corpus/manifests/<id>.json (committed) from the MAP files: see truth.py.
"""
import concurrent.futures
import glob
import hashlib
import os
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET  # input: the verified vendor .vcxproj; expat in Python 3.14
# resolves no external entities and limits entity expansion, so no extra package is needed

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)  # -I removes the script dir; truth.py is ours, in the repo
import truth  # noqa: E402

OPTS = {"Od": ["/Od"], "O1": ["/O1"], "O2": ["/O2"]}
DRIVERS = {
    "mbedtls": ["mbedtls_rsa", "mbedtls_ecc"],
    "libsodium": ["sodium_sign", "sodium_kx"],
    "wolfssl": ["wolf_rsa", "wolf_ecc"],
    None: ["neg_sort", "neg_checksum"],  # negative controls: no library
}
# Splits are assigned per library+version, so builds of one library never straddle splits.
X86 = "--x86" in sys.argv
PLAT = "Win32" if X86 else "x64"
SPLIT = {"mbedtls": "dev", "libsodium": "tuning", "wolfssl": "final", None: "dev"}
MSB = "{http://schemas.microsoft.com/developer/msbuild/2003}"


def run(cmd, cwd=None):
    p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, errors="replace")
    if p.returncode != 0:
        raise RuntimeError(f"command failed ({p.returncode}): {(cmd if isinstance(cmd, str) else ' '.join(cmd))[:300]}\n{p.stdout[-3000:]}{p.stderr[-2000:]}")
    return p.stdout


def excluded_release_x64(item):
    for ex in item.findall(MSB + "ExcludedFromBuild"):
        cond = ex.get("Condition", "")
        if f"'Release|{PLAT}'" in cond and ex.text and ex.text.strip().lower() == "true":
            return True
    return False


def vcxproj_sources(path, base):
    root = ET.parse(path).getroot()
    out = []
    for it in root.iter(MSB + "ClCompile"):
        inc = it.get("Include")
        if inc and inc.lower().endswith(".c") and not excluded_release_x64(it):
            out.append(os.path.normpath(os.path.join(base, inc)))
    return root, out


def vcxproj_asm(root, src_root):
    """Release|x64 ml64 commands of CustomBuild .asm items, with $(Prop) from the project."""
    props = {}
    for pg in root.iter(MSB + "PropertyGroup"):
        for child in pg:
            tag = child.tag.replace(MSB, "")
            cond = child.get("Condition", "")
            # unconditional, or the "default when not given" form  '$(X)'==''
            if child.text and (not cond or cond.replace(" ", "") == f"'$({tag})'==''"):
                props.setdefault(tag, child.text.strip())
    cmds = []
    for it in root.iter(MSB + "CustomBuild"):
        inc = it.get("Include", "")
        if not inc.lower().endswith(".asm") or excluded_release_x64(it):
            continue
        for c in it.findall(MSB + "Command"):
            if f"'Release|{PLAT}'" in c.get("Condition", "") and c.text and c.text.strip().startswith("ml"):
                cmds.append((inc, c.text.strip()))
    return props, cmds


def lib_config(name, src):
    cfg = lib_config64(name, src)
    if X86:
        cfg["defines"] = [d for d in cfg["defines"] if "WIN64" not in d]
    return cfg


def lib_config64(name, src):
    if name == "mbedtls":
        root = glob.glob(os.path.join(src, "mbedtls-*"))[0]
        return {"root": root, "sources": sorted(glob.glob(os.path.join(root, "library", "*.c"))),
                "includes": [os.path.join(root, "include"), os.path.join(root, "library")],
                "defines": ["_CRT_SECURE_NO_WARNINGS"], "asm": []}
    if name == "libsodium":
        root = glob.glob(os.path.join(src, "libsodium-*"))[0]
        proj = os.path.join(root, "builds", "msvc", "vs2022", "libsodium", "libsodium.vcxproj")
        _, sources = vcxproj_sources(proj, os.path.dirname(proj))
        inc = os.path.join(root, "src", "libsodium", "include")
        return {"root": root, "sources": sources,
                "includes": [inc, os.path.join(inc, "sodium")],
                "overlay": {"sodium/version.h": os.path.join(root, "builds", "msvc", "version.h"),
                            "version.h": os.path.join(root, "builds", "msvc", "version.h")},
                "defines": ["inline=__inline", "NATIVE_LITTLE_ENDIAN", "_CRT_SECURE_NO_WARNINGS", "SODIUM_STATIC",
                            "WIN32", "_WIN32", "WIN64", "_WIN64", "NDEBUG"],
                "asm": []}
    if name == "wolfssl":
        root = glob.glob(os.path.join(src, "wolfssl-*"))[0]
        proj = os.path.join(root, "wolfssl.vcxproj")
        xml, sources = vcxproj_sources(proj, root)
        props, cmds = vcxproj_asm(xml, root)
        return {"root": root, "sources": sources,
                "includes": [root, os.path.join(root, "IDE", "WIN")],
                "defines": ["WOLFSSL_LIB", "WOLFSSL_USER_SETTINGS", "NDEBUG", "WIN32", "_WIN32", "WIN64", "_WIN64"],
                "asm": cmds, "props": props}
    raise ValueError(name)


def obj_name(path, root):
    rel = os.path.relpath(path, root)
    return re.sub(r"[\\/:.]", "_", rel)[:-2] + ".obj"


def build_lib(name, cfg, opt, objdir):
    os.makedirs(objdir, exist_ok=True)
    libpath = os.path.join(objdir, name + ".lib")
    if os.path.exists(libpath):
        return libpath
    inc = []
    if cfg.get("overlay"):
        ov = os.path.join(objdir, "overlay")
        for rel, srcf in cfg["overlay"].items():
            dst = os.path.join(ov, rel)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copy(srcf, dst)
        inc.append(ov)
    inc += cfg["includes"]
    flags = ["cl", "/nologo", "/c", "/MD", "/Gy", "/Zi", "/W0", "/utf-8"] + OPTS[opt]
    flags += ["/I" + i for i in inc] + ["/D" + d for d in cfg["defines"]]
    objs = []

    def one(srcf):
        obj = os.path.join(objdir, obj_name(srcf, cfg["root"]))
        pdb = os.path.join(objdir, name + "_" + opt + ".pdb")
        run(flags + ["/Fd" + pdb, "/FS", "/Fo" + obj, srcf])
        return obj

    with concurrent.futures.ThreadPoolExecutor(max_workers=os.cpu_count() or 4) as ex:
        objs = list(ex.map(one, cfg["sources"]))
    for inc_rel, cmd in cfg["asm"]:
        base = os.path.splitext(os.path.basename(inc_rel))[0]
        obj = os.path.join(objdir, "asm_" + base + ".obj")
        c = cmd
        for k, v in cfg.get("props", {}).items():
            c = c.replace(f"$({k})", v)
        # the output path is ours: replace the whole /Fo argument, whatever macros it uses
        c = re.sub(r'/Fo"[^"]*"|/Fo\S+', lambda _m: f'/Fo"{obj}"', c)
        c = c.replace("%(Identity)", inc_rel).replace("%(FullPath)", os.path.join(cfg["root"], inc_rel))
        if "$(" in c or "%(" in c:
            raise RuntimeError(f"unexpanded macro in vendor asm command: {c}")
        run(c, cwd=cfg["root"])  # a command-line string goes to CreateProcess as-is (no cmd quoting)
        objs.append(obj)
    rsp = os.path.join(objdir, "objs.rsp")
    with open(rsp, "w") as f:
        f.write("\n".join(f'"{o}"' for o in objs))
    run(["lib", "/nologo", "/OUT:" + libpath, "@" + rsp])
    return libpath


def main():
    args = [a for a in sys.argv[1:] if a != "--x86"]
    sfx = "-x86" if X86 else ""
    dl = args[0] if args else r"E:\QuantumScan-downloads"
    base = os.path.join(dl, "corpus")
    samples, truthdir = os.path.join(base, "samples"), os.path.join(base, "truth")
    os.makedirs(samples, exist_ok=True)
    os.makedirs(truthdir, exist_ok=True)
    versions = {}
    import json
    for s in json.load(open(os.path.join(REPO, "corpus", "manifests", "sources.json"))):
        versions[s["name"]] = s["version"]
    built = []
    for lib, drivers in DRIVERS.items():
        cfg = lib_config(lib, os.path.join(dl, lib, "src")) if lib else None
        for opt in OPTS:
            libpath = build_lib(lib, cfg, opt, os.path.join(base, "obj" + sfx, lib, opt)) if lib else None
            for drv in drivers:
                sid = (f"{lib}-{versions[lib]}-{drv}-{opt}" if lib else f"neg-{drv}-{opt}") + sfx
                exe = os.path.join(samples, sid + ".exe")
                mp, pdb = os.path.join(truthdir, sid + ".map"), os.path.join(truthdir, sid + ".pdb")
                objd = os.path.join(base, "obj" + sfx, "drivers", opt)
                os.makedirs(objd, exist_ok=True)
                obj = os.path.join(objd, drv + ".obj")
                cc = ["cl", "/nologo", "/c", "/MD", "/Gy", "/Zi", "/W3", "/utf-8"] + OPTS[opt]
                if lib:
                    cc += ["/I" + i for i in cfg["includes"]] + ["/D" + d for d in cfg["defines"]]
                    if cfg.get("overlay"):
                        cc.insert(1, "/I" + os.path.join(base, "obj" + sfx, lib, opt, "overlay"))
                run(cc + ["/Fd" + os.path.join(objd, drv + ".pdb"), "/Fo" + obj,
                          os.path.join(REPO, "corpus", "drivers", drv + ".c")])
                ln = ["link", "/nologo", "/SUBSYSTEM:CONSOLE", "/DEBUG", "/OPT:REF", "/OPT:NOICF", "/INCREMENTAL:NO",
                      "/MAP:" + mp, "/PDB:" + pdb, "/OUT:" + exe, obj]
                if libpath:
                    ln += [libpath, "bcrypt.lib", "advapi32.lib", "ws2_32.lib", "user32.lib"]
                run(ln)
                built.append((sid, lib, versions.get(lib), drv, opt, exe, mp))
                print(f"built {sid}")
    for sid, lib, ver, drv, opt, exe, mp in built:
        man = truth.manifest_from_map(mp, exe, X86)
        man.update({"id": sid, "library": lib, "library_version": ver, "driver": drv, "opt": opt,
                    "split": SPLIT[lib], "negative_control": lib is None, **({"arch": "x86"} if X86 else {}),
                    "marker": f"QS-CORPUS-DRIVER {drv}"})
        truth.write_manifest(os.path.join(REPO, "corpus", "manifests", sid + ".json"), man)
    print(f"{len(built)} samples; manifests in corpus/manifests")


if __name__ == "__main__":
    main()
