"""Stdlib-only: inflate FlateDecode streams of a PDF and print text-showing operators' strings.
Treats the PDF as untrusted data: only zlib + regex, no evaluation."""
import re, sys, zlib

data = open(sys.argv[1], "rb").read()
out = []
for m in re.finditer(rb"stream\r?\n", data):
    start = m.end()
    end = data.find(b"endstream", start)
    if end < 0:
        continue
    raw = data[start:end]
    try:
        dec = zlib.decompressobj().decompress(raw)
    except zlib.error:
        continue
    # collect literal strings inside TJ/Tj arrays
    for tm in re.finditer(rb"\[(.*?)\]\s*TJ|\((.*?)\)\s*Tj", dec, re.S):
        chunk = tm.group(1) if tm.group(1) is not None else b"(" + tm.group(2) + b")"
        parts = re.findall(rb"\(((?:\\.|[^\\)])*)\)", chunk)
        s = b"".join(parts).replace(b"\\(", b"(").replace(b"\\)", b")").replace(b"\\\\", b"\\")
        out.append(s.decode("latin-1"))
    if re.search(rb"\bET\b", dec):
        out.append("\n")
text = "".join(out)
print(text[: int(sys.argv[2]) if len(sys.argv) > 2 else 6000])
