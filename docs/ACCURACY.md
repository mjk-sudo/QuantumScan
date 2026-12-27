# How accurate is QuantumScan?

Measured by the people who wrote it, on one computer, in December 2026. **No outside group has checked these numbers.**
We looked for a public benchmark for cryptography in compiled programs and found none: [Cryben](https://arxiv.org/abs/2608.04857) (2026) and
the [CodeAnt benchmark](https://codeant.ai/cbom-benchmark) test source code. So the method is given here, with what goes wrong.

## What the words mean
- **Clear evidence** (SUPPORTED): a call, an import, a type, a function name, a key or a certificate that was read,
  or code that calculates with the numbers of a curve. Act on it.
- **Possible** (UNRESOLVED): a sign, such as a constant, an identifier or a name. Ask the maker of the program.
- **Nothing found** is never "there is no cryptography".

## Is what it reports true?
Four samples of installed programs, 13,623 reports, each sample from files not used before. Other readers judged the findings: Microsoft's
dumpbin, Microsoft's .NET metadata reader, OpenSSL and separate Python scripts.

| Checked | Result |
|---|---|
| Imports, exports and .NET types behind findings | 2,661 of 2,661 confirmed |
| Calls to Windows key functions: algorithm and size | 430 checks: 419 agree with dumpbin's text, 11 read by hand, all right |
| Calls to OpenSSL: algorithm and curve | 211 calls, no wrong claim (25 read by hand) |
| Code of curves called "clear": numbers and references read by a separate script, in 43 files not used before | 89 of 89 right (88 by the script, 1 by hand: a Go function name) |
| The same in 239 programs of ours without names, against the linker's map | 32 clear, no wrong one |
| Size of keys and certificates (third sample) | 494 of 494 different ones as OpenSSL reads them |
| Test programs without cryptography | 0 findings in 41 |

**False findings we found** and removed, all of them "possible" except the first kind: names without a function (13 were "clear"), contents of certificates and signatures
taken for code, lists of identifiers taken for code, a regular expression library, a JavaScript engine and an Office library taken for RSA padding. After each fix the next sample
still had some: expect a few in "possible" on your programs. In the fourth sample we found two, in 2,098 reports.

## Does it find what is there?
Programs built from open-source libraries **without a symbol table**, compared with the linker's map. "First time" is the honest number: the rules had
never seen these libraries. "Now" is after we studied the misses, so it is no independent number: 7 of the 57 are found by class names that Crypto++ leaves in
the program, and 3 by signature padding.

| Programs | First time | Now |
|---|---|---|
| Curves, Curve25519, RSA, DH, DSA from 7 libraries | 47 of 60 | 57 of 60 |
| RSA from 5 more libraries | **6 of 16** | 16 of 16 |
| RSA from wolfSSL, Mongoose, Nettle, SymCrypt | **36 of 46** (34 before the rule for RSA blocks) | 45 of 46 |
| RSA from libecc and Dropbear | **19 of 24** (13 before that rule) | 20 of 24 |

With names, imports or keys present, which is the usual case, it does far better; on 16,530 installed files it found 56 of 56 algorithms known beforehand.

## Where it is weak
- RSA code without names: about 1 in 5 programs missed in the last two unseen sets, more where it only decrypts or signs with PSS. RSA without padding is not seen at all.
- Of 178 own programs that hold public-key code without any names, 79 get a clear finding, 88 only a possible one or a note about big-number code, and 11 nothing (D90; the rules were made while looking at these programs). All 89 clear findings are confirmed by the linker's maps.
- Curve code counts as clear only when the program refers to the numbers directly, through one table or at the start of their record; otherwise it stays "possible". "Contains code" does not say that the program runs it: a linked library counts.
- DSA and DH code without names and with its own parameters: often missed. DH counts as clear evidence only with a prime of RFC 7919 that code uses; with the older RFC 3526 primes it stays "possible", because the SRP login protocol uses some of them too.
- About 1 in 4 calls to Windows key functions (544 of 2,014, 27%) get their algorithm from somewhere it cannot follow: a field of an object, a caller in another program, a called function that fills a variable. The report says "not determined".
- What it does name was tested on 1,250 random functions with known answers, 6 builds each (`corpus/calls/build_random.cmd`, `tools/check_calls_random.py`): 7,500 calls, 0 wrong values. All allowed values were named in 1,710, some of them in 704, none in 5,086; the functions are made to be hard, so these shares say nothing about ordinary programs.
- Themida, VMProtect and some other protectors are not opened. .NET code encrypted by a protector is reported as such and not read.
- The programs came from one Windows computer. macOS and ARM64 were tested on far fewer files.

## Check it yourself
Each script compares the scanner with something we did not write. Nothing scanned is ever run.

| Script | Compares with |
|---|---|
| `tools/check_calls_real.py`, `tools/check_openssl_reports.py` | dumpbin (Visual Studio) |
| `tools/check_clr.py`, `tools/il_oracle.ps1` | Microsoft's .NET readers |
| `corpus/scripts/verify.py`, `corpus/nameless/measure.py`, `measure2.py`, `measure3.py`, `measure4.py` | linker maps |
| `corpus/dotnet/gen.py` | C# programs with their own arithmetic, compiled on the spot |

Found a wrong or missing finding? The report gives the file offset of every piece of evidence: send that and the name and version of the program.
