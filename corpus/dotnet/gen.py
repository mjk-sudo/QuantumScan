"""SPEC D84: .NET programs with their own public-key arithmetic, no names; and programs that only list identifiers.
Compiles them with the C# compiler of .NET Framework and scans them; nothing compiled here is run.
usage: gen.py QUANTUMSCAN DB OUT_DIR"""
import glob, json, os, subprocess, sys
CSC = r'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe'
RSA, EC = '{0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x01,0x01}', '{0x2A,0x86,0x48,0xCE,0x3D,0x02,0x01}'
LIMBS = '''static uint[] Mm(uint[] a, uint[] b, uint[] n, uint k) { int s = n.Length; uint[] t = new uint[s + 2];
  for (int i = 0; i < s; i++) { ulong c = 0; for (int j = 0; j < s; j++) { c += (ulong)a[j] * b[i] + t[j]; t[j] = (uint)c; c >>= 32; }
    c += t[s]; t[s] = (uint)c; t[s + 1] = (uint)(c >> 32); uint m = t[0] * k; c = (ulong)m * n[0] + t[0]; c >>= 32;
    for (int j = 1; j < s; j++) { c += (ulong)m * n[j] + t[j]; t[j - 1] = (uint)c; c >>= 32; } c += t[s]; t[s - 1] = (uint)c; t[s] = t[s + 1] + (uint)(c >> 32); }
  uint[] r = new uint[s]; Array.Copy(t, r, s); return r; }
 static void Main() { uint[] x = {3, 1}; Console.WriteLine(Mm(x, x, x, 5)[0] + O.Length); }'''
P = {  # name: (identifier, algorithm, a finding is wanted, code)
 'rsa_modpow': (RSA, 'RSA', 1, 'static void Main() { BigInteger m = new BigInteger(O); Console.WriteLine(BigInteger.ModPow(m, 65537, m * m + 1)); }'),
 'rsa_square': (RSA, 'RSA', 1, 'static BigInteger Pw(BigInteger b, BigInteger e, BigInteger n) { BigInteger r = 1; while (e > 0) { if (!e.IsEven) r = r * b % n; b = b * b % n; e >>= 1; } return r; }\n static void Main() { Console.WriteLine(Pw(7, 65537, new BigInteger(O))); }'),
 'rsa_divrem': (RSA, 'RSA', 1, 'static BigInteger Mu(BigInteger a, BigInteger b, BigInteger n) { BigInteger r; BigInteger.DivRem(a * b, n, out r); return r; }\n static void Main() { Console.WriteLine(Mu(7, 5, new BigInteger(O))); }'),
 'rsa_divrem_helper': (RSA, 'RSA', 1, 'static BigInteger Md(BigInteger a, BigInteger n) { BigInteger r; BigInteger.DivRem(a, n, out r); return r; }\n static BigInteger Mu(BigInteger a, BigInteger b, BigInteger n) { return Md(a * b, n); }\n static void Main() { Console.WriteLine(Mu(7, 5, new BigInteger(O))); }'),
 'rsa_limbs32': (RSA, 'RSA', 1, LIMBS),
 'rsa_limbs16': (RSA, 'RSA', 1, 'static void Mu(ushort[] a, ushort[] b, ushort[] r) { for (int i = 0; i < a.Length; i++) { uint c = 0; for (int j = 0; j < b.Length; j++) { c += (uint)a[i] * b[j] + r[i + j]; r[i + j] = (ushort)c; c >>= 16; } r[i + b.Length] = (ushort)c; } }\n static void Main() { ushort[] x = {3, 1}, r = new ushort[4]; Mu(x, x, r); Console.WriteLine(r[0] + O.Length); }'),
 'ec_limbs32': (EC, 'EC_UNSPECIFIED', 1, LIMBS),
 'ec_long': (EC, 'EC_UNSPECIFIED', 1, 'static void Mu(long[] a, long[] b, long[] r) { for (int i = 0; i < 16; i++) for (int j = 0; j < 16; j++) r[i + j] += a[i] * b[j]; for (int i = 0; i < 15; i++) r[i] += 38 * r[i + 16]; }\n static void Main() { long[] x = new long[16], r = new long[31]; Mu(x, x, r); Console.WriteLine(r[0] + O.Length); }'),
 'ids_only': (RSA, 'RSA', 0, 'static void Main() { Console.WriteLine(BitConverter.ToString(O)); }'),
 'ids_time': (EC, 'EC_UNSPECIFIED', 0, 'static void Main(string[] a) { long t = a.Length; for (int i = 0; i < 9; i++) t = t * 10 + O[i % 7]; Console.WriteLine(new TimeSpan(t * 10000000L).ToString() + (int)(t * 0.5) + new BigInteger(O)); }'),
 'ids_arcs': (RSA, 'RSA', 0, 'static void Main() { BigInteger v = 0; foreach (byte b in O) v = v * 128 + (b & 127); Console.WriteLine(v); }')}
def main():
    exe, db, out = (os.path.abspath(a) for a in sys.argv[1:4]); os.makedirs(out, exist_ok=True); bad = n = 0
    for name, (oid, alg, want, code) in P.items():
        for opt in ('+', '-'):
            t = f'{name}{"_o" if opt == "+" else "_d"}'; src = os.path.join(out, t + '.cs'); prog = os.path.join(out, t + '.exe')
            open(src, 'w').write(f'using System; using System.Numerics; class P {{ static readonly byte[] O = {oid};\n {code} }}\n')
            r = subprocess.run([CSC, '/nologo', '/optimize' + opt, '/r:System.Numerics.dll', '/out:' + prog, src], capture_output=True, text=True)
            if r.returncode: sys.exit(t + ': ' + r.stdout)
            j = os.path.join(out, t); os.makedirs(j, exist_ok=True)
            for old in glob.glob(j + '/*.json'): os.remove(old)
            subprocess.run([exe, '--db', db, '--json-dir', j, prog], capture_output=True)
            F = [f['algorithm'] for f in json.load(open(glob.glob(j + '/*.json')[0], encoding='utf-8'))['canonical']['findings']]
            n += 1
            if (alg in F) != bool(want): bad += 1; print('WRONG', t, F, 'wanted' if want else 'not wanted')
    print(f'{n - bad} of {n} right'); return bad != 0
if __name__ == '__main__': sys.exit(main())
