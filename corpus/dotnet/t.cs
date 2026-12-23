// Known-answer program for SPEC D46 (tools/check_il_known.py). Built, scanned, never run.
// Each method is named after what the scanner must say: Algorithm_bits_n; None_n: no call listed.
using System;
using System.Security.Cryptography;
static class T {
    static object s; static int field = 2048;
    static void RSA_2048_1() { s = RSA.Create(2048); }
    static void RSA_3072_2() { s = new RSACryptoServiceProvider(3072); }
    static void RSA_1024_3() { s = new RSACryptoServiceProvider(1024, new CspParameters()); }
    static void RSA_4096_4() { var c = new CspParameters(); c.KeyContainerName = "x"; s = new RSACryptoServiceProvider(4096, c); }
    static void RSA_2048_5() { s = new RSACng(2048); }
    static void RSA_0_6(int n) { s = RSA.Create(n); }
    static void RSA_0_7(bool b) { s = RSA.Create(b ? 1024 : 2048); }
    static void RSA_0_8() { s = RSA.Create(field); }
    static void RSA_0_9() { s = RSA.Create(); }
    static void RSA_0_10() { s = AsymmetricAlgorithm.Create("RSA"); }
    static void DSA_1024_1() { s = new DSACryptoServiceProvider(1024); }
    static void DSA_0_2() { s = CryptoConfig.CreateFromName("DSA"); }
    static void ECDSA_256_1() { s = CngAlgorithm.ECDsaP256; }
    static void ECDSA_521_2() { s = new ECDsaCng(521); }
    static void ECDSA_384_3() { s = new CngAlgorithm("ECDSA_P384"); }
    static void ECDSA_0_4() { s = AsymmetricAlgorithm.Create("ECDsa"); }
    static void ECDH_384_1() { s = new ECDiffieHellmanCng(384); }
    static void ECDH_256_2() { s = CngAlgorithm.ECDiffieHellmanP256; }
    static void ECDH_0_3() { s = ECDiffieHellman.Create(); }
    static void EC_UNSPECIFIED_384_1() { s = ECCurve.NamedCurves.nistP384; }
    static void EC_UNSPECIFIED_320_2() { s = ECCurve.NamedCurves.brainpoolP320r1; }
    static void FFDH_0_1() { s = new CngAlgorithm("DH"); }
    static void None_1() { s = SHA256.Create(); }
    static void None_2() { s = CngAlgorithm.Sha256; }
    static void None_3() { s = new CngAlgorithm("AES"); }
    static void None_4() { s = AsymmetricAlgorithm.Create("SHA256"); }
    static void None_5() { s = "RSA"; Aes.Create().KeySize = 256; }
    static void Main() { }
}
