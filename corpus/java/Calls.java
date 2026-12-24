// Test program for SPEC D59. Never run: only compiled and read. The comment behind each line is the expected row
// ("-": no row; "?": counted as a name that is not a constant). tools/check_java.py compares.
import java.math.BigInteger;
import java.security.*;
import java.security.spec.*;
import javax.crypto.*;

class Calls {
    static final String RSA = "RSA";
    static String notConstant = "RSA";
    Provider provider;
    void rsa() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA"); // KeyPairGenerator.getInstance("RSA") RSA
        g.initialize(2048);                                       // KeyPairGenerator.initialize(2048) RSA 2048
    }
    void rsaRandom() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance(RSA, "SunRsaSign"); // KeyPairGenerator.getInstance("RSA") RSA
        g.initialize(3072, new SecureRandom());                   // KeyPairGenerator.initialize(3072) RSA 3072
    }
    void viaVariables(int unused, long wide) throws Exception {
        String name = "DSA";
        int size = 1024;
        KeyPairGenerator g = KeyPairGenerator.getInstance(name);  // KeyPairGenerator.getInstance("DSA") DSA
        g.initialize(size);                                       // KeyPairGenerator.initialize(1024) DSA 1024
    }
    void either(boolean b) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA"); // KeyPairGenerator.getInstance("RSA") RSA
        g.initialize(b ? 1536 : 4096);                            // KeyPairGenerator.initialize(1536) RSA 1536 | KeyPairGenerator.initialize(4096) RSA 4096
        Signature.getInstance(b ? "SHA1withDSA" : "SHA256withECDSA"); // Signature.getInstance("SHA1withDSA") DSA | Signature.getInstance("SHA256withECDSA") ECDSA
    }
    void changed(boolean b) throws Exception {
        String name = "DSA";
        if (b) name = "EC";
        KeyFactory.getInstance(name);                             // ?
    }
    void parameter(String name, int size) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance(name);  // ?
        g.initialize(size);                                       // -
        KeyFactory.getInstance(notConstant);                      // ?
    }
    void two() throws Exception {
        KeyPairGenerator a = KeyPairGenerator.getInstance("EC");  // KeyPairGenerator.getInstance("EC") EC_UNSPECIFIED
        KeyPairGenerator b = KeyPairGenerator.getInstance("DiffieHellman"); // KeyPairGenerator.getInstance("DiffieHellman") FFDH
        a.initialize(384);                                        // -
    }
    void curve() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC", provider); // KeyPairGenerator.getInstance("EC") EC_UNSPECIFIED
        g.initialize(new ECGenParameterSpec("secp384r1"));        // new ECGenParameterSpec("secp384r1") EC_UNSPECIFIED 384
        new ECGenParameterSpec("X25519");                         // new ECGenParameterSpec("X25519") EC_UNSPECIFIED
        new RSAKeyGenParameterSpec(8192, RSAKeyGenParameterSpec.F4); // new RSAKeyGenParameterSpec(8192) RSA 8192
        new RSAKeyGenParameterSpec(2047, BigInteger.valueOf(3));  // -
        new NamedParameterSpec("X25519");                         // new NamedParameterSpec("X25519") X25519
    }
    void others(boolean b) throws Exception {
        Cipher.getInstance("RSA/ECB/PKCS1Padding");               // Cipher.getInstance("RSA/ECB/PKCS1Padding") RSA
        Cipher.getInstance("AES/GCM/NoPadding");                  // -
        KeyAgreement.getInstance("ECDH");                         // KeyAgreement.getInstance("ECDH") ECDH
        KeyAgreement.getInstance("X25519");                       // KeyAgreement.getInstance("X25519") X25519
        Signature.getInstance("Ed25519");                         // Signature.getInstance("Ed25519") ED25519
        Signature.getInstance("SHA256withRSAandMGF1");            // Signature.getInstance("SHA256withRSAandMGF1") RSA
        Signature.getInstance("sha512WITHecdsaINP1363format");    // Signature.getInstance("sha512WITHecdsaINP1363format") ECDSA
        AlgorithmParameters.getInstance("EC");                    // AlgorithmParameters.getInstance("EC") EC_UNSPECIFIED
        AlgorithmParameterGenerator.getInstance("DH", b ? provider : null); // ?
        MessageDigest.getInstance("SHA-256");                     // -
        KeyPairGenerator.getInstance("ML-KEM-768");               // -
        KEM.getInstance("DHKEM");                                 // KEM.getInstance("DHKEM") EC_UNSPECIFIED
        Signature.getInstance("RSASSA-PSS", new P());             // Signature.getInstance("RSASSA-PSS") RSA
        Signature.getInstance("SHA256withRSA", make());           // Signature.getInstance("SHA256withRSA") RSA
    }
    int switches(int k) throws Exception { // tables of jumps in front of the calls
        switch (k) { case 1: k = 5; break; case 2: k = 7; break; case 3: k = 9; break; default: k = 0; }
        switch (k) { case 5: k = 1; break; case 50000: k = 2; break; case -70000: k = 3; break; }
        for (int i = 0; i < 100000; i++) k += i;
        KeyFactory.getInstance("RSA");                            // KeyFactory.getInstance("RSA") RSA
        return k;
    }
    void rsa1024() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA"); // KeyPairGenerator.getInstance("RSA") RSA
        g.initialize(1024);                                       // KeyPairGenerator.initialize(1024) RSA 1024
        g.initialize(64);                                         // -
        new RSAKeyGenParameterSpec(256, RSAKeyGenParameterSpec.F4); // -
    }
    void arithmetic(int more) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA"); // KeyPairGenerator.getInstance("RSA") RSA
        int a = 1024 + more;
        g.initialize(a);                                          // -
        int b = 1024;
        b++;
        g.initialize(b);                                          // -
        int c = 1024;
        c += 1000;
        g.initialize(c);                                          // -
    }
    void reassigned(boolean b, String name) throws Exception {
        if (b) name = "DSA";
        KeyFactory.getInstance(name);                             // ?
    }
    static void wide(boolean b, double d, String name) throws Exception {
        if (b) name = "DSA";
        KeyFactory.getInstance(name);                             // ?
    }
    void eitherWithProvider(boolean b) throws Exception {
        Signature.getInstance(b ? "SHA1withDSA" : "SHA256withECDSA", provider); // Signature.getInstance("SHA1withDSA") DSA | Signature.getInstance("SHA256withECDSA") ECDSA
        Cipher.getMaxAllowedKeyLength("RSA");                     // -
        Signature.getInstance("SHA 1withRSA");                    // -
        Signature.getInstance("A234567890123456789012345678901234567890123456789012345678901234567890withRSA"); // -
        "EdDSA".length();                                         // -
    }
    static Provider make() { return null; }
    static class P extends Provider { P() { super("p", "1", ""); } }
}
