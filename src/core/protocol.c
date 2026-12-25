/* Protocols in a program; contract: include/qs/protocol.h. */
#include "qs/protocol.h"

#include <string.h>

#include "protocol_tables.h"

#define SYS "OPERATING_SYSTEM"
#define LIB "LIBRARY"
#define RUN "RUNTIME"
enum { I_SCHANNEL = 0, I_WINHTTP, I_WININET, I_OPENSSL, I_OPENSSL_D, I_MBEDTLS, I_WOLFSSL, I_GNUTLS, I_NSS, I_CURL, I_NET_TLS, I_NET_HTTP, I_JAVA_TLS, I_JAVA_HTTP, I_GO_TLS,
       I_LIBSSH2, I_LIBSSH, I_SSHNET, I_JSCH, I_GO_SSH, I_MSQUIC, I_CHECK, I_MAC_TLS, I_MAC_CHECK, I_TLS12, I_TLS13, I_SRTP, I_SSH, I_IKE, I_QUIC, I_WIREGUARD };
static const qs_pr_item ITEMS[] = {
    {"TLS", NULL, "Windows (Schannel)", SYS, 0}, {"TLS", NULL, "Windows (WinHTTP)", SYS, 1}, {"TLS", NULL, "Windows (WinINet)", SYS, 1}, {"TLS", NULL, "OpenSSL", LIB, 0}, {"DTLS", NULL, "OpenSSL", LIB, 0},
    {"TLS", NULL, "Mbed TLS", LIB, 0}, {"TLS", NULL, "wolfSSL", LIB, 0}, {"TLS", NULL, "GnuTLS", LIB, 0}, {"TLS", NULL, "NSS", LIB, 0}, {"TLS", NULL, "libcurl", LIB, 1},
    {"TLS", NULL, ".NET (SslStream)", RUN, 0}, {"TLS", NULL, ".NET (HTTP client)", RUN, 1}, {"TLS", NULL, "Java (JSSE)", RUN, 0}, {"TLS", NULL, "Java (HTTP client)", RUN, 1}, {"TLS", NULL, "Go (crypto/tls)", NULL, 0},
    {"SSH", NULL, "libssh2", LIB, 0}, {"SSH", NULL, "libssh", LIB, 0}, {"SSH", NULL, "SSH.NET", LIB, 0}, {"SSH", NULL, "JSch", LIB, 0}, {"SSH", NULL, "Go (x/crypto/ssh)", NULL, 0},
    {"QUIC", NULL, "MsQuic", LIB, 0}, {"SIGNATURE_CHECK", NULL, "Windows (certificates and signed files)", SYS, 0}, {"TLS", NULL, "macOS (Secure Transport)", SYS, 0}, {"SIGNATURE_CHECK", NULL, "macOS (certificates)", SYS, 0},
    {"TLS", "1.0-1.2", NULL, NULL, 0}, {"TLS", "1.3", NULL, NULL, 0}, {"DTLS-SRTP", NULL, NULL, NULL, 0}, {"SSH", "2.0", NULL, NULL, 0}, {"IKE", "2", NULL, NULL, 0}, {"QUIC", "1", NULL, NULL, 0}, {"WireGuard", NULL, NULL, NULL, 0}};
#define N_ITEMS ((uint32_t)(sizeof ITEMS / sizeof *ITEMS))

#define UNISP "Microsoft Unified Security Protocol Provider"
static const struct { uint8_t item; const char *s; } NAMES[] = {
    /* SSPI serves Kerberos and NTLM too: these four count only together with the name of the TLS provider */
    {I_SCHANNEL, "AcquireCredentialsHandleA"}, {I_SCHANNEL, "AcquireCredentialsHandleW"}, {I_SCHANNEL, "InitSecurityInterfaceA"}, {I_SCHANNEL, "InitSecurityInterfaceW"},
    {I_WINHTTP, "WinHttpSendRequest"}, {I_WINHTTP, "WinHttpOpenRequest"},
    {I_WININET, "HttpSendRequestA"}, {I_WININET, "HttpSendRequestW"}, {I_WININET, "HttpSendRequestExA"}, {I_WININET, "HttpSendRequestExW"}, {I_WININET, "InternetOpenUrlA"}, {I_WININET, "InternetOpenUrlW"},
    {I_WININET, "URLDownloadToFileA"}, {I_WININET, "URLDownloadToFileW"}, {I_WININET, "URLDownloadToCacheFileA"}, {I_WININET, "URLDownloadToCacheFileW"},
    {I_OPENSSL, "SSL_connect"}, {I_OPENSSL, "SSL_accept"}, {I_OPENSSL, "SSL_do_handshake"}, {I_OPENSSL, "SSL_CTX_new"}, {I_OPENSSL, "SSL_CTX_new_ex"}, {I_OPENSSL, "TLS_method"}, {I_OPENSSL, "TLS_client_method"},
    {I_OPENSSL, "TLS_server_method"}, {I_OPENSSL_D, "DTLS_method"}, {I_OPENSSL_D, "DTLS_client_method"}, {I_OPENSSL_D, "DTLS_server_method"},
    {I_MBEDTLS, "mbedtls_ssl_handshake"}, {I_MBEDTLS, "mbedtls_ssl_setup"}, {I_WOLFSSL, "wolfSSL_connect"}, {I_WOLFSSL, "wolfSSL_accept"}, {I_WOLFSSL, "wolfSSL_CTX_new"},
    {I_GNUTLS, "gnutls_handshake"}, {I_NSS, "SSL_ImportFD"}, {I_NSS, "SSL_ForceHandshake"}, {I_CURL, "curl_easy_perform"}, {I_CURL, "curl_multi_perform"},
    {I_NET_TLS, "System.Net.Security.SslStream"}, {I_NET_HTTP, "System.Net.Http.HttpClient"}, {I_NET_HTTP, "System.Net.HttpWebRequest"}, {I_NET_HTTP, "System.Net.WebRequest"}, {I_NET_HTTP, "System.Net.WebClient"},
    {I_NET_HTTP, "System.Net.WebSockets.ClientWebSocket"},
    {I_JAVA_TLS, "javax/net/ssl/SSLContext"}, {I_JAVA_TLS, "javax/net/ssl/SSLSocketFactory"}, {I_JAVA_TLS, "javax/net/ssl/SSLSocket"}, {I_JAVA_TLS, "javax/net/ssl/SSLEngine"},
    {I_JAVA_TLS, "javax/net/ssl/SSLServerSocketFactory"}, {I_JAVA_TLS, "javax/net/ssl/HttpsURLConnection"}, {I_JAVA_HTTP, "java/net/HttpURLConnection"}, {I_JAVA_HTTP, "java/net/URLConnection"}, {I_JAVA_HTTP, "java/net/http/HttpClient"},
    {I_GO_TLS, "crypto/tls"}, {I_GO_SSH, "golang.org/x/crypto/ssh"},
    {I_LIBSSH2, "libssh2_session_handshake"}, {I_LIBSSH2, "libssh2_session_startup"}, 
    /* not ssh_connect: OpenSSH has a function of that name too */
    {I_LIBSSH, "ssh_userauth_publickey_auto"}, {I_LIBSSH, "ssh_userauth_password"}, {I_LIBSSH, "ssh_session_is_known_server"}, {I_LIBSSH, "ssh_get_server_publickey"}, {I_LIBSSH, "ssh_channel_open_session"},
    {I_LIBSSH, "ssh_handle_key_exchange"}, {I_LIBSSH, "ssh_bind_accept"},
    {I_SSHNET, "Renci.SshNet.SshClient"}, {I_SSHNET, "Renci.SshNet.SftpClient"}, {I_SSHNET, "Renci.SshNet.ScpClient"}, {I_JSCH, "com/jcraft/jsch/JSch"},
    {I_MSQUIC, "MsQuicOpenVersion"},
    {I_CHECK, "WinVerifyTrust"}, {I_CHECK, "WinVerifyTrustEx"}, {I_CHECK, "CertVerifyCertificateChainPolicy"}, {I_CHECK, "CertGetCertificateChain"}, {I_CHECK, "CryptVerifyCertificateSignature"},
    {I_CHECK, "CryptVerifyCertificateSignatureEx"}, {I_CHECK, "CryptVerifyMessageSignature"}, {I_CHECK, "CryptVerifyDetachedMessageSignature"},
    {I_MAC_TLS, "SSLCreateContext"}, {I_MAC_TLS, "SSLHandshake"}, {I_MAC_TLS, "SSLSetConnection"},
    {I_MAC_CHECK, "SecTrustEvaluate"}, {I_MAC_CHECK, "SecTrustEvaluateWithError"}, {I_MAC_CHECK, "SecTrustEvaluateAsync"}, {I_MAC_CHECK, "SecTrustEvaluateAsyncWithError"}};
#define N_NAMES ((uint32_t)(sizeof NAMES / sizeof *NAMES))

/* Texts, and which of them make an item: all of those in need. None is short enough to stand in a file by chance four at a time. */
enum { T_CF = 0, T_SF, T_MS, T_KE, T_HS, T_AP, T_SRTP, T_SSH, T_AUTH, T_CONN, T_IKE, T_QSALT, T_QKEY, T_QIV, T_QHP, T_WG, T_UNISP };
static const struct { uint8_t n; const char *s; } TEXTS[] = {
    {15, "client finished"}, {15, "server finished"}, {13, "master secret"}, {13, "key expansion"},
    {10, "hs traffic"}, {10, "ap traffic"}, /* RFC 8446: "c hs traffic" and "s hs traffic"; NSS puts the first letter in front when it runs */
    {19, "EXTRACTOR-dtls_srtp"}, {8, "SSH-2.0-"}, {12, "ssh-userauth"}, {14, "ssh-connection"}, {17, "Key Pad for IKEv2"},
    {20, "\x38\x76\x2C\xF7\xF5\x59\x34\xB3\x4D\x17\x9A\xE6\xA4\xC8\x0C\xAD\xCC\xBB\x7F\x0A"}, {8, "quic key"}, {7, "quic iv"}, {7, "quic hp"}, {37, "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"}, {44, UNISP}};
#define N_TEXTS ((uint32_t)(sizeof TEXTS / sizeof *TEXTS))
#define B(t) (1u << (t))
static const struct { uint8_t item; uint32_t need; uint8_t kex; } MADE[] = { /* kex: and the name of a key exchange method of SSH */
    {I_TLS12, B(T_CF) | B(T_SF) | B(T_MS) | B(T_KE), 0}, {I_TLS13, B(T_HS) | B(T_AP), 0}, {I_SRTP, B(T_SRTP), 0}, {I_SSH, B(T_SSH) | B(T_AUTH), 0}, {I_SSH, B(T_SSH) | B(T_CONN), 0},
    {I_SSH, B(T_AUTH) | B(T_CONN), 1}, {I_IKE, B(T_IKE), 0},
    {I_QUIC, B(T_QSALT), 0}, {I_QUIC, B(T_QKEY) | B(T_QIV) | B(T_QHP), 0}, {I_WIREGUARD, B(T_WG), 0}};
#define N_MADE ((uint32_t)(sizeof MADE / sizeof *MADE))

#define N_SUITES ((uint32_t)(sizeof SUITES / sizeof *SUITES))
#define N_KEX ((uint32_t)(sizeof SSH_KEX / sizeof *SSH_KEX))
typedef char fits[N_ITEMS <= QS_PR_ITEMS && N_NAMES <= QS_PR_NAMES && N_TEXTS <= 32 && N_SUITES <= QS_PR_SUITES && N_KEX <= QS_PR_KEX ? 1 : -1];

uint32_t qs_pr_n_items(void) { return N_ITEMS; }
const qs_pr_item *qs_pr_item_at(uint32_t i) { return i < N_ITEMS ? &ITEMS[i] : NULL; }
const char *qs_pr_basis_name(uint32_t b) {
    static const char *const N[] = {NULL, "CALLS", "CONTAINS", "NAME", "CODE"};
    return b < 5 ? N[b] : NULL;
}
uint32_t qs_pr_n_suites(void) { return N_SUITES; }
const char *qs_pr_suite(uint32_t i, uint16_t *code, const char **kx) {
    static const char *const K[] = {"none", "ECDHE", "DHE", "static DH", "RSA", "SRP", "shared key", "GOST or other", "agreed separately (TLS 1.3)"};
    if (i >= N_SUITES) return NULL;
    if (code) *code = SUITES[i].code;
    if (kx) *kx = K[SUITES[i].kx];
    return SUITES[i].name;
}
uint32_t qs_pr_n_kex(void) { return N_KEX; }
const char *qs_pr_kex(uint32_t i, int *pq) {
    if (i >= N_KEX) return NULL;
    if (pq) *pq = SSH_KEX[i].post_quantum;
    return SSH_KEX[i].name;
}
int qs_pr_name_of(const char *s, uint32_t item) {
    for (uint32_t i = 0; i < N_NAMES; i++)
        if (NAMES[i].item == item && strcmp(NAMES[i].s, s) == 0) return 1;
    return 0;
}

void qs_pr_name(qs_protocols *r, qs_pr_basis basis, const uint8_t *s, uint64_t n) {
    if (n < 8 || n > 48) return;
    for (uint32_t i = 0; i < N_NAMES; i++)
        if (NAMES[i].s[0] == (char)s[0] && strlen(NAMES[i].s) == n && memcmp(NAMES[i].s, s, (size_t)n) == 0) r->name[i] |= (uint8_t)(1u << basis);
}
void qs_pr_go(qs_protocols *r, const char *name) {
    if (strncmp(name, "crypto/tls.", 11) == 0) qs_pr_name(r, QS_PR_CONTAINS, (const uint8_t *)name, 10);
    if (strncmp(name, "golang.org/x/crypto/ssh.", 24) == 0) qs_pr_name(r, QS_PR_CONTAINS, (const uint8_t *)name, 23);
}

static int made(const qs_protocols *r, uint32_t i) { /* row i of MADE holds */
    int kex = !MADE[i].kex;
    for (uint32_t k = 0; !kex && k < N_KEX; k++) kex = r->kex[k];
    return kex && (r->text & MADE[i].need) == MADE[i].need;
}
uint32_t qs_pr_state(const qs_protocols *r, uint32_t item) {
    uint32_t seen = 0;
    for (uint32_t i = 0; i < N_MADE; i++)
        if (MADE[i].item == item && made(r, i)) return QS_PR_CODE;
    for (uint32_t i = 0; i < N_NAMES; i++)
        if (NAMES[i].item == item) seen |= r->name[i];
    if (item == I_SCHANNEL && !(r->text & B(T_UNISP))) return 0;
    return seen >> QS_PR_CONTAINS & 1 ? QS_PR_CONTAINS : seen >> QS_PR_CALLS & 1 ? QS_PR_CALLS : seen >> QS_PR_NAME & 1 ? QS_PR_NAME : 0;
}
int qs_pr_any(const qs_protocols *r) {
    for (uint32_t i = 0; i < N_ITEMS; i++)
        if (qs_pr_state(r, i)) return 1;
    return 0;
}

static int word(uint8_t c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-'; }
/* the longest name of a suite at the beginning of s; its index + 1 */
static uint32_t suite_at(const uint8_t *s, uint64_t left, int iana) {
    uint32_t best = 0, len = 0;
    for (uint32_t k = 0; k < N_SUITES; k++) {
        const char *t = iana ? SUITES[k].name : SUITES[k].openssl;
        uint32_t m = t ? (uint32_t)strlen(t) : 0;
        if (m > len && m <= left && memcmp(s, t, m) == 0) best = k + 1, len = m;
    }
    if (!best) return 0;
    uint8_t c = len < left ? s[len] : 0;
    /* names stand one behind the other in Go programs, so another one may follow at once; anything else is a longer name */
    if (iana ? c == '_' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') : word(c)) return 0;
    return best;
}

/* what begins at s; before: the character in front of it, at: where it lies in the file */
static void look(const uint8_t *s, uint64_t left, uint8_t before, int wide, uint64_t at, qs_protocols *r) {
    for (uint32_t k = 0; k < N_TEXTS; k++)
        if ((uint8_t)TEXTS[k].s[0] == s[0] && !(r->text & B(k)) && left >= TEXTS[k].n && memcmp(s, TEXTS[k].s, TEXTS[k].n) == 0) r->text |= B(k), r->text_at[k] = at;
    if (s[0] == 'T' && left > 4 && memcmp(s, "TLS_", 4) == 0) {
        uint32_t x = suite_at(s, left, 1);
        if (x) r->suite[x - 1] = 1;
    } else if (s[0] >= 'A' && s[0] <= 'S' && !word(before)) { /* OpenSSL's names, not in the middle of a word */
        uint32_t x = suite_at(s, left, 0);
        if (x) r->suite[x - 1] = 1;
    } else if (s[0] >= 'c' && s[0] <= 's' && before != '-') {
        for (uint32_t k = 0; k < N_KEX; k++) {
            uint32_t n = (uint32_t)strlen(SSH_KEX[k].name);
            if (left < n || memcmp(s, SSH_KEX[k].name, n) != 0) continue;
            uint8_t after = left > n ? s[n] : 0;
            /* Go programs keep texts without anything between them, so letters may follow and stand in front of the long names */
            if (n < 16 ? word(before) || word(after) : after == '-' || (after >= '0' && after <= '9')) continue;
            r->kex[k] = 1;
        }
    }
    if (!before && !wide) /* a function name that is a text of its own */
        for (uint32_t k = 0; k < N_NAMES; k++) {
            uint32_t n = (uint32_t)strlen(NAMES[k].s);
            if (NAMES[k].s[0] == (char)s[0] && left > n && s[n] == 0 && memcmp(s, NAMES[k].s, n) == 0) r->name[k] |= 1u << QS_PR_NAME;
        }
}

qs_rc qs_pr_scan(qs_buf f, uint64_t skip_lo, uint64_t skip_hi, qs_protocols *r) {
    if (!r || (!f.ptr && f.len)) return QS_RC_BAD_ARG;
    static const char OSSL[][3] = {"EC", "DH", "ED", "AD", "AE", "PS", "RS", "SR", "CA", "DE", "RC", "SE", "EX", "NU"};
    uint8_t first[256] = {0}, second[256][32]; /* by the first character: is it one, and a bitmap of the second ones */
    memset(second, 0, sizeof second);
#define ADD(s) (first[(uint8_t)(s)[0]] = 1, second[(uint8_t)(s)[0]][(uint8_t)(s)[1] >> 3] |= (uint8_t)(1u << ((uint8_t)(s)[1] & 7)))
#define MAY(a, b) (second[a][(b) >> 3] >> ((b) & 7) & 1)
    for (uint32_t k = 0; k < N_TEXTS; k++) ADD(TEXTS[k].s);
    for (uint32_t k = 0; k < N_NAMES; k++) ADD(NAMES[k].s);
    for (uint32_t k = 0; k < N_KEX; k++) ADD(SSH_KEX[k].name);
    for (uint32_t k = 0; k < sizeof OSSL / sizeof *OSSL; k++) ADD(OSSL[k]);
    ADD("TL");
    for (uint64_t i = 0; i + 7 <= f.len; i++) { /* the shortest text has 7 bytes */
        const uint8_t *p = f.ptr + i;
        if (!first[p[0]]) continue;
        int wide = p[1] == 0;
        if (wide ? p[3] != 0 || !MAY(p[0], p[2]) : !MAY(p[0], p[1])) continue;
        if (i >= skip_lo && i < skip_hi) continue;
        if (!wide) {
            look(p, f.len - i, i ? p[-1] : 0, 0, i, r);
            continue;
        }
        uint8_t t[64]; /* UTF-16: Windows and .NET programs */
        uint32_t n = 0;
        while (n < sizeof t && i + 2ull * n + 2 <= f.len && p[2 * n] >= 32 && p[2 * n] < 127 && !p[2 * n + 1]) t[n] = p[2 * n], n++;
        look(t, n, i >= 2 && !p[-1] ? p[-2] : 0, 1, i, r);
    }
    return QS_RC_OK;
}

void qs_pr_write(qs_json *j, const qs_protocols *r) {
    qs_json_obj_begin(j);
    qs_json_key(j, "items");
    qs_json_arr_begin(j);
    for (uint32_t i = 0; i < N_ITEMS; i++) {
        uint32_t b = qs_pr_state(r, i);
        if (!b) continue;
        qs_json_obj_begin(j);
        qs_json_kstr(j, "protocol", ITEMS[i].protocol);
        if (ITEMS[i].version) qs_json_kstr(j, "version", ITEMS[i].version);
        qs_json_kstr(j, "basis", qs_pr_basis_name(b));
        if (ITEMS[i].through) qs_json_kstr(j, "through", ITEMS[i].through);
        qs_json_kstr(j, "update", b == QS_PR_CONTAINS || !ITEMS[i].update ? "THIS_FILE" : ITEMS[i].update);
        if (ITEMS[i].https_only) qs_json_kbool(j, "https_only", 1);
        if (b == QS_PR_CODE) {
            uint64_t at = UINT64_MAX;
            for (uint32_t k = 0; k < N_MADE; k++)
                for (uint32_t t = 0; t < N_TEXTS && MADE[k].item == i && made(r, k); t++)
                    if ((MADE[k].need >> t & 1) && r->text_at[t] < at) at = r->text_at[t];
            qs_json_ku64(j, "first_file_offset", at);
        } else {
            qs_json_key(j, "names");
            qs_json_arr_begin(j);
            for (uint32_t k = 0; k < N_NAMES; k++)
                if (NAMES[k].item == i && (r->name[k] >> b & 1)) qs_json_str(j, NAMES[k].s);
            qs_json_arr_end(j);
        }
        qs_json_obj_end(j);
    }
    qs_json_arr_end(j);
    qs_json_key(j, "tls_cipher_suites");
    qs_json_arr_begin(j);
    for (uint32_t i = 0; i < N_SUITES; i++)
        if (r->suite[i]) qs_json_str(j, SUITES[i].name);
    qs_json_arr_end(j);
    qs_json_key(j, "ssh_key_exchange");
    qs_json_arr_begin(j);
    for (uint32_t i = 0; i < N_KEX; i++)
        if (r->kex[i]) qs_json_str(j, SSH_KEX[i].name);
    qs_json_arr_end(j);
    qs_json_obj_end(j);
}
