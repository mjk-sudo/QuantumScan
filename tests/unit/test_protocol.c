/* SPEC D76: protocols, cipher suites and key exchange methods in a program */
#include <stdio.h>
#include <string.h>

#include "guardpage.h"
#include "qs/protocol.h"
#include "qs/report.h"
#include "qs/report_check.h"
#include "qs_test.h"

static qs_protocols r;
static char out[6000];
static const char *json(void) { /* what the report says */
    qs_json j;
    qs_json_init(&j, 0, 0);
    qs_pr_write(&j, &r);
    out[0] = 0;
    if (qs_json_finish(&j) == QS_RC_OK && j.len < sizeof out) memcpy(out, j.buf, j.len), out[j.len] = 0;
    qs_json_free(&j);
    return out;
}
static const char *scan(const void *p, uint64_t n) { /* the bytes end at an unreadable page */
    qs_gp_region g;
    memset(&r, 0, sizeof r);
    if (qs_gp_alloc((size_t)n, &g) != 0) return "?";
    uint8_t *q = qs_gp_trailing(&g, (size_t)n);
    memcpy(q, p, (size_t)n);
    int ok = qs_pr_scan((qs_buf){q, n}, 1, 0, &r) == QS_RC_OK;
    qs_gp_free(&g);
    return ok ? json() : "?";
}
#define BYTES(s) scan(s, sizeof s - 1)
#define EMPTY "{\"items\":[],\"tls_cipher_suites\":[],\"ssh_key_exchange\":[]}"
static void call(const char *s, qs_pr_basis b) { qs_pr_name(&r, b, (const uint8_t *)s, strlen(s)); }

static void names(void) {
    memset(&r, 0, sizeof r);
    QS_CHECK(!qs_pr_any(&r) && strcmp(json(), EMPTY) == 0);
    call("SSL_connect", QS_PR_CALLS), call("SSL_connecT", QS_PR_CALLS), call("SSL_connect2", QS_PR_CALLS), call("SSL_CTX_new", QS_PR_NAME);
    QS_CHECK(strcmp(json(), "{\"items\":[{\"protocol\":\"TLS\",\"basis\":\"CALLS\",\"through\":\"OpenSSL\",\"update\":\"LIBRARY\",\"names\":[\"SSL_connect\"]}],\"tls_cipher_suites\":[],\"ssh_key_exchange\":[]}") == 0);
    memset(&r, 0, sizeof r);
    call("SSL_accept", QS_PR_CONTAINS), call("WinHttpSendRequest", QS_PR_NAME), call("System.Net.Security.SslStream", QS_PR_CALLS);
    const char *j = json();
    QS_CHECK(strstr(j, "\"through\":\"OpenSSL\",\"update\":\"THIS_FILE\"") && strstr(j, "\"basis\":\"CONTAINS\"") && strstr(j, "\"update\":\"RUNTIME\""));
    QS_CHECK(strstr(j, "\"basis\":\"NAME\",\"through\":\"Windows (WinHTTP)\",\"update\":\"OPERATING_SYSTEM\",\"https_only\":true,\"names\":[\"WinHttpSendRequest\"]") != NULL);
    /* SSPI alone is Kerberos as well */
    memset(&r, 0, sizeof r);
    call("AcquireCredentialsHandleW", QS_PR_CALLS);
    QS_CHECK(!qs_pr_any(&r));
    /* what is in the file counts before what it calls */
    call("SSL_accept", QS_PR_CALLS), call("SSL_connect", QS_PR_CONTAINS);
    QS_CHECK(strstr(json(), "\"basis\":\"CONTAINS\"") && strstr(out, "[\"SSL_connect\"]"));
    static const char u[] = "..M\0i\0c\0r\0o\0s\0o\0f\0t\0 \0U\0n\0i\0f\0i\0e\0d\0 \0S\0e\0c\0u\0r\0i\0t\0y\0 \0P\0r\0o\0t\0o\0c\0o\0l\0 \0P\0r\0o\0v\0i\0d\0e\0r\0";
    QS_CHECK(strcmp(scan(u, sizeof u - 1), EMPTY) == 0);
    call("AcquireCredentialsHandleW", QS_PR_CALLS);
    QS_CHECK(strstr(json(), "Schannel") != NULL);
    QS_CHECK(strcmp(BYTES("Microsoft Unified Security Protocol Provider"), EMPTY) == 0);
    call("InitSecurityInterfaceA", QS_PR_CALLS);
    QS_CHECK(strstr(json(), "Schannel") != NULL);
    /* Go */
    memset(&r, 0, sizeof r);
    qs_pr_go(&r, "crypto/tlsx.A"), qs_pr_go(&r, "crypto/tls"), qs_pr_go(&r, "golang.org/x/crypto/sshx.A");
    QS_CHECK(!qs_pr_any(&r));
    qs_pr_go(&r, "crypto/tls.(*Conn).clientHandshake"), qs_pr_go(&r, "golang.org/x/crypto/ssh.Dial");
    QS_CHECK(strstr(json(), "\"through\":\"Go (crypto/tls)\",\"update\":\"THIS_FILE\"") && strstr(out, "\"protocol\":\"SSH\""));
    /* every item can be reached and names itself */
    for (uint32_t i = 0; i < qs_pr_n_items(); i++) QS_CHECK(qs_pr_item_at(i)->protocol && (qs_pr_item_at(i)->through == NULL) == (i >= 24));
    QS_CHECK(!qs_pr_item_at(qs_pr_n_items()));
}

static void texts(void) {
    QS_CHECK(strcmp(BYTES("master secret\0key expansion\0client finished"), EMPTY) == 0);
    QS_CHECK(strcmp(BYTES("xmaster secretkey expansion client finished server finished"), "{\"items\":[{\"protocol\":\"TLS\",\"version\":\"1.0-1.2\",\"basis\":\"CODE\",\"update\":\"THIS_FILE\",\"first_file_offset\":1}],\"tls_cipher_suites\":[],\"ssh_key_exchange\":[]}") == 0);
    QS_CHECK(strcmp(BYTES("c hs traffics hs traffic"), EMPTY) == 0 && strcmp(BYTES("ap traffic"), EMPTY) == 0 && strstr(BYTES("hs trafficxap traffic"), "\"version\":\"1.3\"") != NULL);
    /* OpenSSH writes the version with a format; the two services and a method show it */
    QS_CHECK(strstr(BYTES("ssh-userauth ssh-connection curve25519-sha256,"), "\"SSH\",\"version\":\"2.0\",\"basis\":\"CODE\",\"update\":\"THIS_FILE\",\"first_file_offset\":0") && !strstr(BYTES("ssh-userauth curve25519-sha256,"), "\"SSH\""));
    QS_CHECK(strcmp(BYTES("SSH-2.0-"), EMPTY) == 0 && strcmp(BYTES("ssh-userauth ssh-connection"), EMPTY) == 0 && strstr(BYTES("SSH-2.0-x ssh-userauth"), "\"SSH\"") && strstr(BYTES("ssh-connection SSH-2.0-"), "\"SSH\""));
    QS_CHECK(strstr(BYTES("Key Pad for IKEv2"), "\"IKE\"") && strcmp(BYTES("Key Pad for IKEv"), EMPTY) == 0 && strstr(BYTES("EXTRACTOR-dtls_srtp"), "DTLS-SRTP"));
    QS_CHECK(strstr(BYTES("Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"), "WireGuard") && strcmp(BYTES("quic key quic iv"), EMPTY) == 0 && strstr(BYTES("quic key quic iv quic hp"), "\"QUIC\""));
    static const uint8_t salt[] = {1, 0x38, 0x76, 0x2C, 0xF7, 0xF5, 0x59, 0x34, 0xB3, 0x4D, 0x17, 0x9A, 0xE6, 0xA4, 0xC8, 0x0C, 0xAD, 0xCC, 0xBB, 0x7F, 0x0A}; /* RFC 9001 5.2 */
    QS_CHECK(strstr(scan(salt, sizeof salt), "\"QUIC\",\"version\":\"1\",\"basis\":\"CODE\",\"update\":\"THIS_FILE\",\"first_file_offset\":1") != NULL && strcmp(scan(salt, sizeof salt - 1), EMPTY) == 0);
    /* a function name is a text of its own */
    QS_CHECK(strstr(BYTES("\0SSL_connect\0"), "\"basis\":\"NAME\"") && strcmp(BYTES("\0SSL_connect"), EMPTY) == 0 && strcmp(BYTES("aSSL_connect\0"), EMPTY) == 0 && strcmp(BYTES("\0SSL_connects\0"), EMPTY) == 0);
    /* the part to skip */
    static const char two[] = "Key Pad for IKEv2....Key Pad for IKEv2";
    memset(&r, 0, sizeof r);
    QS_CHECK(qs_pr_scan((qs_buf){(const uint8_t *)two, sizeof two - 1}, 0, 5, &r) == QS_RC_OK && strstr(json(), "\"first_file_offset\":21"));
    memset(&r, 0, sizeof r);
    QS_CHECK(qs_pr_scan((qs_buf){(const uint8_t *)two, sizeof two - 1}, 0, 22, &r) == QS_RC_OK && !qs_pr_any(&r));
    QS_CHECK(qs_pr_scan((qs_buf){NULL, 0}, 0, 0, &r) == QS_RC_OK && qs_pr_scan((qs_buf){NULL, 3}, 0, 0, &r) == QS_RC_BAD_ARG);
}

#define SUITES(l) "{\"items\":[],\"tls_cipher_suites\":[" l "],\"ssh_key_exchange\":[]}"
#define KEX(l) "{\"items\":[],\"tls_cipher_suites\":[],\"ssh_key_exchange\":[" l "]}"
static void suites(void) {
    QS_CHECK(strcmp(BYTES("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"), SUITES("\"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256\"")) == 0);
    QS_CHECK(strcmp(BYTES("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA25"), EMPTY) == 0 && strcmp(BYTES("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA2567"), EMPTY) == 0 && strcmp(BYTES("TLS_RSA_WITH_AES_128_CBC_SHA_x"), EMPTY) == 0);
    /* Go: one behind the other */
    QS_CHECK(strcmp(BYTES("TLS_RSA_WITH_AES_128_CBC_SHATLS_RSA_WITH_AES_128_CBC_SHA256TLS_AES_128_GCM_SHA256"), SUITES("\"TLS_RSA_WITH_AES_128_CBC_SHA\",\"TLS_RSA_WITH_AES_128_CBC_SHA256\",\"TLS_AES_128_GCM_SHA256\"")) == 0);
    /* OpenSSL's names, the same suites; not in the middle of a longer name */
    QS_CHECK(strcmp(BYTES("HIGH:!aNULL:ECDHE-RSA-AES128-GCM-SHA256:AES128-SHA:+DES-CBC3-SHA"), SUITES("\"TLS_RSA_WITH_3DES_EDE_CBC_SHA\",\"TLS_RSA_WITH_AES_128_CBC_SHA\",\"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256\"")) == 0);
    QS_CHECK(strcmp(BYTES("XDHE-RSA-AES128-SHA"), EMPTY) == 0 && strcmp(BYTES("DHE-RSA-AES128-SHA"), SUITES("\"TLS_DHE_RSA_WITH_AES_128_CBC_SHA\"")) == 0 && strcmp(BYTES("AES128-SHA2"), EMPTY) == 0);
    static const char u[] = "T\0L\0S\0_\0R\0S\0A\0_\0W\0I\0T\0H\0_\0A\0E\0S\0" "1\0" "2\0" "8\0_\0C\0B\0C\0_\0S\0H\0A\0"; /* TLS_RSA_WITH_AES128: no such name */
    QS_CHECK(strcmp(scan(u, sizeof u - 1), EMPTY) == 0);
    static const char w[] = "T\0L\0S\0_\0A\0E\0S\0_\0" "2\0" "5\0" "6\0_\0G\0C\0M\0_\0S\0H\0A\0" "3\0" "8\0" "4\0";
    QS_CHECK(strcmp(scan(w, sizeof w - 1), SUITES("\"TLS_AES_256_GCM_SHA384\"")) == 0);
    QS_CHECK(strcmp(BYTES("curve25519-sha256@libssh.org,ecdh-sha2-nistp256,mlkem768x25519-sha256"), KEX("\"curve25519-sha256\",\"ecdh-sha2-nistp256\",\"mlkem768x25519-sha256\"")) == 0);
    QS_CHECK(strcmp(BYTES("callecdh-sha2-nistp256ecdh-sha2-nistp384kex rsa2048-sha256"), KEX("\"ecdh-sha2-nistp256\",\"ecdh-sha2-nistp384\",\"rsa2048-sha256\"")) == 0); /* Go */
    QS_CHECK(strcmp(BYTES("gss-curve25519-sha256-x, curve25519-sha2567 xrsa2048-sha256 rsa2048-sha256x ecmqv-sha2-1 curve25519-sha25"), EMPTY) == 0);
    static const char k16[] = "S\0S\0H\0-\0" "2\0.\0" "0\0-\0R\0,\0s\0s\0h\0-\0u\0s\0e\0r\0a\0u\0t\0h\0,\0e\0c\0d\0h\0-\0s\0h\0a\0" "2\0-\0n\0i\0s\0t\0p\0" "2\0" "5\0" "6\0"; /* .NET */
    QS_CHECK(strstr(scan(k16, sizeof k16 - 1), "\"SSH\"") && strstr(out, "\"ssh_key_exchange\":[\"ecdh-sha2-nistp256\"]"));
    QS_CHECK(strstr(scan(k16, sizeof k16 - 2), "\"ssh_key_exchange\":[]") != NULL); /* half a character is missing */
    uint16_t code, last = 0;
    const char *kx, *n;
    int pq;
    for (uint32_t i = 0; (n = qs_pr_suite(i, &code, &kx)) != NULL; i++) {
        QS_CHECK((i == 0 || code > last) && kx && strncmp(n, "TLS_", 4) == 0);
        if (strcmp(n, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256") == 0) QS_CHECK(code == 0xC02F && strcmp(kx, "ECDHE") == 0); /* RFC 5289 3.2 */
        if (strcmp(n, "TLS_RSA_WITH_AES_128_CBC_SHA") == 0) QS_CHECK(code == 0x002F && strcmp(kx, "RSA") == 0);          /* RFC 5246 A.5 */
        if (strcmp(n, "TLS_ECDH_RSA_WITH_AES_128_CBC_SHA") == 0) QS_CHECK(strcmp(kx, "static DH") == 0);
        if (strcmp(n, "TLS_DH_anon_WITH_AES_128_CBC_SHA") == 0) QS_CHECK(strcmp(kx, "DHE") == 0);
        last = code;
    }
    QS_CHECK(qs_pr_n_suites() > 340);
    for (uint32_t i = 0; (n = qs_pr_kex(i, &pq)) != NULL; i++) QS_CHECK(pq == (strncmp(n, "mlkem", 5) == 0 || strncmp(n, "sntrup", 6) == 0));
}

static const char *check(const char *p) {
    static char s[4000];
    qs_report_view v;
    snprintf(s, sizeof s, "{\"schema\":\"%s\",\"canonical\":{\"result\":\"COMPLETE\",\"coverage\":[],\"evidence\":[],\"findings\":[],\"protocols\":%s,\"summary\":{\"exit_class\":0}}}", QS_REPORT_SCHEMA, p);
    const char *why = NULL;
    if (qs_report_check(s, strlen(s), &v, &why) == 0) { qs_report_view_free(&v); return ""; }
    return why ? why : "?";
}
#define P(items, ts, kx) "{\"items\":[" items "],\"tls_cipher_suites\":[" ts "],\"ssh_key_exchange\":[" kx "]}"
#define A1 "{\"protocol\":\"TLS\",\"basis\":\"CALLS\",\"through\":\"OpenSSL\",\"update\":\"LIBRARY\",\"names\":[\"SSL_connect\"]}"
#define A2 "{\"protocol\":\"TLS\",\"version\":\"1.3\",\"basis\":\"CODE\",\"update\":\"THIS_FILE\",\"first_file_offset\":7}"
static void report_check(void) {
    static const char all[] = "\0WinHttpSendRequest\0gnutls_handshake\0ssh_userauth_password\0 TLS_AES_128_GCM_SHA256 ECDHE-RSA-AES128-SHA curve25519-sha256, SSH-2.0- ssh-connection c hs traffic s hs traffic c ap traffic s ap traffic";
    const char *w = check(scan(all, sizeof all - 1));
    if (w[0]) printf("  '%s' %s\n", w, out);
    QS_CHECK(!w[0] && !check(P("", "", ""))[0] && !check(P(A1 "," A2, "\"TLS_AES_128_GCM_SHA256\"", "\"curve448-sha512\""))[0]);
    static const char *const bad[] = {
        "[]", "{\"items\":[],\"tls_cipher_suites\":[]}", P(A2 "," A1, "", ""), P(A1 "," A1, "", ""),
        P("{\"protocol\":\"TLS\",\"basis\":\"CALLS\",\"through\":\"OpenSSL\",\"update\":\"THIS_FILE\",\"names\":[\"SSL_connect\"]}", "", ""),
        P("{\"protocol\":\"TLS\",\"basis\":\"CONTAINS\",\"through\":\"OpenSSL\",\"update\":\"LIBRARY\",\"names\":[\"SSL_connect\"]}", "", ""),
        P("{\"protocol\":\"SSH\",\"basis\":\"CALLS\",\"through\":\"OpenSSL\",\"update\":\"LIBRARY\",\"names\":[\"SSL_connect\"]}", "", ""),
        P("{\"protocol\":\"TLS\",\"basis\":\"CALLS\",\"through\":\"OpenSSL\",\"update\":\"LIBRARY\",\"names\":[\"ssh_connect\"]}", "", ""),
        P("{\"protocol\":\"TLS\",\"basis\":\"CALLS\",\"through\":\"OpenSSL\",\"update\":\"LIBRARY\",\"names\":[]}", "", ""),
        P("{\"protocol\":\"TLS\",\"basis\":\"CALLS\",\"through\":\"OpenSSL\",\"update\":\"LIBRARY\",\"names\":[\"SSL_connect\",\"SSL_connect\"]}", "", ""),
        P("{\"protocol\":\"TLS\",\"basis\":\"CODE\",\"through\":\"OpenSSL\",\"update\":\"LIBRARY\",\"first_file_offset\":1}", "", ""),
        P("{\"protocol\":\"TLS\",\"basis\":\"CALLS\",\"through\":\"Windows (WinHTTP)\",\"update\":\"OPERATING_SYSTEM\",\"names\":[\"WinHttpSendRequest\"]}", "", ""),
        P("{\"protocol\":\"TLS\",\"basis\":\"CALLS\",\"through\":\"OpenSSL\",\"update\":\"LIBRARY\",\"names\":[\"SSL_connect\"],\"x\":1}", "", ""),
        P("{\"protocol\":\"TLS\",\"version\":\"1.4\",\"basis\":\"CODE\",\"update\":\"THIS_FILE\",\"first_file_offset\":7}", "", ""),
        P("{\"protocol\":\"TLS\",\"version\":\"1.3\",\"basis\":\"CODE\",\"update\":\"THIS_FILE\",\"names\":[\"SSL_connect\"]}", "", ""),
        P("", "\"TLS_NO_SUCH_SUITE\"", ""), P("", "\"TLS_AES_256_GCM_SHA384\",\"TLS_AES_128_GCM_SHA256\"", ""), P("", "\"TLS_AES_128_GCM_SHA256\",\"TLS_AES_128_GCM_SHA256\"", ""), P("", "", "\"rsa\""), P("", "7", "")};
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        w = check(bad[i]);
        if (strncmp(w, "protocols", 9) != 0) printf("  case %zu: '%s'\n", i, w);
        QS_CHECK(strncmp(w, "protocols", 9) == 0);
    }
}
QS_TEST_MAIN(QS_T(names), QS_T(texts), QS_T(suites), QS_T(report_check))
