/* SPEC D53: crypto names that are not in the file as text. Each function hides one name in another way;
 * tools/check_strings.py lists what must and what must not be found. Built, never run. */
#include <windows.h>
#include <bcrypt.h>
volatile ULONG_PTR g_sink;
#define NI __declspec(noinline)
static NI void use(LPCWSTR s) { BCRYPT_ALG_HANDLE h = 0; g_sink = (ULONG_PTR)BCryptOpenAlgorithmProvider(&h, s, 0, 0) + (ULONG_PTR)h; }
static NI void usea(LPCSTR s) { g_sink = (ULONG_PTR)GetProcAddress((HMODULE)g_sink, s); }

/* 1: decoder function, single key byte, output on the stack: "ECDH_P256" */
#define X(c) ((c) ^ 0x5A)
static const WCHAR e1[] = {X('E'), X('C'), X('D'), X('H'), X('_'), X('P'), X('2'), X('5'), X('6'), X(0)};
static NI void dec1(WCHAR *o, const WCHAR *p, int n) { for (int i = 0; i < n; i++) o[i] = p[i] ^ 0x5A; }
NI void f1(void) { WCHAR b[16]; dec1(b, e1, 10); use(b); }

/* 2: characters stored one by one: "ECDSA_P384" */
NI void f2(void) { volatile WCHAR b[12]; b[0] = 'E'; b[1] = 'C'; b[2] = 'D'; b[3] = 'S'; b[4] = 'A'; b[5] = '_'; b[6] = 'P'; b[7] = '3'; b[8] = '8'; b[9] = '4'; b[10] = 0; use((LPCWSTR)b); }

/* 3: decrypted in place in a global, key from a table: "RSAPRIVATEBLOB" */
static const BYTE k3[] = {0x13, 0x37, 0xC0, 0xDE};
#define K(i, c) (WCHAR)((c) ^ (((i)&3) == 0 ? 0x13 : ((i)&3) == 1 ? 0x37 : ((i)&3) == 2 ? 0xC0 : 0xDE))
static WCHAR e3[] = {K(0, 'R'), K(1, 'S'), K(2, 'A'), K(3, 'P'), K(4, 'R'), K(5, 'I'), K(6, 'V'), K(7, 'A'), K(8, 'T'), K(9, 'E'), K(10, 'B'), K(11, 'L'), K(12, 'O'), K(13, 'B'), K(14, 0)};
NI void f3(void) { for (int i = 0; i < 15; i++) e3[i] ^= k3[i & 3]; use(e3); }

/* 4: subtract a running key, heap buffer: "DSAPUBLICBLOB" */
#define A(i, c) (WCHAR)((c) + 7 * (i) + 3)
static const WCHAR e4[] = {A(0, 'D'), A(1, 'S'), A(2, 'A'), A(3, 'P'), A(4, 'U'), A(5, 'B'), A(6, 'L'), A(7, 'I'), A(8, 'C'), A(9, 'B'), A(10, 'L'), A(11, 'O'), A(12, 'B'), A(13, 0)};
NI void f4(void) { WCHAR *b = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, 64); if (!b) return; for (int i = 0; i < 14; i++) b[i] = (WCHAR)(e4[i] - 7 * i - 3); use(b); HeapFree(GetProcessHeap(), 0, b); }

/* 5: ANSI function name with rotated bits: "EVP_PKEY_CTX_set_rsa_keygen_bits" */
#define R(c) (BYTE)(((c) << 3 | (c) >> 5) & 0xFF)
static const BYTE e5[] = {R('E'), R('V'), R('P'), R('_'), R('P'), R('K'), R('E'), R('Y'), R('_'), R('C'), R('T'), R('X'), R('_'), R('s'), R('e'), R('t'), R('_'), R('r'), R('s'), R('a'), R('_'), R('k'), R('e'), R('y'), R('g'), R('e'), R('n'), R('_'), R('b'), R('i'), R('t'), R('s'), 0};
NI void f5(void) { char b[40]; for (int i = 0; i < 33; i++) b[i] = (char)(e5[i] >> 3 | e5[i] << 5); usea(b); }

/* 6: control, another text hidden the same way: "HELLO_WORLD" */
static const WCHAR e6[] = {X('H'), X('E'), X('L'), X('L'), X('O'), X('_'), X('W'), X('O'), X('R'), X('L'), X('D'), X(0)};
NI void f6(void) { WCHAR b[16]; dec1(b, e6, 12); use(b); }

/* 7: control, a longer word that holds a name: "MYECDH_P521X" */
static const WCHAR e7[] = {X('M'), X('Y'), X('E'), X('C'), X('D'), X('H'), X('_'), X('P'), X('5'), X('2'), X('1'), X('X'), X(0)};
NI void f7(void) { WCHAR b[16]; dec1(b, e7, 13); use(b); }

/* 8: control, the key is known only at run time: "DHPUBLICBLOB" */
static const WCHAR e8[] = {X('D'), X('H'), X('P'), X('U'), X('B'), X('L'), X('I'), X('C'), X('B'), X('L'), X('O'), X('B'), X(0)};
NI void f8(WCHAR k) { WCHAR b[16]; for (int i = 0; i < 13; i++) b[i] = e8[i] ^ k; use(b); }

int main(int argc, char **argv) { (void)argv; f1(); f2(); f3(); f4(); f5(); f6(); f7(); f8((WCHAR)argc); return 0; }
