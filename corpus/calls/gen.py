"""Programs with known crypto calls: each function is one call; the expected row is known from the source."""
import json
T=[]  # (function body, api, algorithm or None, bits or None)
A={'RSA':'RSA','RSA_SIGN':'RSA','DH':'FFDH','DSA':'DSA','ECDSA_P256':'ECDSA','ECDH_P384':'ECDH','ECDH':'ECDH','AES':'other','SHA256':'other'}
B={'ECDSA_P256':256,'ECDH_P384':384}
for s,a in A.items():
    T.append((f'BCRYPT_ALG_HANDLE h=0; int r=BCryptOpenAlgorithmProvider(&h,L"{s}",0,0); g_sink=(ULONG_PTR)h; return r;','BCryptOpenAlgorithmProvider',a,B.get(s)))
    T.append((f'NCRYPT_KEY_HANDLE k=0; int r=NCryptCreatePersistedKey(p,&k,L"{s}",L"name",0,0); g_sink=k; return r;','NCryptCreatePersistedKey',a,B.get(s)))
for b in (1024,2048,3072,4096):
    T.append((f'BCRYPT_KEY_HANDLE k=0; int r=BCryptGenerateKeyPair(BCRYPT_RSA_ALG_HANDLE,&k,{b},0); g_sink=(ULONG_PTR)k; return r;','BCryptGenerateKeyPair','RSA',b))
    T.append((f'BCRYPT_KEY_HANDLE k=0; int r=BCryptGenerateKeyPair((BCRYPT_ALG_HANDLE)p,&k,{b},0); g_sink=(ULONG_PTR)k; return r;','BCryptGenerateKeyPair',None,b))
    T.append((f'DWORD n={b}; return NCryptSetProperty(p,NCRYPT_LENGTH_PROPERTY,(PBYTE)&n,sizeof n,0);','NCryptSetProperty',None,b))
    T.append((f'HCRYPTKEY k=0; int r=CryptGenKey(p,CALG_RSA_KEYX,({b}u<<16)|CRYPT_EXPORTABLE,&k); g_sink=k; return r;','CryptGenKey','RSA',b))
T.append(('HCRYPTKEY k=0; int r=CryptGenKey(p,AT_SIGNATURE,0,&k); g_sink=k; return r;','CryptGenKey',None,None))
T.append(('HCRYPTKEY k=0; int r=CryptGenKey(p,CALG_AES_256,0,&k); g_sink=k; return r;','CryptGenKey','other',None))
T.append(('HCRYPTKEY k=0; int r=CryptGenKey(p,CALG_ECDSA,0,&k); g_sink=k; return r;','CryptGenKey','ECDSA',None))
T.append(('BCRYPT_KEY_HANDLE k=0; int r=BCryptImportKeyPair((BCRYPT_ALG_HANDLE)p,0,BCRYPT_RSAPRIVATE_BLOB,&k,g_buf,sizeof g_buf,0); g_sink=(ULONG_PTR)k; return r;','BCryptImportKeyPair','RSA',None))
T.append(('NCRYPT_KEY_HANDLE k=0; int r=NCryptImportKey(p,0,BCRYPT_DSA_PRIVATE_BLOB,0,&k,g_buf,sizeof g_buf,0); g_sink=k; return r;','NCryptImportKey','DSA',None))
# values the tracker must not name: chosen at run time, changed between, from the caller
T.append(('BCRYPT_ALG_HANDLE h=0; int r=BCryptOpenAlgorithmProvider(&h,p&1?L"RSA":L"ECDSA_P256",0,0); g_sink=(ULONG_PTR)h; return r;','BCryptOpenAlgorithmProvider',None,None))
T.append(('BCRYPT_ALG_HANDLE h=0; int r=BCryptOpenAlgorithmProvider(&h,(LPCWSTR)p,0,0); g_sink=(ULONG_PTR)h; return r;','BCryptOpenAlgorithmProvider',None,None))
T.append(('BCRYPT_KEY_HANDLE k=0; int r=BCryptGenerateKeyPair((BCRYPT_ALG_HANDLE)p,&k,p&2?2048:4096,0); g_sink=(ULONG_PTR)k; return r;','BCryptGenerateKeyPair',None,None))
T.append(('DWORD n=2048; change(&n); return NCryptSetProperty(p,NCRYPT_LENGTH_PROPERTY,(PBYTE)&n,sizeof n,0);','NCryptSetProperty',None,None))
T.append(('DWORD n=2048; g_ptr=&n; if(p&4) n=3072; return NCryptSetProperty(p,NCRYPT_LENGTH_PROPERTY,(PBYTE)&n,sizeof n,0);','NCryptSetProperty',None,None))
T.append(('DWORD n=8; return NCryptSetProperty(p,NCRYPT_EXPORT_POLICY_PROPERTY,(PBYTE)&n,sizeof n,0);','NCryptSetProperty','skip',None))
c='''#include <windows.h>
#include <bcrypt.h>
#include <ncrypt.h>
#include <wincrypt.h>
volatile ULONG_PTR g_sink; DWORD *volatile g_ptr; UCHAR g_buf[64];
__declspec(noinline) void change(DWORD *n) { if (g_sink) *n = (DWORD)g_sink; }
'''
for i,t in enumerate(T): c+=f'__declspec(noinline) int f{i:03d}(ULONG_PTR p) {{ {t[0]} }}\n'
c+='int main(void) { int r = 0; ULONG_PTR p = g_sink;\n'+''.join(f'  r += f{i:03d}(p);\n' for i in range(len(T)))+'  return r; }\n'
open('t.c','w').write(c); json.dump([t[1:] for t in T],open('t.json','w'))
