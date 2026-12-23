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
__declspec(noinline) int w_open(LPCWSTR a) { BCRYPT_ALG_HANDLE h=0; int r=BCryptOpenAlgorithmProvider(&h,a,0,0); g_sink=(ULONG_PTR)h; return r; }
__declspec(noinline) int w_size(ULONG_PTR p, DWORD n) { BCRYPT_KEY_HANDLE k=0; int r=BCryptGenerateKeyPair((BCRYPT_ALG_HANDLE)p,&k,n,0); g_sink=(ULONG_PTR)k; return r; }
__declspec(noinline) int w_deep(ULONG_PTR p, LPCWSTR a) { NCRYPT_KEY_HANDLE k=0; int r=0; if (p&1) r=1; if (p) r+=NCryptCreatePersistedKey(p,&k,a,L"name",0,0); return r; }
__declspec(noinline) int w_mid(ULONG_PTR p, LPCWSTR a) { return w_deep(p+1,a)+1; }
'''
# wrappers: what their callers pass (SPEC D45); 'other' stands for an algorithm that is only counted
W={'w_open':['BCryptOpenAlgorithmProvider',[['RSA',None],['DSA',None]]],'w_size':['BCryptGenerateKeyPair',[[None,3072]]],'w_deep':['NCryptCreatePersistedKey',[['ECDSA',384],['RSA',None]]]}
U='w_open(L"RSA")+w_open(L"DSA")+w_open(L"AES")+w_size(p,3072)+w_mid(p,L"ECDSA_P384")+w_mid(p,L"RSA")'
for i,t in enumerate(T): c+=f'__declspec(noinline) int f{i:03d}(ULONG_PTR p) {{ {t[0]} }}\n'
c+='int main(void) { int r = 0; ULONG_PTR p = g_sink;\n'+''.join(f'  r += f{i:03d}(p);\n' for i in range(len(T)))+'  r += '+U+';\n  return r; }\n'
open('t.c','w').write(c); json.dump([t[1:] for t in T],open('t.json','w')); json.dump(W,open('w.json','w'))
