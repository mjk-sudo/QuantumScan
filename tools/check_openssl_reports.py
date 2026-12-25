"""OpenSSL calls in reports judged from the text of dumpbin; numbers from obj_mac.h, argument places from evp.h, ec.h, dsa.h.
usage: check_openssl_reports.py DUMPBIN OBJ_MAC_H REPORT_DIR   (CHECK: to be read by hand)"""
import re,sys,json,glob,os,struct,collections
src=open(os.path.join(os.path.dirname(os.path.abspath(__file__)),'check_calls_real.py'),encoding='utf-8').read().replace('\nmain()\n','\n'); REPORTS=sys.argv[3]; H=sys.argv[2]; sys.argv=['x','d',sys.argv[1]]; exec(src)
N={m[1]:int(m[2]) for m in re.finditer(r'#\s*define\s+NID_(\w+)\s+(\d+)',open(H,encoding='utf-8').read())}
T={N['rsaEncryption']:'RSA',N['rsa']:'RSA',N['rsassaPss']:'RSA',N['dsa']:'DSA',N['dhKeyAgreement']:'FFDH',N['dhpublicnumber']:'FFDH',N['X9_62_id_ecPublicKey']:'EC_UNSPECIFIED',N['sm2']:'EC_UNSPECIFIED',N['X25519']:'X25519',N['ED25519']:'ED25519',N['X448']:'X448',N['ED448']:'ED448'}
C={N['X9_62_prime256v1']:256,N['secp384r1']:384,N['secp521r1']:521,N['secp224r1']:224,N['secp256k1']:256}
NAME={'RSA':'RSA','DH':'FFDH','DHX':'FFDH','DSA':'DSA','EC':'EC_UNSPECIFIED','SM2':'EC_UNSPECIFIED','X25519':'X25519','ED25519':'ED25519'}
IDA={'EVP_PKEY_CTX_new_id':0,'EVP_PKEY_new_raw_public_key':0,'EVP_PKEY_new_raw_private_key':0}; CUR={'EC_KEY_new_by_curve_name':0,'EC_GROUP_new_by_curve_name':0,'EVP_PKEY_CTX_set_ec_paramgen_curve_nid':1}
NM={'EVP_PKEY_CTX_new_from_name':1,'EVP_PKEY_Q_keygen':2}; BIT={'EVP_PKEY_Q_keygen':3,'DSA_generate_parameters_ex':1}
def ins_of(path,rva):
    b=open(path,'rb').read(); is64,base,secs=pe(b); at=base+rva
    for back in range(160,100,-1):
        t=subprocess.run([sys.argv[2],'-nologo','-disasm:nobytes',f'-range:0x{at-back:X},0x{at+8:X}',path],capture_output=True,text=True).stdout
        rows=re.findall(r'^\s+([0-9A-F]{8,16}): (\w+)\s*(.*?)\s*$',t,re.M); i=next((i for i,r in enumerate(rows) if int(r[0],16)==at),-1); rows=rows[:i+1]
        if rows and rows[-1][1] in('call','jmp'): return b,is64,base,secs,[(o,re.sub(r'\b(qword|dword|word|byte) ptr ','',a)) for _,o,a in rows]
    return b,is64,base,secs,[]
def j1(t):
    p,y=t; b,is64,base,secs,ins=ins_of(p,y['rva']); a=y['api']
    if not ins: return 'no text',p,y,''
    arg=lambda k: trace64(ins,['rcx','rdx','r8','r9'][k]) if is64 else pushes(ins,k)
    r=[]
    if a in IDA: v=arg(IDA[a]); r.append((T.get(v)==y['algorithm'],v))
    if a in CUR: v=arg(CUR[a]); r.append(((C.get(v)==y['key_bits']) if 'key_bits' in y else ('value not claimed' if not isinstance(v,int) else 'number '+str(v)),v))
    if a in NM:
        v=arg(NM[a]); s=None
        if isinstance(v,int):
            o=off(secs,v-base); s=b[o:o+12].split(b'\0')[0].decode('latin1') if o else None
        r.append((NAME.get((s or '').upper())==y['algorithm'],s or v))
    if a in BIT and 'key_bits' in y: v=arg(BIT[a]); r.append((v==y['key_bits'],v))
    if not r: return 'algorithm is in the function name',p,y,''
    if any(x[0] is False for x in r): return 'CHECK',p,y,(r,ins[-9:])
    return ('agree' if all(x[0] is True for x in r) else str(r[0][0])),p,y,r
def main2():
    J=[];seen=set()
    for x in glob.glob(REPORTS+'/**/*.json',recursive=True):
        K=json.load(open(x,encoding='utf-8')); p=K['run_metadata']['input_path']
        for y in (K['canonical'].get('crypto_calls') or {}).get('listed',[]):
            k=(os.path.basename(p),os.path.getsize(p) if os.path.isfile(p) else 0,y['rva'],str(y))
            if y['api'].startswith(('BCrypt','NCrypt','Crypt')) or not('algorithm' in y or 'key_bits' in y) or k in seen or not os.path.isfile(p): continue
            seen.add(k); J.append((p,y))
    c=collections.Counter(); out=[]
    with ThreadPoolExecutor(6) as e:
        for s,p,y,w in e.map(j1,J):
            c[s,'followed' if y.get('followed') else 'direct']+=1
            if s in('CHECK','no text') or s.startswith('number'): out.append((s,os.path.basename(p),hex(y['rva']),y['api'],y.get('algorithm'),y.get('key_bits'),'followed' if y.get('followed') else '',str(w)[:420]))
    print(len(J),dict(c)); [print(*o) for o in out[:60]]
main2()
