"""Second opinion on "clear" curve findings (SPEC D88), sharing nothing with the scanner: the curves come from openssl's own tables, their forms
are computed here, and the code sections are searched for operands that point to a number or to a table with a pointer to it.
check_curve_code.py REPORT_DIR OPENSSL_EXE [-v]     findings that rest on names, exports or Go functions are listed as NOT: look at them"""
import array, glob, json, os, re, struct, subprocess, sys
OPENSSL = sys.argv[2]
def curves():
    o={}
    for n in('prime256v1','secp384r1','secp521r1','secp224r1','secp256k1'):
        t=subprocess.run([OPENSSL,'ecparam','-name',n,'-text','-noout','-param_enc','explicit'],capture_output=True,text=True).stdout
        g=lambda k:int(re.sub(r'[\s:]','',re.search(k+r'[^\n]*:\s*\n((?:\s+[0-9a-f:]+\n)+)',t)[1]),16)
        p,b,N=g(r'\nPrime'),g(r'\nB') if n!='secp256k1' else 7,g(r'\nOrder'); G=re.sub(r'[\s:]','',re.search(r'Generator \(uncompressed\):\s*\n((?:\s+[0-9a-f:]+\n)+)',t)[1])
        l=(len(G)-2)//2; x,y=int(G[2:2+l],16),int(G[2+l:],16); o[n]=(p,b,N,x,y)
    return o
def pats():
    P={}
    for n,(p,b,N,x,y) in curves().items():
        w=(p.bit_length()+63)//64; R=1<<(64*w)
        assert (y*y-x*x*x+(0 if n=='secp256k1' else 3*x)-b)%p==0
        for k,v in(('bR',b*R%p),('xR',x*R%p),('yR',y*R%p),('n',N),('x',x),('y',y),('b',b)):
            if n=='secp256k1' and k in('b','bR'): continue
            P[n,k]=v.to_bytes(8*w,'little')[:(p.bit_length()+7)//8]
    p=2**255-19; d=-121665*pow(121666,-1,p)%p; i=pow(2,(p-1)//4,p)
    for k,v in(('d',d),('2d',2*d%p),('i',i),('i-',p-i)):
        P['25519',k]=v.to_bytes(32,'little'); P['25519',k+'51']=b''.join(((v>>(51*j))&(2**51-1)).to_bytes(8,'little') for j in range(5))
        s=[]; c=v
        L=[26,25]*5; e=[]; 
        for q in L: e.append(c&((1<<q)-1)); c>>=q
        for z in range(10): # signed limbs
            if e[z]>=1<<(L[z]-1): e[z]-=1<<L[z]; e[(z+1)%10]+=1 if z<9 else 19
        P['25519',k+'s']=b''.join((a&0xffffffff).to_bytes(4,'little') for a in e)
    return P
P=pats(); tot=[0,0]
for p in sorted(glob.glob(sys.argv[1]+'/**/*.json',recursive=True)):
    J=json.load(open(p,encoding='utf-8'))
    if 'canonical' not in J: continue
    C=J['canonical']; f=J['run_metadata']['input_path']
    cl={x['algorithm'] for x in C['findings'] if x['asset_class']=='IMPLEMENTATION' and x['outcome']=='SUPPORTED'}&{'EC_UNSPECIFIED','CURVE25519_UNSPECIFIED','X25519'}
    if not cl or 'pe' not in C: continue
    D=open(f,'rb').read(); S=C['pe']['sections']; b32=C['pe']['magic']==0x10b; IB=C['pe']['image_base']
    def rva(o):
        for s in S:
            if s['raw_offset']<=o<s['raw_offset']+s['raw_size']: return s['rva']+o-s['raw_offset']
    N={}
    for (c,k),v in P.items():
        o=D.find(v)
        while o>=0: N.setdefault('ED' if c=='25519' else 'EC',{}).setdefault((c,k),[]).append(rva(o)); o=D.find(v,o+1)
    want={r+d for g in N.values() for l in g.values() for r in l if r for d in range(0,32)}
    ptr=set()
    for r in {r for g in N.values() for l in g.values() for r in l if r}:
        v=struct.pack('<I' if b32 else '<Q',IB+r); o=D.find(v)
        while o>=0:
            q=rva(o)
            if q: ptr.update(range(max(q-255,0),q+1))
            o=D.find(v,o+1)
    hit=set(); 
    for s in S:
        if not s['characteristics']&0x20000000: continue
        t=D[s['raw_offset']:s['raw_offset']+s['raw_size']]
        for al in range(4):
            a=array.array('i'); a.frombytes(t[al:al+(len(t)-al)//4*4])
            for i,x in enumerate(a):
                q=(x&0xffffffff)-IB if b32 else s['rva']+al+4*i+4+x
                if q in want or q in ptr: hit.add(q)
    d=lambda g:hit&({r+z for l in N.get(g,{}).values() for r in l if r for z in range(32)}|ptr)
    for a in cl:
        g='EC' if a=='EC_UNSPECIFIED' else 'ED'; ok=len(N.get(g,{}))>=1 and bool(d(g)); tot[0 if ok else 1]+=1
        if not ok or '-v' in sys.argv: print('ok ' if ok else 'NOT',os.path.basename(f),a,sorted(k[0][:9]+'/'+k[1] for k in N.get(g,{}))[:7],len(d(g)))
print('confirmed',tot[0],'not confirmed',tot[1])
sys.exit(tot[1]>0)
