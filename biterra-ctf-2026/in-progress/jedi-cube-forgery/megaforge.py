import base64, json, hashlib, urllib.request, urllib.error, time, itertools
B="http://162.243.69.20:5000"
def b64d(s): return base64.urlsafe_b64decode(s+"="*(-len(s)%4))
def b64e(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
pk=json.load(urllib.request.urlopen(B+"/pubkey")); n=int(pk["n"]); e=int(pk["e"]); K=128
print("e",e,"nbits",n.bit_length())
def issue(cs):
    return json.load(urllib.request.urlopen(urllib.request.Request(B+"/issue",
        data=json.dumps({"callsign":cs}).encode(),headers={"Content-Type":"application/json"})))["token"]
def dock(tok):
    try:
        r=urllib.request.urlopen(urllib.request.Request(B+"/dock",data=json.dumps({"token":tok}).encode(),
            headers={"Content-Type":"application/json"})); return r.status,r.read().decode().strip()
    except urllib.error.HTTPError as ex: return ex.code, ex.read().decode().strip()

def icbrt(x):
    if x<0: return 0
    lo,hi=0,1<<((x.bit_length())//3+2)
    while lo<hi:
        m=(lo+hi+1)//2
        if m**3<=x: lo=m
        else: hi=m-1
    return lo
def ceil_cbrt(x):
    r=icbrt(x)
    while r**3<x: r+=1
    return r
def cube_root_mod_2k(a, k):
    # a odd. solve x^3 = a mod 2^k by Hensel lifting
    a%= (1<<k)
    if a%2==0: return None
    x=1
    for i in range(1, k+1):
        m=1<<i
        if (pow(x,3,m)-a)%m!=0:
            x=(x+(1<<(i-1)))%m
    return x % (1<<k)

ASN1=bytes.fromhex("3031300d060960864801650304020105000420")
# layouts:
def high_roundup(hash_, k, asn1):
    body=(ASN1 if asn1 else b"")+hash_
    top=b"\x00\x01"+b"\xff"*k+b"\x00"+body
    if len(top)>K: return None
    T=int.from_bytes(top+b"\x00"*(K-len(top)),"big")
    s=ceil_cbrt(T); blk=pow(s,e,n).to_bytes(K,"big")
    return s if blk[:len(top)]==top else None
def two_ended(low_suffix):
    # block[:2]=0001, block[-len:]=low_suffix, middle garbage, s^3<n
    L=len(low_suffix)*8
    a=int.from_bytes(low_suffix,"big")
    if a%2==0: return None
    r=cube_root_mod_2k(a,L)
    if r is None: return None
    base=1<<340   # s ~ 2^340 -> s^3 ~ 2^1020 (starts ~0001? need s^3 in [2^1008,2^1009))
    # we want s^3 in [2^1008, 2^1009): s in [2^336, 2^336.333)
    lo=icbrt(1<<1008); hi=icbrt((1<<1009)-1)
    mod=1<<L
    # smallest s>=lo with s%mod==r
    s=lo - (lo%mod) + r
    if s<lo: s+=mod
    if s>hi: return None
    blk=pow(s,e,n).to_bytes(K,"big")
    if blk[:2]==b"\x00\x01" and blk[-len(low_suffix):]==low_suffix and s**3<n:
        return s
    return None

base={"callsign":"luke","clearance":"transit","dock":"annulus-gate","manifest":"civilian","role":"pilot","sector":"outer-rim"}
def reps(d):
    return {"compact":json.dumps(d,separators=(",",":")).encode(),
            "spaced":json.dumps(d).encode(),
            "sorted_spaced":json.dumps(d,sort_keys=True).encode()}
manifests=[("legit",base),("vault",{**base,"clearance":"vault"}),("council",{**base,"clearance":"council"}),
           ("command",{**base,"manifest":"command"}),("archive",{**base,"clearance":"archive"})]
seen=set(); submitted=0
for mname,d in manifests:
    mb=b64e(json.dumps(d,separators=(",",":")).encode())
    rps=reps(d); rps["b64url_str"]=mb.encode()
    for rn,rb in rps.items():
        h=hashlib.sha256(rb).digest()
        forges=[]
        # two-ended variants (need odd hash; vary by trying)
        for suf in [h, b"\x00"+h, bytes.fromhex("0420")+h]:
            s=two_ended(suf)
            if s: forges.append(("2end-"+str(len(suf)), s))
        # high round-up
        for asn1 in (False,True):
            for k in (8,4,2):
                s=high_roundup(h,k,asn1)
                if s: forges.append((f"hru-a{int(asn1)}-k{k}", s)); break
        for fn,s in forges:
            tok=mb+"."+b64e(s.to_bytes(K,"big"))
            st,resp=dock(tok); submitted+=1
            if "signature invalid" not in resp:
                print(f"*** {mname}/{rn}/{fn}: {st} {resp}")
            seen.add(resp)
            time.sleep(0.15)
print("submitted",submitted,"distinct responses:",seen)
