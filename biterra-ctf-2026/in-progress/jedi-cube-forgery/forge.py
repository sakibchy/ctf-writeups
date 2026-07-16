import base64, json, hashlib, urllib.request, urllib.error
B="http://192.81.218.246:5000"
n=int(json.load(urllib.request.urlopen(B+"/pubkey"))["n"]); e=3
K=(n.bit_length()+7)//8  # 128
def b64e(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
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
    r=icbrt(x); 
    while r**3<x: r+=1
    return r

ASN1=bytes.fromhex("3031300d060960864801650304020105000420")  # sha256 DigestInfo prefix
def forge(hashbytes, k, use_asn1):
    body=(ASN1 if use_asn1 else b"")+hashbytes
    top=b"\x00\x01"+b"\xff"*k+b"\x00"+body
    if len(top)>K: return None
    T=int.from_bytes(top+b"\x00"*(K-len(top)),"big")
    s=ceil_cbrt(T)
    blk=pow(s,e,n).to_bytes(K,"big")
    # sanity: does block top match?
    ok = blk[:len(top)]==top
    return s,blk,ok

def reprs(d):
    return {
      "spaced": json.dumps(d).encode(),
      "compact": json.dumps(d,separators=(",",":")).encode(),
      "sorted_spaced": json.dumps(d,sort_keys=True).encode(),
    }
base={"callsign":"luke","clearance":"transit","dock":"annulus-gate","manifest":"civilian","role":"pilot","sector":"outer-rim"}
privs=[dict(base), {**base,"clearance":"vault"}, {**base,"clearance":"archive"}, {**base,"manifest":"command"}, {**base,"clearance":"council"}]

results=set()
for d in privs:
    msg_b64=b64e(json.dumps(d,separators=(",",":")).encode())   # message part we submit (compact, but dock re-serializes)
    for rn,rb in reprs(d).items():
        h=hashlib.sha256(rb).digest()
        for use_asn1 in (False,True):
            for k in range(1,40):
                f=forge(h,k,use_asn1)
                if not f: break
                s,blk,ok=f
                if not ok: continue
                tok=msg_b64+"."+b64e(s.to_bytes(K,"big"))
                st,resp=dock(tok)
                key=(d.get("clearance"),d.get("manifest"))
                if "signature invalid" not in resp:
                    print(f"*** d={key} repr={rn} asn1={use_asn1} k={k} -> {st} {resp}", flush=True)
                results.add(resp)
                break  # one k per (repr,asn1) is enough since top matches deterministically; but vary k
        # also try a few more k values explicitly for no-asn1 (different padding lengths /dock may want)
print("distinct responses:", results, flush=True)
