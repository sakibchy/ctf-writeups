import base64, json, hashlib, urllib.request
B="http://162.243.69.20:5000"
def b64d(s): return base64.urlsafe_b64decode(s+"="*(-len(s)%4))
pk=json.load(urllib.request.urlopen(B+"/pubkey")); n=int(pk["n"]); e=int(pk["e"]); K=128
tok=json.load(urllib.request.urlopen(urllib.request.Request(B+"/issue",
    data=json.dumps({"callsign":"luke"}).encode(),headers={"Content-Type":"application/json"})))["token"]
mb,sb=tok.split("."); msg=b64d(mb); s=int.from_bytes(b64d(sb),"big")
blk=pow(s,e,n).to_bytes(K,"big")
print("LEGIT block:",blk.hex())
print("issue signs hash of:")
for nm,v in [("compact",msg),("spaced",json.dumps(json.loads(msg)).encode()),("b64url",mb.encode()),
             ("sorted_compact",json.dumps(json.loads(msg),sort_keys=True,separators=(',',':')).encode())]:
    print(f"  {nm}: {'MATCH-tail' if hashlib.sha256(v).digest()==blk[-32:] else 'no'}")

def icbrt(x):
    lo,hi=0,1<<(x.bit_length()//3+2)
    while lo<hi:
        m=(lo+hi+1)//2
        if m**3<=x: lo=m
        else: hi=m-1
    return lo
def ceil_cbrt(x):
    r=icbrt(x)
    while r**3<x: r+=1
    return r
# verify a two-ended block construction locally
def cube_root_mod_2k(a,k):
    a%=(1<<k)
    if a%2==0: return None
    x=1
    for i in range(1,k+1):
        m=1<<i
        if (pow(x,3,m)-a)%m: x=(x+(1<<(i-1)))%m
    return x%(1<<k)
h=hashlib.sha256(msg).digest()
a=int.from_bytes(h,"big")
print("\nhash odd?", a%2)
if a%2:
    r=cube_root_mod_2k(a,256); lo=icbrt(1<<1008); mod=1<<256
    sx=lo-(lo%mod)+r
    if sx<lo: sx+=mod
    blk2=pow(sx,e,n).to_bytes(K,"big")
    print("two-ended block:",blk2.hex())
    print("  starts 0001:",blk2[:2].hex()=="0001","ends hash:",blk2[-32:]==h,"s^3<n:",sx**3<n)
