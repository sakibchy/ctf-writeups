import base64, json, hashlib, urllib.request, urllib.error
B="http://192.241.169.224:5000"
def b64d(s): return base64.urlsafe_b64decode(s+"="*(-len(s)%4))
def b64e(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
pk=json.load(urllib.request.urlopen(B+"/pubkey")); n=int(pk["n"]); e=int(pk["e"])
print("e",e,"nbits",n.bit_length())
def issue(cs):
    return json.load(urllib.request.urlopen(urllib.request.Request(B+"/issue",
        data=json.dumps({"callsign":cs}).encode(),headers={"Content-Type":"application/json"})))["token"]
def dock(tok):
    try:
        r=urllib.request.urlopen(urllib.request.Request(B+"/dock",data=json.dumps({"token":tok}).encode(),
            headers={"Content-Type":"application/json"})); return r.status,r.read().decode().strip()
    except urllib.error.HTTPError as ex: return ex.code, ex.read().decode().strip()
tok=issue("luke"); mb,sb=tok.split(".")
msg=b64d(mb); s=int.from_bytes(b64d(sb),"big")
blk=pow(s,e,n).to_bytes(128,"big")
print("msg:",msg)
print("block:",blk.hex())
tail=blk[-32:]
for nm,v in [("compact",msg),("spaced",json.dumps(json.loads(msg)).encode()),
             ("b64url_str",mb.encode()),("sorted_compact",json.dumps(json.loads(msg),sort_keys=True,separators=(',',':')).encode())]:
    h=hashlib.sha256(v).digest(); print(f"  hash[{nm}]==tail: {h==tail}")
print("LEGIT dock:", dock(tok))
