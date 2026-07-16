import base64, json, hashlib, urllib.request
B="http://192.81.218.246:5000"
n=int(json.load(urllib.request.urlopen(B+"/pubkey"))["n"]); e=3
def b64d(s): return base64.urlsafe_b64decode(s+"="*(-len(s)%4))
tok=json.load(urllib.request.urlopen(urllib.request.Request(B+"/issue",
     data=json.dumps({"callsign":"luke"}).encode(),headers={"Content-Type":"application/json"})))["token"]
msg_b64, sig_b64 = tok.split(".")
msg_json = b64d(msg_b64)
print("msg JSON bytes:", msg_json)
sig = b64d(sig_b64); s=int.from_bytes(sig,"big")
print("sig len bytes:", len(sig))
block = pow(s,e,n).to_bytes(128,"big")
print("s^3 mod n block (hex):")
print(block.hex())
# the trailing 32 bytes are likely the SHA256 hash
tail=block[-32:]
print("\ntrailing 32 bytes:", tail.hex())
# candidate representations to hash
cands={
 "json_compact_bytes": msg_json,
 "b64url_msg_string": msg_b64.encode(),
 "b64url_msg_with_pad": (msg_b64+"="*(-len(msg_b64)%4)).encode(),
 "tok_msg_part": msg_b64.encode(),
 "json_reparsed_sorted": json.dumps(json.loads(msg_json),sort_keys=True,separators=(",",":")).encode(),
 "json_reparsed_spaced": json.dumps(json.loads(msg_json)).encode(),
}
print("\n== match trailing-32 against sha256 of candidates ==")
for nm,v in cands.items():
    h=hashlib.sha256(v).digest()
    print(f"  {nm:24} sha256={h.hex()}  {'<<< MATCH' if h==tail else ''}")
# also try sha1/md5 at various tail positions
for algo in ("sha1","md5","sha224","sha384","sha512","sha3_256"):
    for nm,v in cands.items():
        h=hashlib.new(algo,v).digest()
        if h in block:
            print(f"  FOUND {algo} of {nm} at offset {block.index(h)}")
