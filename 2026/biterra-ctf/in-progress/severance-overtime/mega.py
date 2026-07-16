import base64, binascii, hashlib
from Crypto.Cipher import ChaCha20, Salsa20, AES, ARC4
from Crypto.Util import Counter
A2=base64.b64decode("T6ucYf2aZ4VlxcLDROZCxEa7QzrlwjhGYeVmHR/9eDF906DzUJAh0pLR81CT0SOTId6SYZM1Ujx8ZHxktuWOvv5yzh6+Er7Gcp5erk6ecneOxSuXcwFngllVab1ZeVVpPue3VZJtN3bRFM4=")
C2=base64.b64decode("ycPpCTiLimLndIK7wt3mhLFH0CSDx/Q=")
B=binascii.unhexlify("74fe70772ea8ac1fe4150f1bbb65ec29c5da9438bd670c8bc351695209152d8fc77c415ffc1a3a5f605db8c4")
mutex=b"Global\\MIND-FLAYER-OTC"; well=b"kelp-and-lanterns"; ja3=b"72a589da586844d7f0818ce684948eea"; ja3b=binascii.unhexlify("72a589da586844d7f0818ce684948eea")
def H(x): return hashlib.sha256(x).digest()
keys={"B[:32]":B[:32], "sha(mu+we)":H(mutex+well), "sha(we+mu)":H(well+mutex),
      "sha(ja3)":H(ja3),"sha(ja3b)":H(ja3b),"ja3b2":ja3b*2,"sha(mu+we+ja3)":H(mutex+well+ja3),
      "sha(mu)":H(mutex),"sha(we)":H(well)}
hay=[binascii.unhexlify(l.strip()) for l in open('/tmp/haystack.txt') if len(l.strip())==64]
for i,k in enumerate(hay): keys[f"hay{i}"]=k
nonces={"B3244":B[32:44],"B3240":B[32:40],"ja3b12":ja3b[:12],"ja3b8":ja3b[:8],"zero12":b"\0"*12,"zero8":b"\0"*8}

def score(b):
    return sum(1 for c in b if 32<=c<127)/max(1,len(b))
def rep(b): return "".join(chr(c) if 32<=c<127 else "." for c in b)
best=[]
def consider(tag,d):
    s=score(d)
    if "bitctf" in rep(d) or "ctf{" in rep(d): print("FLAG?",tag,rep(d))
    if s>0.85: best.append((s,tag,rep(d)))

for kn,k in keys.items():
    if len(k)!=32: continue
    for tgt,blob in [("A2",A2),("C2",C2)]:
        # ChaCha20 IETF ctr 0,1
        for nn,nv in nonces.items():
            if len(nv)==12:
                for ctr in (0,1):
                    try:
                        c=ChaCha20.new(key=k,nonce=nv); c.seek(ctr*64); consider(f"ChaCha {kn}/{nn} c{ctr} {tgt}",c.decrypt(blob))
                    except: pass
            if len(nv)==8:
                try:
                    c=ChaCha20.new(key=k,nonce=nv); consider(f"ChaCha8 {kn}/{nn} {tgt}",c.decrypt(blob))
                except: pass
                try: consider(f"Salsa {kn}/{nn} {tgt}", Salsa20.new(key=k,nonce=nv).decrypt(blob))
                except: pass
        # AES-CTR
        try:
            ctr=Counter.new(128, initial_value=int.from_bytes(B[32:44].ljust(16,b'\0'),'big'))
            consider(f"AESCTR {kn} {tgt}", AES.new(k,AES.MODE_CTR,counter=ctr).decrypt(blob))
        except: pass
        # RC4
        try: consider(f"RC4 {kn} {tgt}", ARC4.new(k).decrypt(blob))
        except: pass
        # AES-GCM (last 16 = tag) for A2
        if len(blob)>16:
            try:
                pt=AES.new(k,AES.MODE_GCM,nonce=B[32:44]).decrypt(blob[:-16]); consider(f"AESGCM {kn} {tgt}",pt)
            except: pass
            try:
                from Crypto.Cipher import ChaCha20_Poly1305 as CP
                pt=CP.new(key=k,nonce=B[32:44]).decrypt(blob[:-16]); consider(f"CCP {kn} {tgt}",pt)
            except: pass

best.sort(reverse=True)
print("\n== top printable candidates ==")
for s,tag,r in best[:25]: print(f"{s:.2f} {tag}: {r}")
print("total>0.85:",len(best))
