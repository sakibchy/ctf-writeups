import base64, binascii, hashlib
from Crypto.Cipher import ChaCha20, Salsa20, AES, ARC4
from Crypto.Util import Counter
C2=base64.b64decode("ycPpCTiLimLndIK7wt3mhLFH0CSDx/Q=")
A2=base64.b64decode("T6ucYf2aZ4VlxcLDROZCxEa7QzrlwjhGYeVmHR/9eDF906DzUJAh0pLR81CT0SOTId6SYZM1Ujx8ZHxktuWOvv5yzh6+Er7Gcp5erk6ecneOxSuXcwFngllVab1ZeVVpPue3VZJtN3bRFM4=")
B=binascii.unhexlify("74fe70772ea8ac1fe4150f1bbb65ec29c5da9438bd670c8bc351695209152d8fc77c415ffc1a3a5f605db8c4")
ja3b=binascii.unhexlify("72a589da586844d7f0818ce684948eea")
mutex=b"Global\\MIND-FLAYER-OTC"; well=b"kelp-and-lanterns"
# target keystream prefixes for different flag guesses on C2 and A2
targets={}
for pref in [b"bitctf{{", b"bitctf{", b"BITCTF{{", b"flag{", b"{\"flag\"", b"overtime", b"OT-SESSION"]:
    n=min(len(pref),len(C2)); targets[("C2",pref)]=bytes(C2[i]^pref[i] for i in range(n))
    n=min(len(pref),len(A2)); targets[("A2",pref)]=bytes(A2[i]^pref[i] for i in range(n))

# build a big pool of candidate keystreams
pool={}
def add(name, ks): pool[name]=ks
keys={"B[:32]":B[:32],"sha(mu+we)":hashlib.sha256(mutex+well).digest(),"ja3*2":ja3b*2,
      "sha(B)":hashlib.sha256(B).digest()}
for kn,k in keys.items():
    if len(k)!=32: continue
    for nn,nv in [("B3244",B[32:44]),("ja312",ja3b[:12]),("z12",b"\0"*12)]:
        try: add(f"ChaCha {kn} {nn}", ChaCha20.new(key=k,nonce=nv).encrypt(b"\0"*256))
        except: pass
        try:
            ctr=Counter.new(128,initial_value=int.from_bytes(nv.ljust(16,b'\0'),'big'))
            add(f"AESCTR {kn} {nn}", AES.new(k,AES.MODE_CTR,counter=ctr).encrypt(b"\0"*256))
        except: pass
    for nn,nv in [("B3240",B[32:40]),("ja38",ja3b[:8])]:
        try: add(f"Salsa {kn} {nn}", Salsa20.new(key=k,nonce=nv).encrypt(b"\0"*256))
        except: pass
    add(f"RC4 {kn}", ARC4.new(k).encrypt(b"\0"*256))
# also raw B and ja3 as keystream-ish, and the local dump haystack
hay=open("/tmp/haystack.txt").read().split() if __import__("os").path.exists("/tmp/haystack.txt") else []
haybytes=b"".join(binascii.unhexlify(h) for h in hay if len(h)==64)
add("haystack_concat", haybytes)
add("B_repeat", (B*10))
add("ja3_repeat", (ja3b*20))

found=False
for (buf,pref),tgt in targets.items():
    for name,ks in pool.items():
        idx=ks.find(tgt)
        if idx!=-1 and len(tgt)>=6:
            print(f"*** MATCH {buf} flag-pref {pref} in keystream '{name}' at offset {idx}")
            # recover full
            full=ks[idx:idx+ (len(C2) if buf=='C2' else len(A2))]
            buf_bytes=C2 if buf=='C2' else A2
            rec=bytes(buf_bytes[i]^full[i] for i in range(len(buf_bytes)))
            print("   FLAG:", rec)
            found=True
if not found: print("no keystream-prefix match")
