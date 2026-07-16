import base64, binascii, hashlib, itertools
from Crypto.Cipher import ARC4, AES
from Crypto.Util import Counter
A2=base64.b64decode("T6ucYf2aZ4VlxcLDROZCxEa7QzrlwjhGYeVmHR/9eDF906DzUJAh0pLR81CT0SOTId6SYZM1Ujx8ZHxktuWOvv5yzh6+Er7Gcp5erk6ecneOxSuXcwFngllVab1ZeVVpPue3VZJtN3bRFM4=")
C2=base64.b64decode("ycPpCTiLimLndIK7wt3mhLFH0CSDx/Q=")
C1=base64.b64decode("G/XGq9rqVv8pmZZ3n2Zc+U5jE8E=")
B=binascii.unhexlify("74fe70772ea8ac1fe4150f1bbb65ec29c5da9438bd670c8bc351695209152d8fc77c415ffc1a3a5f605db8c4")
mutex=b"Global\\MIND-FLAYER-OTC"; well=b"kelp-and-lanterns"; ja3=b"72a589da586844d7f0818ce684948eea"; ja3b=binascii.unhexlify("72a589da586844d7f0818ce684948eea")
def rep(b): return "".join(chr(c) if 32<=c<127 else "." for c in b)
def sc(b): return sum(1 for c in b if 32<=c<127)/max(1,len(b))
def consider(tag,d):
    if "bitctf" in rep(d) or "ctf{" in rep(d): print("FLAG?",tag,"::",rep(d))
    elif sc(d)>0.9: print(f"  hi {sc(d):.2f} {tag}: {rep(d)}")

strkeys={"mutex":mutex,"well":well,"ja3":ja3,"ja3b":ja3b,"B":B,"B[:32]":B[:32],
         "mu+we":mutex+well,"we+mu":well+mutex,"mu:we":mutex+b":"+well}
for tgt,blob in [("A2",A2),("C2",C2),("C1",C1)]:
    for kn,k in strkeys.items():
        consider(f"RC4 {kn} {tgt}", ARC4.new(k).decrypt(blob))
        # repeating XOR
        x=bytes(blob[i]^k[i%len(k)] for i in range(len(blob))); consider(f"XOR {kn} {tgt}", x)
    # AES-128 CTR with ja3b
    try:
        ctr=Counter.new(128, initial_value=int.from_bytes(B[32:44].ljust(16,b'\0'),'big'))
        consider(f"AES128CTR ja3b {tgt}", AES.new(ja3b,AES.MODE_CTR,counter=ctr).decrypt(blob))
    except Exception as e: pass
    # AES-128-ECB/CBC with ja3b
    try:
        if len(blob)%16==0:
            consider(f"AES128ECB ja3b {tgt}", AES.new(ja3b,AES.MODE_ECB).decrypt(blob))
    except: pass

# combos: XOR the buffers together / with B
print("\n== buffer XOR combos ==")
def xorb(a,b): return bytes(x^y for x,y in zip(a,b))
consider("A2^B(rep)", bytes(A2[i]^B[i%len(B)] for i in range(len(A2))))
consider("C2^B[:23]", xorb(C2,B))
consider("C2^A2[:23]", xorb(C2,A2))
consider("C2^C1", xorb(C2,C1))
consider("C2^B[32:]", xorb(C2,B[32:]+B[:11]))
print("done")
