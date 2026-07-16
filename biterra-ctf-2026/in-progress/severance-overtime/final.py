import base64, binascii, hashlib
from Crypto.Cipher import ChaCha20, AES
from Crypto.Util import Counter
A2=base64.b64decode("T6ucYf2aZ4VlxcLDROZCxEa7QzrlwjhGYeVmHR/9eDF906DzUJAh0pLR81CT0SOTId6SYZM1Ujx8ZHxktuWOvv5yzh6+Er7Gcp5erk6ecneOxSuXcwFngllVab1ZeVVpPue3VZJtN3bRFM4=")
C2=base64.b64decode("ycPpCTiLimLndIK7wt3mhLFH0CSDx/Q=")
B=binascii.unhexlify("74fe70772ea8ac1fe4150f1bbb65ec29c5da9438bd670c8bc351695209152d8fc77c415ffc1a3a5f605db8c4")
mutex=b"Global\\MIND-FLAYER-OTC"; well=b"kelp-and-lanterns"; ja3b=binascii.unhexlify("72a589da586844d7f0818ce684948eea")
def rep(b): return "".join(chr(c) if 32<=c<127 else "." for c in b)
def sc(b): return sum(1 for c in b if 32<=c<127)/max(1,len(b))
def consider(t,d):
    r=rep(d)
    if "bitctf" in r or "ctf{" in r: print("***FLAG",t,"::",r)
    elif sc(d)>0.9: print(f"  hi{sc(d):.2f} {t}: {r}")

# 1) is B itself XOR mutex/well readable?
mw=(mutex+well)
print("B XOR (mu+we):", rep(bytes(B[i]^mw[i%len(mw)] for i in range(len(B)))))
print("B XOR (we+mu):", rep(bytes(B[i]^(well+mutex)[i%(len(well+mutex))] for i in range(len(B)))))

# 2) realkey = B[:32] XOR (mu+we)[:32]
rk=bytes(B[i]^mw[i%len(mw)] for i in range(32))
print("realkey:", rk.hex())
for tgt,blob in [("A2",A2),("C2",C2)]:
    for nn,nv in [("B3244",B[32:44]),("ja312",ja3b[:12]),("zero",b"\0"*12)]:
        try: consider(f"ChaCha rk/{nn} {tgt}", ChaCha20.new(key=rk,nonce=nv).decrypt(blob))
        except: pass

# 3) AES-128 with ja3b key (CTR), various IV/nonce
for tgt,blob in [("A2",A2),("C2",C2)]:
    for ivn,iv in [("B3244",B[32:44].ljust(16,b'\0')),("zero",b"\0"*16),("B0",B[:16])]:
        try:
            ctr=Counter.new(128,initial_value=int.from_bytes(iv,'big'))
            consider(f"AES128CTR ja3b/{ivn} {tgt}", AES.new(ja3b,AES.MODE_CTR,counter=ctr).decrypt(blob))
        except: pass

# 4) ChaCha20 key=ja3b doubled (32), nonce variants  &  key=sha(B)
for kn,k in [("ja3b*2",ja3b*2),("sha(B)",hashlib.sha256(B).digest()),("sha(ja3b)",hashlib.sha256(ja3b).digest())]:
    for tgt,blob in [("A2",A2),("C2",C2)]:
        for nn,nv in [("B3244",B[32:44]),("ja312",ja3b[:12])]:
            try: consider(f"ChaCha {kn}/{nn} {tgt}", ChaCha20.new(key=k,nonce=nv).decrypt(blob))
            except: pass
print("done")
