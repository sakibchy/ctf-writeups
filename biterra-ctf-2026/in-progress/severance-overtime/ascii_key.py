import base64, binascii
from Crypto.Cipher import ChaCha20, Salsa20, AES, ARC4
from Crypto.Util import Counter
A2=base64.b64decode("T6ucYf2aZ4VlxcLDROZCxEa7QzrlwjhGYeVmHR/9eDF906DzUJAh0pLR81CT0SOTId6SYZM1Ujx8ZHxktuWOvv5yzh6+Er7Gcp5erk6ecneOxSuXcwFngllVab1ZeVVpPue3VZJtN3bRFM4=")
C2=base64.b64decode("ycPpCTiLimLndIK7wt3mhLFH0CSDx/Q=")
B=binascii.unhexlify("74fe70772ea8ac1fe4150f1bbb65ec29c5da9438bd670c8bc351695209152d8fc77c415ffc1a3a5f605db8c4")
mutex=b"Global\\MIND-FLAYER-OTC"; well=b"kelp-and-lanterns"; ja3b=binascii.unhexlify("72a589da586844d7f0818ce684948eea")
mutex2=b"Global\\\\MIND-FLAYER-OTC"  # in case backslash doubled
def rep(b): return "".join(chr(c) if 32<=c<127 else "." for c in b)
def sc(b): return sum(1 for c in b if 32<=c<127)/max(1,len(b))
hit=[0]
def consider(t,d):
    r=rep(d)
    if "bitctf" in r or "ctf{" in r or "lumon" in r.lower() or "overtime" in r.lower(): print("***",t,"::",r); hit[0]+=1
    elif sc(d)>0.92: print(f"  hi{sc(d):.2f} {t}: {r}")
k32=[("mu+we[:32]",(mutex+well)[:32].ljust(32,b'\0')),("we+mu[:32]",(well+mutex)[:32].ljust(32,b'\0')),
     ("mu.pad32",mutex.ljust(32,b'\0')),("we.pad32",well.ljust(32,b'\0')),
     ("mu+we pad0",(mutex+well).ljust(32,b'\0')[:32]),("mu0we",(mutex+b"\0"+well)[:32].ljust(32,b'\0'))]
nonces=[("B3244",B[32:44]),("B012",B[:12]),("ja312",ja3b[:12]),("zero12",b"\0"*12)]
non8=[("B3240",B[32:40]),("ja38",ja3b[:8]),("zero8",b"\0"*8)]
for kn,k in k32:
    for tgt,blob in [("A2",A2),("C2",C2)]:
        for nn,nv in nonces:
            try:
                c=ChaCha20.new(key=k,nonce=nv); consider(f"ChaCha {kn}/{nn} {tgt}",c.decrypt(blob))
            except: pass
            try:
                ctr=Counter.new(128,initial_value=int.from_bytes(nv.ljust(16,b'\0'),'big'))
                consider(f"AESCTR {kn}/{nn} {tgt}", AES.new(k,AES.MODE_CTR,counter=ctr).decrypt(blob))
            except: pass
        for nn,nv in non8:
            try: consider(f"Salsa {kn}/{nn} {tgt}", Salsa20.new(key=k,nonce=nv).decrypt(blob))
            except: pass
# RC4 / XOR with raw ascii keys (any length)
for kn,k in [("mu",mutex),("we",well),("mu+we",mutex+well),("we+mu",well+mutex),("ja3b",ja3b),("mu:we",mutex+b":"+well),("B",B)]:
    for tgt,blob in [("A2",A2),("C2",C2)]:
        consider(f"RC4 {kn} {tgt}", ARC4.new(k).decrypt(blob))
        consider(f"XOR {kn} {tgt}", bytes(blob[i]^k[i%len(k)] for i in range(len(blob))))
print("hits:",hit[0])
