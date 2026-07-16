import base64, binascii, hashlib
from Crypto.Cipher import AES
A2=base64.b64decode("T6ucYf2aZ4VlxcLDROZCxEa7QzrlwjhGYeVmHR/9eDF906DzUJAh0pLR81CT0SOTId6SYZM1Ujx8ZHxktuWOvv5yzh6+Er7Gcp5erk6ecneOxSuXcwFngllVab1ZeVVpPue3VZJtN3bRFM4=")
C2=base64.b64decode("ycPpCTiLimLndIK7wt3mhLFH0CSDx/Q=")
B=binascii.unhexlify("74fe70772ea8ac1fe4150f1bbb65ec29c5da9438bd670c8bc351695209152d8fc77c415ffc1a3a5f605db8c4")
mutex=b"Global\\MIND-FLAYER-OTC"; well=b"kelp-and-lanterns"; ja3b=binascii.unhexlify("72a589da586844d7f0818ce684948eea")
def H(x): return hashlib.sha256(x).digest()
def rep(b): return "".join(chr(c) if 32<=c<127 else "." for c in b)
def sc(b): return sum(1 for c in b if 32<=c<127)/max(1,len(b))
def consider(t,d):
    r=rep(d)
    if "bitctf" in r or "ctf{" in r: print("***",t,"::",r)
    elif sc(d)>0.9: print(f"  hi{sc(d):.2f} {t}: {r}")
keys={"B[:32]":B[:32],"B[:16]":B[:16],"ja3b":ja3b,"sha(mu+we)":H(mutex+well),"sha(we+mu)":H(well+mutex)}
ivs={"ja3b":ja3b,"B3248":(B[32:44]+B[:4]),"B3244z":B[32:44].ljust(16,b'\0'),"B16":B[16:32],"zero":b"\0"*16,"B0":B[:16]}
import itertools
for kn,k in keys.items():
    if len(k) not in (16,32): continue
    for ivn,iv in ivs.items():
        if len(iv)!=16: continue
        for mode,mn in [(AES.MODE_CFB,"CFB"),(AES.MODE_OFB,"OFB")]:
            for tgt,blob in [("A2",A2),("C2",C2)]:
                try:
                    if mn=="CFB": c=AES.new(k,mode,iv=iv,segment_size=128)
                    else: c=AES.new(k,mode,iv=iv)
                    consider(f"{mn} {kn}/{ivn} {tgt}", c.decrypt(blob))
                except Exception as e: pass
                # CFB-8
                try:
                    c=AES.new(k,AES.MODE_CFB,iv=iv,segment_size=8); consider(f"CFB8 {kn}/{ivn} {tgt}", c.decrypt(blob))
                except: pass
print("done")
