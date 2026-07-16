import base64, binascii, hashlib
from Crypto.Cipher import AES
from Crypto.Util import Counter
A2=base64.b64decode("T6ucYf2aZ4VlxcLDROZCxEa7QzrlwjhGYeVmHR/9eDF906DzUJAh0pLR81CT0SOTId6SYZM1Ujx8ZHxktuWOvv5yzh6+Er7Gcp5erk6ecneOxSuXcwFngllVab1ZeVVpPue3VZJtN3bRFM4=")
C2=base64.b64decode("ycPpCTiLimLndIK7wt3mhLFH0CSDx/Q=")
B=binascii.unhexlify("74fe70772ea8ac1fe4150f1bbb65ec29c5da9438bd670c8bc351695209152d8fc77c415ffc1a3a5f605db8c4")
ja3b=binascii.unhexlify("72a589da586844d7f0818ce684948eea")
mutex=b"Global\\MIND-FLAYER-OTC"; well=b"kelp-and-lanterns"
def rep(b): return "".join(chr(c) if 32<=c<127 else "." for c in b)
def good(b): return sum(1 for c in b if 32<=c<127)/max(1,len(b))
def show(t,d):
    if "bitctf" in rep(d) or "ctf{" in rep(d): print("***FLAG",t,rep(d))
    elif good(d)>0.85: print(f"  {good(d):.2f} {t}: {rep(d)}")
keys={"ja3b(128)":ja3b,"B[:16]":B[:16],"B[16:32]":B[16:32],"md5(mu)":hashlib.md5(mutex).digest(),
      "md5(we)":hashlib.md5(well).digest(),"B[:32]":B[:32],"sha(ja3b)":hashlib.sha256(ja3b).digest(),
      "ja3*2":ja3b*2}
ivs={"ja3b":ja3b,"B[:16]":B[:16],"B[16:32]":B[16:32],"B[32:44]z":B[32:44].ljust(16,b'\0'),
     "zero":b"\0"*16,"B[32:44]_c2":B[32:44]+b'\x00\x00\x00\x02',"B[32:44]_c1":B[32:44]+b'\x00\x00\x00\x01'}
import itertools
for (kn,k),(ivn,iv) in itertools.product(keys.items(), ivs.items()):
    if len(k) not in (16,32) or len(iv)!=16: continue
    for tgt,blob in [("A2",A2),("C2",C2)]:
        try:
            ctr=Counter.new(128,initial_value=int.from_bytes(iv,'big'))
            show(f"CTR {kn}/{ivn} {tgt}", AES.new(k,AES.MODE_CTR,counter=ctr).decrypt(blob))
        except: pass
        for mode,mn in [(AES.MODE_CFB,"CFB"),(AES.MODE_OFB,"OFB")]:
            try:
                c=AES.new(k,mode,iv=iv) if mn=="OFB" else AES.new(k,mode,iv=iv,segment_size=128)
                show(f"{mn} {kn}/{ivn} {tgt}", c.decrypt(blob))
            except: pass
        try:
            c=AES.new(k,AES.MODE_CFB,iv=iv,segment_size=8); show(f"CFB8 {kn}/{ivn} {tgt}", c.decrypt(blob))
        except: pass
print("aes battery done")
