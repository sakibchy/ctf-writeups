import base64, binascii
from Crypto.Cipher import ChaCha20, Salsa20, AES
from Crypto.Util import Counter
A2=base64.b64decode("T6ucYf2aZ4VlxcLDROZCxEa7QzrlwjhGYeVmHR/9eDF906DzUJAh0pLR81CT0SOTId6SYZM1Ujx8ZHxktuWOvv5yzh6+Er7Gcp5erk6ecneOxSuXcwFngllVab1ZeVVpPue3VZJtN3bRFM4=")
C2=base64.b64decode("ycPpCTiLimLndIK7wt3mhLFH0CSDx/Q=")
B=binascii.unhexlify("74fe70772ea8ac1fe4150f1bbb65ec29c5da9438bd670c8bc351695209152d8fc77c415ffc1a3a5f605db8c4")
ja3b=binascii.unhexlify("72a589da586844d7f0818ce684948eea")
def ks_chacha(key,nonce,L):
    c=ChaCha20.new(key=key,nonce=nonce); return c.encrypt(b"\x00"*L)
def ks_aesctr(key,nonce,L):
    ctr=Counter.new(128,initial_value=int.from_bytes(nonce.ljust(16,b'\0'),'big'))
    return AES.new(key,AES.MODE_CTR,counter=ctr).encrypt(b"\x00"*L)
def ks_salsa(key,nonce,L):
    return Salsa20.new(key=key,nonce=nonce).encrypt(b"\x00"*L)

def hunt(ksname, ks):
    for off in range(0, len(ks)-23):
        seg=ks[off:off+23]
        flag=bytes(C2[i]^seg[i] for i in range(23))
        s="".join(chr(c) if 32<=c<127 else "." for c in flag)
        if "bitctf" in s or "ctf{" in s or s.startswith("bit"):
            print(f"*** {ksname} C2 off{off}: {s}")
    # also A2 (107)
    for off in range(0, len(ks)-107):
        seg=ks[off:off+107]
        pt=bytes(A2[i]^seg[i] for i in range(107))
        s="".join(chr(c) if 32<=c<127 else "." for c in pt)
        if "bitctf" in s or "ctf{" in s:
            print(f"*** {ksname} A2 off{off}: {s}")

L=600
configs=[]
for nn,nv in [("B3244",B[32:44]),("ja312",ja3b[:12])]:
    configs.append((f"ChaCha {nn}", ks_chacha(B[:32],nv,L)))
    configs.append((f"AESCTR {nn}", ks_aesctr(B[:32],nv,L)))
for nn,nv in [("B3240",B[32:40]),("ja38",ja3b[:8])]:
    configs.append((f"Salsa {nn}", ks_salsa(B[:32],nv,L)))
for name,ks in configs:
    hunt(name, ks)
print("offset hunt done")
