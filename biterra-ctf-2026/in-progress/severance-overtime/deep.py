import base64, binascii, hashlib, hmac
from Crypto.Cipher import ChaCha20, Salsa20, AES
from Crypto.Util import Counter
from Crypto.Protocol.KDF import PBKDF2, HKDF, scrypt
from Crypto.Hash import SHA256
A2=base64.b64decode("T6ucYf2aZ4VlxcLDROZCxEa7QzrlwjhGYeVmHR/9eDF906DzUJAh0pLR81CT0SOTId6SYZM1Ujx8ZHxktuWOvv5yzh6+Er7Gcp5erk6ecneOxSuXcwFngllVab1ZeVVpPue3VZJtN3bRFM4=")
C2=base64.b64decode("ycPpCTiLimLndIK7wt3mhLFH0CSDx/Q=")
B=binascii.unhexlify("74fe70772ea8ac1fe4150f1bbb65ec29c5da9438bd670c8bc351695209152d8fc77c415ffc1a3a5f605db8c4")
mutex=b"Global\\MIND-FLAYER-OTC"; well=b"kelp-and-lanterns"; ja3b=binascii.unhexlify("72a589da586844d7f0818ce684948eea")

print("=== verify B derivation ===")
print("B[:16] =", B[:16].hex())
print("md5(mutex)=", hashlib.md5(mutex).hexdigest(), "MATCH" if hashlib.md5(mutex).digest()==B[:16] else "")
print("B[16:32]=", B[16:32].hex())
print("md5(well)=", hashlib.md5(well).hexdigest(), "MATCH" if hashlib.md5(well).digest()==B[16:32] else "")
print("B[32:44]=", B[32:44].hex())
print("md5(ja3str)=", hashlib.md5(b'72a589da586844d7f0818ce684948eea').hexdigest()[:24])
# maybe B[32:44] = something
for nm,v in [("md5(mu+we)",mutex+well),("md5(ja3b)",ja3b),("md5(mu)[:12]","x")]:
    pass

def rep(b): return "".join(chr(c) if 32<=c<127 else "." for c in b)
def good(b): return sum(1 for c in b if 32<=c<127)/max(1,len(b))
def show(t,d):
    g=good(d); 
    if "bitctf" in rep(d) or "ctf{" in rep(d): print("***FLAG",t,rep(d))
    elif g>0.85: print(f"  {g:.2f} {t}: {rep(d)}")

keys={}
keys["B[:32]"]=B[:32]
keys["md5(mu)+md5(we)"]=hashlib.md5(mutex).digest()+hashlib.md5(well).digest()
keys["PBKDF2(mu,we)"]=PBKDF2(mutex, well, 32, count=1000)
keys["PBKDF2(we,mu)"]=PBKDF2(well, mutex, 32, count=1000)
keys["PBKDF2(mu,we,1)"]=PBKDF2(mutex, well, 32, count=1)
keys["PBKDF2(mu+we,ja3)"]=PBKDF2(mutex+well, ja3b, 32, count=1000)
keys["HKDF(mu,we)"]=HKDF(mutex, 32, well, SHA256)
keys["HKDF(we,mu)"]=HKDF(well, 32, mutex, SHA256)
keys["HKDF(mu+we,ja3)"]=HKDF(mutex+well, 32, ja3b, SHA256)
keys["scrypt(mu,we)"]=scrypt(mutex, well, 32, N=2**14, r=8, p=1)
keys["sha256(mu+we)"]=hashlib.sha256(mutex+well).digest()
keys["hmac(mu,we)"]=hmac.new(mutex, well, hashlib.sha256).digest()
keys["hmac(we,mu)"]=hmac.new(well, mutex, hashlib.sha256).digest()

nonces=[B[32:44], B[32:40], ja3b[:12], b"\0"*12]
for kn,k in keys.items():
    if len(k)!=32: continue
    for nv in nonces:
        if len(nv)==12:
            for ctr in (0,1):
                try:
                    c=ChaCha20.new(key=k,nonce=nv); c.seek(ctr*64)
                    show(f"ChaCha {kn} n={nv[:3].hex()} c{ctr} A2", c.decrypt(A2))
                    c2=ChaCha20.new(key=k,nonce=nv); c2.seek(ctr*64)
                    show(f"ChaCha {kn} n={nv[:3].hex()} c{ctr} C2", c2.decrypt(C2))
                except: pass
            try:
                ctr=Counter.new(128,initial_value=int.from_bytes(nv.ljust(16,b'\0'),'big'))
                show(f"AESCTR {kn} A2", AES.new(k,AES.MODE_CTR,counter=ctr).decrypt(A2))
            except: pass
        if len(nv)==8:
            try: show(f"Salsa {kn} A2", Salsa20.new(key=k,nonce=nv).decrypt(A2))
            except: pass
print("=== verbose: ChaCha20(B[:32],B[32:44]) A2 full, ctr0 and ctr1 ===")
for ctr in (0,1):
    c=ChaCha20.new(key=B[:32],nonce=B[32:44]); c.seek(ctr*64)
    print(f"ctr{ctr}:", rep(c.decrypt(A2)))
print("done")
