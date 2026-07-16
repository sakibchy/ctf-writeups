import base64, binascii, hashlib, itertools
from Crypto.Cipher import ChaCha20, Salsa20, AES
from Crypto.Util import Counter

A2=base64.b64decode("T6ucYf2aZ4VlxcLDROZCxEa7QzrlwjhGYeVmHR/9eDF906DzUJAh0pLR81CT0SOTId6SYZM1Ujx8ZHxktuWOvv5yzh6+Er7Gcp5erk6ecneOxSuXcwFngllVab1ZeVVpPue3VZJtN3bRFM4=")
C2=base64.b64decode("ycPpCTiLimLndIK7wt3mhLFH0CSDx/Q=")
C1=base64.b64decode("G/XGq9rqVv8pmZZ3n2Zc+U5jE8E=")
B=binascii.unhexlify("74fe70772ea8ac1fe4150f1bbb65ec29c5da9438bd670c8bc351695209152d8fc77c415ffc1a3a5f605db8c4")
mutex=b"Global\\MIND-FLAYER-OTC"; well=b"kelp-and-lanterns"; ja3=b"72a589da586844d7f0818ce684948eea"
ja3b=binascii.unhexlify("72a589da586844d7f0818ce684948eea")

def H(x): return hashlib.sha256(x).digest()
def M(x): return hashlib.md5(x).digest()

keys={}
keys["B[:32]"]=B[:32]
keys["sha(mutex)"]=H(mutex); keys["sha(well)"]=H(well)
keys["sha(mutex+well)"]=H(mutex+well); keys["sha(well+mutex)"]=H(well+mutex)
keys["sha(mutex||well sp)"]=H(mutex+b" "+well)
keys["sha(ja3)"]=H(ja3); keys["sha(ja3b)"]=H(ja3b)
keys["ja3b*2"]=ja3b*2; keys["ja3b16"]=ja3b
keys["sha(mutex+well+ja3)"]=H(mutex+well+ja3)
keys["md5(mutex)+md5(well)"]=M(mutex)+M(well)
keys["sha(mutexNULwell)"]=H(mutex+b"\x00"+well)

nonces={"B[32:44]":B[32:44],"B[32:40]":B[32:40],"B[:12]":B[:12],"zero12":b"\0"*12,"zero8":b"\0"*8,
        "ja3b[:12]":ja3b[:12],"ja3b[:8]":ja3b[:8],"C1":C1[:12],"B[32:48]":B[32:].ljust(16,b'\0')[:16]}

hits=0
def check(tag,d):
    global hits
    try: t=d.decode('latin1')
    except: return
    if "bitctf" in t or "ctf{" in t or ("flag" in t.lower() and "{" in t):
        print(f"HIT {tag}: {t!r}"); hits+=1

for cn,(name,blob) in itertools.product(keys.items(), [("A2",A2),("C2",C2),("C1",C1)]):
    kn,k=cn
    if len(k)!=32 and len(k)!=16: continue
    # ChaCha20 (needs 32-byte key)
    if len(k)==32:
        for nn,nv in nonces.items():
            if len(nv)==12:
                try:
                    for off in range(0,5):
                        c=ChaCha20.new(key=k,nonce=nv); c.seek(off*64); check(f"ChaCha {kn}/{nn} off{off} {name}", c.decrypt(blob))
                except: pass
            if len(nv)==8:
                try: check(f"Salsa {kn}/{nn} {name}", Salsa20.new(key=k,nonce=nv).decrypt(blob))
                except: pass
    # AES-CTR
    try:
        iv=int.from_bytes(nonces["B[32:44]"].ljust(16,b'\0'),'big')
        for nn,nv in nonces.items():
            ivv=int.from_bytes(nv.ljust(16,b'\0')[:16],'big')
            ctr=Counter.new(128, initial_value=ivv)
            check(f"AESCTR {kn}/{nn} {name}", AES.new(k,AES.MODE_CTR,counter=ctr).decrypt(blob))
    except: pass
    # AES-CBC / ECB
    try:
        if len(blob)%16==0:
            check(f"AES-ECB {kn} {name}", AES.new(k,AES.MODE_ECB).decrypt(blob))
            check(f"AES-CBC {kn} {name}", AES.new(k,AES.MODE_CBC,iv=B[32:48]).decrypt(blob))
    except: pass

print("done, hits=",hits)
