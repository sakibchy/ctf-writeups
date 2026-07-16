import base64, binascii, itertools
from Crypto.Cipher import ChaCha20, Salsa20, AES
from Crypto.Util import Counter

A2=base64.b64decode("T6ucYf2aZ4VlxcLDROZCxEa7QzrlwjhGYeVmHR/9eDF906DzUJAh0pLR81CT0SOTId6SYZM1Ujx8ZHxktuWOvv5yzh6+Er7Gcp5erk6ecneOxSuXcwFngllVab1ZeVVpPue3VZJtN3bRFM4=")
A1=base64.b64decode("T+06+my89Xc7sdaIZUXqJmsy9gzuND8pd4umUh5erOJWBX6urm1SxohY2fXMS6cIv1SWMJtWiApLj5jq0cVORfDEDOMHJoRn+bG2T0cfilSjdX6FRrBGd0giVIpkHQllpL/G7usg8Q1n9ZX+D/mdeWxVnAD68j24ZvJ6FozO/d3XTG+YoVjELU1dpICg6OcEYABS4f784nFeox3n5JloU1mGPGJ87573+Nwotm52pQ==")
C2=base64.b64decode("ycPpCTiLimLndIK7wt3mhLFH0CSDx/Q=")
C1=base64.b64decode("G/XGq9rqVv8pmZZ3n2Zc+U5jE8E=")
B=binascii.unhexlify("74fe70772ea8ac1fe4150f1bbb65ec29c5da9438bd670c8bc351695209152d8fc77c415ffc1a3a5f605db8c4")
key=B[:32]; nonce12=B[32:44]; nonce8=B[32:40]
print(f"lens A2={len(A2)} A1={len(A1)} C2={len(C2)} C1={len(C1)} B={len(B)}")

def pr(tag,b):
    txt="".join(chr(c) if 32<=c<127 else "." for c in b)
    if "bitctf" in txt or "ctf{" in txt or "flag" in txt.lower():
        print(f"  *** {tag}: {txt}")
    return txt

def ks_chacha(counter):
    c=ChaCha20.new(key=key,nonce=nonce12)
    if counter: c.seek(counter*64)
    return c

print("\n== direct decrypt (have key+nonce) ==")
for off in range(0,4):
    for name,blob in [("A2",A2),("C2",C2),("A1",A1),("C1",C1)]:
        try:
            d=ks_chacha(off).decrypt(blob)
            t=pr(f"ChaCha20 ctr={off} {name}",d)
            if off==0: print(f"  ChaCha ctr0 {name}: {t[:60]}")
        except Exception as e: pass

# Salsa20 (8-byte nonce)
print("\n== Salsa20 (nonce8) ==")
for name,blob in [("A2",A2),("C2",C2),("C1",C1),("A1",A1)]:
    d=Salsa20.new(key=key,nonce=nonce8).decrypt(blob); print(f"  Salsa {name}: {pr('Salsa '+name,d)[:60]}")

# AES-CTR
print("\n== AES-CTR (iv=nonce12+? ) ==")
for name,blob in [("A2",A2),("C2",C2),("C1",C1),("A1",A1)]:
    ctr=Counter.new(128, initial_value=int.from_bytes(B[32:44].ljust(16,b'\0'),'big'))
    d=AES.new(key,AES.MODE_CTR,counter=ctr).decrypt(blob); print(f"  AESCTR {name}: {pr('AESCTR '+name,d)[:50]}")

# two-time-pad
print("\n== two-time-pad A1^A2 / C1^C2 ==")
xa=bytes(x^y for x,y in zip(A1,A2)); print("A1^A2:",xa.hex()[:80])
xc=bytes(x^y for x,y in zip(C1,C2)); print("C1^C2:",xc.hex(), " ascii-ish:", "".join(chr(c) if 32<=c<127 else '.' for c in xc))

# crib drag on C1^C2 (short, likely flag vs other)
print("\n== crib-drag C1^C2 ==")
for crib in [b"bitctf{",b"flag",b"overtime",b"session",b"clearance",b"MIND-FLAYER",b'{"',b"kelp"]:
    for i in range(0,len(xc)-len(crib)+1):
        out=bytes(xc[i+j]^crib[j] for j in range(len(crib)))
        if all(32<=c<127 for c in out):
            print(f"   C off{i} crib {crib} -> {out}")
