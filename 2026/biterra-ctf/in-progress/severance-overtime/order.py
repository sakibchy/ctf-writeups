import base64, binascii
from Crypto.Cipher import ChaCha20, Salsa20, AES
from Crypto.Util import Counter

A2=base64.b64decode("T6ucYf2aZ4VlxcLDROZCxEa7QzrlwjhGYeVmHR/9eDF906DzUJAh0pLR81CT0SOTId6SYZM1Ujx8ZHxktuWOvv5yzh6+Er7Gcp5erk6ecneOxSuXcwFngllVab1ZeVVpPue3VZJtN3bRFM4=")
A1=base64.b64decode("T+06+my89Xc7sdaIZUXqJmsy9gzuND8pd4umUh5erOJWBX6urm1SxohY2fXMS6cIv1SWMJtWiApLj5jq0cVORfDEDOMHJoRn+bG2T0cfilSjdX6FRrBGd0giVIpkHQllpL/G7usg8Q1n9ZX+D/mdeWxVnAD68j24ZvJ6FozO/d3XTG+YoVjELU1dpICg6OcEYABS4f784nFeox3n5JloU1mGPGJ87573+Nwotm52pQ==")
C2=base64.b64decode("ycPpCTiLimLndIK7wt3mhLFH0CSDx/Q=")
C1=base64.b64decode("G/XGq9rqVv8pmZZ3n2Zc+U5jE8E=")
B=binascii.unhexlify("74fe70772ea8ac1fe4150f1bbb65ec29c5da9438bd670c8bc351695209152d8fc77c415ffc1a3a5f605db8c4")
key=B[:32]; nonce=B[32:44]; nonce8=B[32:40]

def show(tag,d):
    t="".join(chr(c) if 32<=c<127 else "." for c in d)
    star=" ***" if ("bitctf" in t or "ctf{" in t) else ""
    print(f"{tag}: {t}{star}")

print("== ChaCha20 byte-seek (continuous keystream, C after A) ==")
for label,A,C in [("served",A2,C2),("local",A1,C1)]:
    for off in [len(A), len(A)+len(B), 0, 64, 128, len(A)-len(C)]:
        c=ChaCha20.new(key=key,nonce=nonce); 
        try: c.seek(off)
        except Exception as e: print("seek err",e); continue
        show(f"  {label} C @ks{off}", c.decrypt(C))
    # also A after C
    cc=ChaCha20.new(key=key,nonce=nonce); cc.seek(len(C)); show(f"  {label} A @ks{len(C)}", cc.decrypt(A)[:40])

print("== also try nonce=B[32:44] but key/nonce swapped roles, and A then C both decrypted from one stream ==")
for label,A,C in [("served",A2,C2),("local",A1,C1)]:
    c=ChaCha20.new(key=key,nonce=nonce)
    da=c.decrypt(A)   # consumes len(A) keystream
    dc=c.decrypt(C)   # continues
    show(f"  {label} A(stream)", da[:50]); show(f"  {label} C(stream-cont)", dc)

print("== Salsa20 continuous ==")
for label,A,C in [("served",A2,C2),("local",A1,C1)]:
    s=Salsa20.new(key=key,nonce=nonce8); s.decrypt(A); show(f"  {label} C salsa-cont", s.decrypt(C))
