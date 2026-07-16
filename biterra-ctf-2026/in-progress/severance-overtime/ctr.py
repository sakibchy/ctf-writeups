import base64, binascii
from Crypto.Cipher import ChaCha20, Salsa20
A2=base64.b64decode("T6ucYf2aZ4VlxcLDROZCxEa7QzrlwjhGYeVmHR/9eDF906DzUJAh0pLR81CT0SOTId6SYZM1Ujx8ZHxktuWOvv5yzh6+Er7Gcp5erk6ecneOxSuXcwFngllVab1ZeVVpPue3VZJtN3bRFM4=")
C2=base64.b64decode("ycPpCTiLimLndIK7wt3mhLFH0CSDx/Q=")
C1=base64.b64decode("G/XGq9rqVv8pmZZ3n2Zc+U5jE8E=")
A1=base64.b64decode("T+06+my89Xc7sdaIZUXqJmsy9gzuND8pd4umUh5erOJWBX6urm1SxohY2fXMS6cIv1SWMJtWiApLj5jq0cVORfDEDOMHJoRn+bG2T0cfilSjdX6FRrBGd0giVIpkHQllpL/G7usg8Q1n9ZX+D/mdeWxVnAD68j24ZvJ6FozO/d3XTG+YoVjELU1dpICg6OcEYABS4f784nFeox3n5JloU1mGPGJ87573+Nwotm52pQ==")
B=binascii.unhexlify("74fe70772ea8ac1fe4150f1bbb65ec29c5da9438bd670c8bc351695209152d8fc77c415ffc1a3a5f605db8c4")
key=B[:32]; nonce8=B[32:40]; ctr4=B[40:44]
def show(t,d):
    s="".join(chr(c) if 32<=c<127 else "." for c in d)
    star=" <<<" if ("bitctf" in s or "ctf{" in s or "flag" in s.lower()) else ""
    print(f"{t}: {s}{star}")
print("key",key.hex(),"nonce8",nonce8.hex(),"ctr4",ctr4.hex())
for endian in ("little","big"):
    ic=int.from_bytes(ctr4,endian)
    print(f"\n-- ChaCha20(8B nonce) initial_counter={ic} ({endian}) --")
    for name,blob in [("A2",A2),("C2",C2),("C1",C1),("A1",A1[:107])]:
        try:
            c=ChaCha20.new(key=key,nonce=nonce8); c.seek(ic*64); show(f"  {name}", c.decrypt(blob))
        except Exception as e: print("  err",e)
    print(f"-- Salsa20 nonce8 ctr={ic} ({endian}) --")
    for name,blob in [("A2",A2),("C2",C2),("C1",C1)]:
        try:
            s=Salsa20.new(key=key,nonce=nonce8); 
            # Salsa20 has no seek in pycryptodome easily; emulate by discarding ic*64 bytes
            if ic*64 < 100000: s.decrypt(b"\x00"*(ic*64)); show(f"  {name}", s.decrypt(blob))
        except Exception as e: print("  err",e)
# also try counter as block index but nonce=B[32:44] (12B IETF) with seek
print("\n-- ChaCha20 IETF nonce12, seek byte offsets from ctr4 --")
for endian in ("little","big"):
    ic=int.from_bytes(ctr4,endian)
    c=ChaCha20.new(key=key,nonce=B[32:44]); 
    try:
        c.seek((ic%64)* (1)); pass
    except: pass
