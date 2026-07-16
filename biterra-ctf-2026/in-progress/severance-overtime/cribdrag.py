import base64, binascii
A2=base64.b64decode("T6ucYf2aZ4VlxcLDROZCxEa7QzrlwjhGYeVmHR/9eDF906DzUJAh0pLR81CT0SOTId6SYZM1Ujx8ZHxktuWOvv5yzh6+Er7Gcp5erk6ecneOxSuXcwFngllVab1ZeVVpPue3VZJtN3bRFM4=")
A1=base64.b64decode("T+06+my89Xc7sdaIZUXqJmsy9gzuND8pd4umUh5erOJWBX6urm1SxohY2fXMS6cIv1SWMJtWiApLj5jq0cVORfDEDOMHJoRn+bG2T0cfilSjdX6FRrBGd0giVIpkHQllpL/G7usg8Q1n9ZX+D/mdeWxVnAD68j24ZvJ6FozO/d3XTG+YoVjELU1dpICg6OcEYABS4f784nFeox3n5JloU1mGPGJ87573+Nwotm52pQ==")
C2=base64.b64decode("ycPpCTiLimLndIK7wt3mhLFH0CSDx/Q=")
C1=base64.b64decode("G/XGq9rqVv8pmZZ3n2Zc+U5jE8E=")
X=bytes(a^b for a,b in zip(A1,A2))   # = P1^P2 if keystream reused
print("A1^A2 len", len(X))

def printable(b): return all(32<=c<127 or c in (9,10,13) for c in b)
cribs=[b"bitctf{{", b"bitctf{", b"flag", b"FLAG", b'{"flag"', b'"flag":"', b"overtime",
       b"session", b"clearance", b"MIND-FLAYER", b"kelp", b"lantern", b"wellness", b"mutex",
       b'{"', b'":"', b'","', b"token", b"key", b"nonce", b"user", b"agent", b"id=", b"==",
       b"http", b"riffhack", b"lumon", b"Lumon", b"OT-", b"stage", b"receipt", b"parasite"]
print("\n== crib-drag A1^A2 (shows the OTHER plaintext where crib placed) ==")
for crib in cribs:
    for i in range(len(X)-len(crib)+1):
        out=bytes(X[i+j]^crib[j] for j in range(len(crib)))
        if printable(out) and sum(1 for c in out if 65<=c<123 or c==32)>=len(crib)-1:
            print(f"  crib {crib!r:20} @ {i:3} -> other={out!r}")

# space-xor map: positions where X^0x20 is a letter => one plaintext has space there
print("\n== space map (S=space in one PT) ==")
m="".join("S" if (65<=(c^0x20)<=90 or 97<=(c^0x20)<=122) else ("." if c==0 else "?") for c in X)
print(m)

# also C1^C2
XC=bytes(a^b for a,b in zip(C1,C2))
print("\n== C1^C2 crib-drag ==")
for crib in cribs:
    for i in range(len(XC)-len(crib)+1):
        out=bytes(XC[i+j]^crib[j] for j in range(len(crib)))
        if printable(out):
            print(f"  C crib {crib!r:18} @ {i} -> {out!r}")
