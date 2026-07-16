import base64, binascii, hashlib
A2=base64.b64decode("T6ucYf2aZ4VlxcLDROZCxEa7QzrlwjhGYeVmHR/9eDF906DzUJAh0pLR81CT0SOTId6SYZM1Ujx8ZHxktuWOvv5yzh6+Er7Gcp5erk6ecneOxSuXcwFngllVab1ZeVVpPue3VZJtN3bRFM4=")
A1=base64.b64decode("T+06+my89Xc7sdaIZUXqJmsy9gzuND8pd4umUh5erOJWBX6urm1SxohY2fXMS6cIv1SWMJtWiApLj5jq0cVORfDEDOMHJoRn+bG2T0cfilSjdX6FRrBGd0giVIpkHQllpL/G7usg8Q1n9ZX+D/mdeWxVnAD68j24ZvJ6FozO/d3XTG+YoVjELU1dpICg6OcEYABS4f784nFeox3n5JloU1mGPGJ87573+Nwotm52pQ==")
B=binascii.unhexlify("74fe70772ea8ac1fe4150f1bbb65ec29c5da9438bd670c8bc351695209152d8fc77c415ffc1a3a5f605db8c4")
mutex=b"Global\\MIND-FLAYER-OTC"; well=b"kelp-and-lanterns"; ja3b=binascii.unhexlify("72a589da586844d7f0818ce684948eea")
# B hash check
print("B[:32]      =", B[:32].hex())
for nm,v in [("sha(mu+we)",mutex+well),("sha(we+mu)",well+mutex),("sha(mu)",mutex),("sha(we)",well),("sha(mu:we)",mutex+b":"+well),("sha(mu|we)",mutex+b"|"+well)]:
    h=hashlib.sha256(v).hexdigest(); print(f"{nm:12}=", h, "<-- MATCH" if h==B[:32].hex() else "")
print("B[32:44]    =", B[32:44].hex(), "  ja3b:", ja3b.hex())

X=bytes(a^b for a,b in zip(A1,A2))
# freq weight: common chars high
import collections
common=" etaoinshrdlcumwfgypbvkjxqz0123456789{}\":,._-/ETAOINSHRDLCUMWFGYPBVKJXQZ"
w={c:len(common)-i for i,c in enumerate(common)}
def cw(o): return w.get(chr(o),0)
p1=bytearray(); p2=bytearray()
for x in X:
    best=None
    for a in range(32,127):
        b=a^x
        if 32<=b<127:
            sc=cw(a)+cw(b)
            if best is None or sc>best[0]: best=(sc,a,b)
    if best: p1.append(best[1]); p2.append(best[2])
    else: p1.append(46); p2.append(46)
print("\nP1 guess:", p1.decode("latin1"))
print("P2 guess:", p2.decode("latin1"))
