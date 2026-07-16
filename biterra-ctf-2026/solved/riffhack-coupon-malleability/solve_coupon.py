import socket, base64, re, time
HOST,PORT=("104.131.248.65",1337)
def ru(s,m,t=3):
    s.settimeout(t); d=b""
    try:
        while m not in d:
            c=s.recv(4096)
            if not c: break
            d+=c
    except socket.timeout: pass
    return d
def rall(s,t=3):
    s.settimeout(t); d=b""
    try:
        while True:
            c=s.recv(4096)
            if not c: break
            d+=c
    except socket.timeout: pass
    return d
def submit(edits):  # edits: list of (off, src, tgt)
    s=socket.create_connection((HOST,PORT),timeout=10)
    d=ru(s,b">> ").decode(errors="replace")
    m=re.search(r"receipt_nonce=([0-9a-f]+)",d)
    if not m: s.close(); return "RL"
    n=m.group(1); ct=base64.b64decode(re.search(r"receipt_blob=([A-Za-z0-9+/=]+)",d).group(1))
    comb=bytearray(bytes.fromhex(n)+ct)
    for off,src,tgt in edits:
        delta=bytes(a^b for a,b in zip(src,tgt))
        for j in range(len(delta)): comb[off+j]^=delta[j]
    s.sendall(comb[:16].hex().encode()+b"\n"); ru(s,b">> ")
    s.sendall(base64.b64encode(bytes(comb[16:]))+b"\n")
    return (rall(s).decode(errors="replace").strip()); 

found=False
for g in [4,8,0]:
    for t in range(11,53):
        r=submit([(g,b"retail",b"vendor"),(t,b"trial",b"admin")])
        if r=="RL": time.sleep(2.5); r=submit([(g,b"retail",b"vendor"),(t,b"trial",b"admin")])
        if r and "rejected" not in r:
            print(f"*** g{g} t{t}: {r}", flush=True)
            if re.search(r"\{[^}]*\}", r): print("FLAG", r, flush=True); found=True; break
        time.sleep(0.35)
    if found: break
print("DONE", flush=True)
