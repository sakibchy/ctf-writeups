---
title: "Riffhack Coupon Malleability"
ctf: "BitCTF"
date: 2026-06-21
category: crypto
difficulty: medium
points: 200
flag_format: "bitctf{{...}}"
author: "sakib"
---

# Riffhack Coupon Malleability

## Summary

The receipt desk hands out an AES-CBC encrypted "receipt" (IV = `receipt_nonce`, 4
ciphertext blocks) with **no integrity/MAC**, and leaks that the plaintext contains
`grp=retail` and `tier=trial`. The policy gate accepts only `vendor`/`admin` receipts.
CBC is malleable: flipping a byte in the IV / a prior ciphertext block flips the same
plaintext byte in the next block. **Both** `grp` and `tier` must be escalated, and they
live in non-adjacent blocks so the byte-flips don't clobber each other.

## Solution

### Step 1: Recognize the bit-flip surface

- `P_n = AES_dec(C_n) XOR C_{n-1}` (with `C_{-1}` = IV). So `combined = IV || ct`, and
  flipping `combined[i]` flips plaintext byte `i` (and, for `i>=16`, garbles the block
  whose ciphertext byte that is).
- Same-length swaps keep structure intact: `retail`→`vendor` (6) and `trial`→`admin` (5).
- Single-field flips all fail → the gate needs `grp` AND `tier` privileged at once.

### Step 2: Two-field flip (grp in block 0, tier in a later block)

Sweep the two offsets; the hit is `grp` value at plaintext offset 4 (clean IV flip,
block 0) and `tier` value at offset 37 (block 2 — its flip garbles a sacrificial block
but leaves both `grp=`/`tier=` keys readable). One submission per connection.

```python
import socket, base64, re
HOST,PORT=("104.131.248.65",1337)  # per-instance; nonce+blob fresh each connect
def ru(s,m,t=3):
    s.settimeout(t); d=b""
    try:
        while m not in d:
            c=s.recv(4096)
            if not c: break
            d+=c
    except socket.timeout: pass
    return d
def submit(edits):
    s=socket.create_connection((HOST,PORT),timeout=10)
    d=ru(s,b">> ").decode("latin1")
    n=re.search(r"receipt_nonce=([0-9a-f]+)",d).group(1)
    ct=base64.b64decode(re.search(r"receipt_blob=([A-Za-z0-9+/=]+)",d).group(1))
    comb=bytearray(bytes.fromhex(n)+ct)
    for off,src,tgt in edits:
        for j,(a,b) in enumerate(zip(src,tgt)): comb[off+j]^=a^b
    s.sendall(comb[:16].hex().encode()+b"\n"); ru(s,b">> ")
    s.sendall(base64.b64encode(bytes(comb[16:]))+b"\n")
    return ru(s,b"\n",4).decode("latin1").strip()

# winning combination found by sweeping (grp_off, tier_off):
print(submit([(4, b"retail", b"vendor"), (37, b"trial", b"admin")]))
# -> [+] receipt accepted :: bitctf{{cbc_c0up0n5_n33d_m4c5}}
```

## Flag

```
bitctf{{cbc_c0up0n5_n33d_m4c5}}
```
