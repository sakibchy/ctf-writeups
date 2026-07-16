# Biterra CTF — Unsolved Challenges Summary

This document outlines the context, findings, hints, progress, and immediate next steps for the remaining unsolved challenges in the Biterra CTF. Use this reference to coordinate efforts and resume exploitation.

---

## 1. Jedi Archive Cube Forgery
* **Category:** Cryptography (Hard)
* **Score:** 300
* **Target Service:** `107.170.45.38:5000` (Flask app)
* **Endpoints:**
  * `GET /pubkey` &rarr; Returns `{e: 3, n: <1024-bit modulus>}`
  * `POST /issue {callsign}` &rarr; Signs a deterministic, compact JSON manifest.
  * `POST /dock {token}` &rarr; Verifies manifest structure first, then signature.

### Findings & Analysis
1. **Signature Structure:** `/issue` produces a standard PKCS#1 v1.5 / SHA-256 signature:
   $$s^3 \pmod n == 0001\text{FF}\dots\text{74}00 \mathbin{\Vert} \text{ASN.1(SHA-256)} \mathbin{\Vert} \text{SHA-256(msg)}$$
2. **The Discrepancy:** The endpoint `/dock` **rejects** valid tokens issued by `/issue` (returns `signature invalid`). This proves `/dock` is *not* using a standard PKCS#1 v1.5 verification over the compact JSON representation.
3. **Bleichenbacher Forgery Limits:** At $e=3$ and a $1024$-bit modulus, a standard Bleichenbacher forgery is mathematically impossible because the garbage window (73 bytes) is too small to fit the cube-root range constraints ($3 \cdot s^2 \approx 2^{673.6}$). 
4. **Attempted Forgeries:** 
   * Swept through md5, sha1, sha224, sha256, sha3_256, blake2s, ripemd160.
   * Tried various JSON representations (spaced, sorted, value-joined, base64-swapped).
   * Implemented a **two-ended (BERserk-style) forger** to fix both high-order and low-order bytes simultaneously (feasible since low + high bits $\le 341$ bits), but all were rejected.

### Official Hint
> "Don't just stare at the public key. Compare what the service issues to what it actually accepts, and pay close attention to how much of an RSA signature really seems to matter."

### Blocker / Next Steps
* The verifier likely ignores most of the recovered block or uses a custom (lenient) check. Without access to the source code or binary, black-box guess-and-check is exhausted. 
* **Action:** Review the challenge handout or source code if available to pinpoint the verification routine.

---

## 2. Severance Overtime Memory Parasite
* **Category:** Forensics (Hard)
* **Score:** 275
* **Target Service:** `http://162.243.127.250:5000` (Flask app, read-only)
* **Endpoints:**
  * `GET /download/lumon_overtime.mem` &rarr; Serves a 1296-byte memory dump.

### Findings & Analysis
1. **Two Dump Variants:**
   * **Local** `lumon_overtime.mem` (7.4KB, contains decoy haystacks).
   * **Served** `served.mem`/`live_new.mem` (1.3KB, cleaner).
2. **Buffer Alignment:** Both dumps contain three core buffers:
   * **Buffer A** (Clipboard): `OT_STAGE1` (local, 175B base64) / `MDR_REC_A` (served, 107B base64). **Differ across captures.**
   * **Buffer B** (Relay): `OT_STAGE2` / `MDR_REC_B` (hex, 44B). **Identical across captures.**
   * **Buffer C** (Route Mask): `OT_STAGE3` (local, 20B base64) / `MDR_REC_C` (served, 23B base64). **Differ across captures.**
3. **Constants:**
   * Mutex: `Global\MIND-FLAYER-OTC`
   * Wellness Profile: `kelp-and-lanterns`
   * JA3 Hash: `72a589da586844d7f0818ce684948eea`
4. **Encryption Scheme:** Standard stream cipher decryptions (ChaCha20, Salsa20, AES-CTR) with `B[:32]` (key) and `B[32:44]` (nonce) fail to yield plaintexts directly.

### Progress & Leads
* **Many-Time Pad (MTP):** Since Buffer B (key/nonce material) is identical between captures, the keystreams are reused. 
* XORing the ciphertexts eliminates the keystream:
  $$A_1 \oplus A_2 = P_1 \oplus P_2$$
  $$C_1 \oplus C_2 = P_{C1} \oplus P_{C2}$$
* Script `solve.py` successfully computes $A_1 \oplus A_2$ and $C_1 \oplus C_2$.

### Official Hint
> "Treat the dump like real triage rather than a puzzle export. The useful residue is split across several buffers, and the right decoding order is something you have to infer."

### Blocker / Next Steps
1. **Crib-drag on XORed buffers:** Perform a deeper crib-drag on $C_1 \oplus C_2$ and $A_1 \oplus A_2$ guessing common strings (`bitctf{`, `flag`, JSON keys) to recover portions of the plaintext and ultimately the keystream.
2. **Order of Operations:** Determine if decrypting one buffer gives the key/nonce for the next.

---

## 3. Helicarrier Breach
* **Category:** Web Exploitation (Medium)
* **Score:** 200
* **Target Service:** `https://world-17290c2e536647d9862eff5aa3-b5tjy.ondigitalocean.app/`

### Findings & Analysis
1. **Vulnerability:** Spring4Shell (CVE-2022-22965) data-binding exploit allows manipulation of Tomcat's `AccessLogValve` properties to write files to the webroot.
2. **Progress:** Successfully wrote shells (e.g. `shell_pwn.jsp`) to `webapps/ROOT/`, but ran into blockers:
   * Cloudflare strips custom HTTP headers (`suffix`/`c2`) used in payloads.
   * Double quotes in Java payloads get escaped by the backend, breaking JSP compilation.
   * Mangled `%` syntax broke the valve writer, locking the output log prefix.

### Blocker / Next Steps
* The exploit script `/tmp/s4s2.py` is ready. 
* **Payload Workaround:** To bypass quote-escaping issues completely, use:
  ```bash
  suffix = <%
  c2     = =System.getenv("FLAG")%>
  ```
  This writes `<%=System.getenv("FLAG")%>` directly without quotes or file paths, avoiding parser compilation errors. Run this on a freshly spawned instance before the valve is dirtied.

### Official Hint
> "Spring's data-binding is very flexible — it can reach further into the JVM runtime than you might expect. Think about what a Tomcat access-log can write to disk."

---

## 4. Biterra Photobooth
* **Category:** Misc (Medium)
* **Score:** 150
* **Target Service:** `https://world-b05ea68d83884eed8e54eb1f68-dlpv9.ondigitalocean.app/`

### Findings & Analysis
1. **Vulnerability:** ImageMagick 7 RCE/LFI via vector formats (MVG/MSL/SVG).
2. **File System Intel:** `/flag` and `/app/flag` exist on the box. The font `/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf` is present.
3. **Font Blocker:** The `label:@/flag` and `caption:@/flag` coders read the flag contents successfully, but crash with `unable to read font ''` because `image_info->font` is empty. The standard MVG `font` primitive does *not* propagate to the coders.
4. **MSL Coder:** Magick Scripting Language (MSL) can set the font/size attributes explicitly (e.g., `<read font="..." size="..."/>`). However, invoking MSL requires reading a script from disk (`image over 0,0 'msl:path'`). 

### Official Hint
> "Legacy image processors often understand far more than PNG and JPEG. If the booth hands your upload straight to a renderer, think about formats that behave more like instructions than pixels."

### Leads & Next Steps
* **Gallery 2-step:** The `/photobooth/submit` endpoint with `consent=true` saves uploads. However, they are deleted post-request.
* **Goal:** Find a persistent path to plant an MSL script, or leak the exact filename of the gallery submission. Once written, run `image over 0,0 'msl:<persistent_path>'` to render `/flag` using the DejaVu font.

---

## 5. Riffhack Coupon Malleability
* **Category:** Cryptography (Medium)
* **Score:** 100
* **Target Service:** `45.55.237.188:1337`

### Findings & Analysis
1. **Vulnerability:** AES-CBC bit-flipping attack.
2. **Concept:** Flipping byte $i$ of ciphertext block $k-1$ (or the IV) directly flips byte $i$ of plaintext block $k$ during decryption, corrupting block $k-1$ into garbage.

### Official Hint
> "CBC decryption XORs each previous block into the next plaintext block. Remember that the IV is the previous block for block one."

### Blocker / Next Steps
* **Connectivity Issue:** The service IP `45.55.237.188:1337` is currently timing out.
* **Action:** Verify the target host status (check for IP rotations, firewall rules, or VPN requirements). Once connection is established, obtain a valid coupon token, calculate the XOR difference, alter the IV/ciphertext, and submit the modified coupon to the verifier.

