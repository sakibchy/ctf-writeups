# Severance Overtime Memory Parasite — resume notes

_Updated 2026-06-20._

## Service (read-only)
- Live: `http://162.243.127.250:5000` (prev dead: 159.203.120.126, 167.99.51.176, 161.35.62.7).
- `GET /` → JSON relay message; `GET /download/lumon_overtime.mem` → the 1296-byte served dump.
- **No submit/verify endpoint** (all 404; `POST /` → 405). So the flag is recovered purely by decoding the dump — "submit for verification" is flavor.

## Files (in this folder)
- `served.mem` == `live_new.mem` == the served dump (1296B, MDR_REC_A/B/C). **Stable** — same A/B/C across fetches now.
- `lumon_overtime.mem` (7453B) = the **other** capture (OT_STAGE1/2/3 + big decoy haystacks + the mutex/wellness values).

## The three buffers
| Buffer | served (MDR_REC) | local (OT_STAGE) | encoding | decoded len |
|---|---|---|---|---|
| A clipboard cache | MDR_REC_A | OT_STAGE1 | base64 | **107B** (served) / **175B** (local) — DIFFER |
| B relay handoff | MDR_REC_B | OT_STAGE2 | hex | **44B** — **IDENTICAL in both** |
| C route mask | MDR_REC_C | OT_STAGE3 | base64 | **23B** (served) / **20B** (local) — DIFFER |

Decoded (served):
```
A2 = 4fab9c61fd9a678565c5c2c344e642c446bb433ae5c2384661e5661d1ffd78317dd3a0f3509021d292d1f35093d1239321de92619335523c7c647c64b6e58ebefe72ce1ebe12bec6729e5eae4e9e72778ec52b9773016782595569bd597955693ee7b755926d3776d114ce
B  = 74fe70772ea8ac1fe4150f1bbb65ec29c5da9438bd670c8bc351695209152d8f c77c415ffc1a3a5f605db8c4   (B[:32]=key, B[32:44]=nonce)
C2 = c9c3e909388b8a62e77482bbc2dde684b147d02483c7f4
A1(local,175B) = 4fed3afa6cbcf5773bb1d6886545ea266b32f60cee343f29778ba6521e5eace2...  (see lumon_overtime.mem)
C1(local,20B)  = 1bf5c6abdaea56ff299996779f665cf94e6313c1
```

## Hints
- In-file triage note: *"residue survived in clipboard cache, relay handoff, and route mask buffers"* and *"the handoff key still reflects mutex before wellness"* → **B is the key**; split `B[:32]` (key) + `B[32:44]` (nonce). mutex=`Global\MIND-FLAYER-OTC`, wellness=`kelp-and-lanterns`, ja3=`72a589da586844d7f0818ce684948eea`.
- **User hint:** "Treat the dump like real triage rather than a puzzle export. The useful residue is split across several buffers, and **the right decoding order is something you have to infer.**"

## Tried this session (no flag yet)
- Role-assignment brute: every {A,B,C}→{key,nonce,ct} × ChaCha20 / AES-CTR / Salsa20 / AES-GCM / ChaCha20-Poly1305, with key candidates (B[:32], sha256(mutex/well combos, mutex-before-wellness), ja3×2, sha256(ja3)) and nonce candidates (B[32:44], C[:12], etc.), plus post-XOR with C/B/A/mutex/well. **0 hits.**
- AEAD with **tag/nonce sourced from C and B** (route-mask-as-GCM-tag), AAD ∈ {none,mutex,well,mutex+well,ja3}. **0 verified.**
- Eyeballed ChaCha20/AES-CTR/Salsa20 decrypts of A and "C = encrypted flag (C XOR keystream)" — all garbage.
- (Prior sessions ruled out the broad AEAD/stream/XOR space — see `../../docs/WALKTHROUGH.md` Severance section.)

## MOST PROMISING LEAD — nonce reuse / many-time-pad ⭐ (resume here)
Because **B (key+nonce) is byte-identical across the two captures**, if A is stream-encrypted with key=`B[:32]`/nonce=`B[32:44]`, then **A1 and A2 share a keystream** → `A1 XOR A2 = P1 XOR P2` (classic two-time-pad).
- Computed `A1[:107] XOR A2`: only ONE zero byte (position 0) → plaintexts are NOT identical (different sessions), but position-0 equal.
- `A1^A2` hex: `0046a69b912692f25e74144b21a3a8e2...` (see script). ~43% of bytes < 0x60 (consistent with ascii^ascii).
- Crib-drag of `{"`, `FLAG`, `bitctf{`, `overtime`, `session`, `MIND-FLAYER` etc. — no clean readable window yet, but the search was shallow.

### Next steps to try
1. **Deeper crib-drag** on `A1 XOR A2`: longer/space-aware cribs (leading space `" the"`, `"_session"`, JSON keys like `"flag":"`, `"clearance":`), and the space-XOR trick (XOR with 0x20 reveals letter case of the other plaintext) to map which regions are text.
2. Same many-time-pad on **C1 XOR C2** (20B vs 23B) — C ("route mask") may also be keystream-reused; the flag could live in C.
3. Consider the keystream might align differently (A and C encrypted at different **counter offsets** of the same ChaCha20 stream). If so, recover keystream from one known plaintext region and apply to the others.
4. The "decoding order to infer" may mean: recover keystream from A1⊕A2 cribs, then use it to decrypt A2 (or C2) fully → flag.
5. If two-time-pad on A doesn't pan out, revisit whether the nonce is `B[32:40]` (8B, Salsa/ChaCha-orig) + 4B counter, which also implies reuse.

## SESSION 2026-06-21 (new IP 162.243.103.178:5000) — more dead ends on direct crypto
- Re-fetched served dump (stable: A=107B,B=44B,C2=23B). Local OT_STAGE1/2/3 same as before. Full local dump
  also has process list (ot_kernel_helper.exe pid=7421, RWX region), persistence note (HKCU\Software\Lumon\
  Overtime), C2 beacon `10.13.37.44->198.51.100.77:443`, ja3=72a589da586844d7f0818ce684948eea (16B md5-like).
- Brute (brute.py): keys ∈ {B[:32], sha256(mutex/well/ja3 combos), md5s, ja3 bytes} × nonces × {ChaCha20(off0-4),
  Salsa20, AES-CTR, AES-CBC/ECB} on A2/C2/C1 → **0 hits** for "bitctf".
- "decoding order" idea = continuous keystream (C after A at byte offset len(A)): tried ChaCha20 byte-seek
  to len(A)=107(served)/175(local), also A-then-C from one stream object, Salsa20 cont → all garbage (order.py).
- two-time-pad A1^A2 has high-bit bytes (0xa6,0x9b..) → NOT ascii^ascii ⇒ either keystream NOT reused, or A is
  binary. C1^C2 also high-entropy. So the simple reuse model is suspect.
- **STILL UNSOLVED.** Reconsider: maybe ja3(16B) is the AES-128 key; or buffers need a non-crypto recombination;
  or the flag is a decoy-haystack plaintext I haven't grepped. Scripts: solve.py, brute.py, order.py.

## SESSION 2026-06-21 (b) — exhaustive crypto brute, STILL UNSOLVED
Confirmed served dump is **stable & self-contained** across instances (A/B/C identical;
new IP 107.170.52.34:5000, no verify endpoint — all /verify,/submit,/check,/flag = 404).
mutex/wellness/ja3 values come from the related OT_STAGE capture (same B).

RULED OUT (scripts: solve.py brute.py order.py cribdrag.py mega.py rc4xor.py ttp.py
ascii_key.py cfb.py final.py):
- **Every stream cipher**: ChaCha20 (IETF 12B nonce + 8B nonce variants, counters 0-5,
  byte-seek offsets incl. len(A)), Salsa20, AES-CTR, AES-CFB/CFB8/OFB, RC4 — on A2/C2/C1/A1.
- **AEAD**: AES-GCM, ChaCha20-Poly1305 (trailing 16B as tag) — garbage plaintext.
- **Keys tried**: B[:32]; all **95 decoy-haystack 32B values**; sha256/md5 of mutex/well/ja3
  in every order incl. separators; raw ASCII (mutex+well)[:32] & padded; ja3(16B) for AES-128;
  B XOR (mutex||well); sha(B); sha(ja3). B[:32] is NOT sha256(any mutex/well combo).
- **Nonces/IVs**: B[32:44], B[32:40], B[:12], B[40:44] as initial counter (LE/BE), ja3[:8/12/16],
  C[:12], zeros, B[16:32].
- **two-time-pad**: A1^A2 contains bytes >0x80 ⇒ **NOT two ASCII plaintexts under one keystream**
  (proves simple keystream-reuse model wrong, OR plaintext is binary). Bigram-scored 2TP
  reconstruction = garbage. Crib-drag (flag/JSON/English) = nothing readable. Same for C1^C2.
- Buffer XOR combos, repeating-XOR string keys — nothing.

CONCLUSION: with the exact given key material (B) and standard crypto, NOTHING decrypts to
readable text. The "decoding order" insight is non-obvious and likely depends on the malware's
custom key-derivation/cipher. **Blocked** — needs the actual sample (`ot_kernel_helper.exe`,
not in the dump), the challenge source, or a much more specific hint (exact cipher + how
key/nonce/counter derive from mutex/wellness/ja3 and in what order the buffers chain).

## SESSION 2026-06-22 (IP 138.197.38.221:5000) — max-effort battery, still unsolved
Re-fetched (stable A/B/C). New attempts this session, ALL negative:
- B is NOT md5(mutex)||md5(wellness) (verified). KDF keys (PBKDF2/HKDF/scrypt over mutex/wellness/ja3) → garbage.
- Keystream-OFFSET brute (0..480) of ChaCha/AES-CTR/Salsa(B) XOR C2 and A2 → no "bitctf".
- Known-plaintext keystream hunt: target ks-prefix = C2[:8]^"bitctf{{" searched across all generated keystreams +
  the 95-value haystack + B/ja3 repeats → no match (so C2 ≠ flag^any-known-keystream).
- AES-128/256 full battery (key∈{ja3,B[:16],B[16:32],md5s,B[:32]}, IV∈{ja3,B slices,GCM J0+1/+2}, CTR/CFB/OFB/CFB8) → garbage.
- single-byte XOR / reverse / NOT on C2,A2 → nothing.
TOTAL across sessions: every stream/AEAD/block-stream cipher × every plausible key/nonce/KDF/offset → 0 readable bytes.
**Definitively blocked without `ot_kernel_helper.exe` (custom key-derivation/cipher) or the challenge source.**
