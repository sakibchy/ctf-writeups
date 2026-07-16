# Jedi Archive Cube Forgery — findings on live IP `147.182.161.150:5000`

_Updated 2026-06-20. Supersedes old notes (those were for dead IPs with a different `n`)._

## Service
- `GET /` → usage. `GET /pubkey` → `{e:3, n:<1024-bit>}`. `POST /issue {callsign}`. `POST /dock {token}`.
- Flask/Werkzeug 3.1.6, Python 3.12. **Debug OFF** (no tracebacks). No other endpoints; no source/handout path; `/issue` & `/dock` are POST-only.
- `n = 0x...` (1024-bit):
  `107513091691809636462029391304432934635422490124291967236987237810289987557306561121723637603529323705861780275132877735793453640772656300983620036337867345596255065674510205839466142421901821038679222871876801704665852079569013118401515119954869388013251273947353896503175027259578156081188924535169314680797`

## /issue
- Deterministic. Signs `{"callsign":"<X>","clearance":"transit","dock":"annulus-gate","manifest":"civilian","role":"pilot","sector":"outer-rim"}` (compact JSON, keys already alphabetical). We control only `callsign`.
- **Properly escapes** the callsign (json.dumps) — no JSON injection; extra body keys (clearance/role/…) are ignored; non-string callsign → HTTP 400.
- The signature **is a perfectly standard PKCS#1 v1.5 / SHA-256 signature** over the exact compact message bytes: verified `s^3 mod n == 0001 FF*74 00 ||ASN1(sha256)|| sha256(msg)`.

## /dock — the crux
- Validation order: **manifest structure first, then signature.** Required manifest = **exactly these 6 keys** (extra or missing key → `manifest mismatch`). Any field *values* pass the structure check (so `clearance:"vault"` is structurally fine → reaches signature check).
- **Rejects the unmodified, cryptographically-valid issued token** with `signature invalid` (confirmed via raw curl). So `/dock` is NOT a standard PKCS#1-SHA256 verifier over the compact bytes — it hashes a different representation and/or a different hash, or uses a custom scheme.

## Forgeable verifier models tested (ALL rejected)
For the baseline message, forged signatures and submitted:
- Lenient left-parse `00 01 FF*p 00 [ASN1] HASH [garbage]`, p∈{1,8,9}, HASH∈{md5,sha1}, reps∈{compact, py-spaced, sorted, b64-string, +newline, values-joined}.
- Same **without ASN.1**: `00 01 FF*p 00 HASH [garbage]`, p∈1..11, HASH∈{sha256,sha1,md5}, reps∈{compact,spaced}.
- **High-aligned** hash: `expected = (lead||HASH) << shift`, lead∈{∅,00,0001}, HASH∈{sha256,sha1,md5,sha224}, **hex and raw** digests, reps∈{compact,spaced,b64-string}.
- Many hash algos incl. sha224/384/512/sha3/blake/ripemd (longer ones aren't cube-forgeable at 1024-bit anyway).

## Math constraints (why naive forgery is hard here)
- e=3, n 1024-bit. A cube fits a target window only if window > cube spacing `3·s² ≈ 2^673.6` (s≈2^336).
- Standard PKCS#1+full-SHA256 (min prefix 55 bytes) leaves only 73 bytes (584 bits) of garbage < 673 → **no cube**. So a textbook Bleichenbacher forgery is genuinely impossible at this size.
- It only becomes forgeable for short/high-aligned/no-ASN.1 layouts — none of which `/dock` accepts.

## Live IP history
- `147.182.161.150:5000` (timed out / rotated away), now `107.170.45.38:5000`. **`n` differs per instance**, always 1024-bit, e=3. Behavior identical.

## Hint received (cost 10 pts)
> "Don't just stare at the public key. Compare what the service issues to what it actually accepts, and pay close attention to how much of an RSA signature really seems to matter."
Read as: modulus is a red herring; verifier checks only *part* of the recovered block.

## EXHAUSTIVE black-box results (all REJECTED) — on 107.170.45.38
Built forgeries with two primitives and submitted ~250 tokens:
- **High round-up** (controls top bytes, garbage low): hash-at-top, `00 01 FF*p 00 [ASN1?] HASH`, p=0..11.
- **Modular cube root mod 2^k** (controls low ≤42 bytes exactly, s³<n): trailing HASH, `00||HASH`, trailing-K slice of the standard block (K=32..42).
- Hashes: md5, sha1, sha224, sha256, sha3_256, blake2s, ripemd160 (raw + hex).
- Representations hashed: compact JSON, py-spaced, sorted+spaced, b64url(msg) (±pad), Python `str(dict)`, JCS-like, **callsign-excluded** manifest, value-join (`|`,`\t`,`&`,`\n`, `k:v`), clearance-only.
- Layouts: lenient left-parse (ASN.1 and no-ASN.1), fixed-offset, high-aligned, trailing, minimal-header-only (`00 01`, `00 02`, `00 01 FF*8 00`, `…30`).
- Degenerate: sig = raw/hex digest, sig = full PKCS1 block (e=1 style), sig = 0/1/2/3, sig=floor/ceil(cbrt(block)).
- base64 url-safe↔standard swap, padding variants.
- Tried to factor `n`: no close primes (Fermat 2M), no smooth (Pollard p−1 B=2e5), no small factors, not a power.
- Tried to trigger a 500/traceback (no debug leak; all errors handled cleanly).

**Notable behaviors:** validation order = manifest-keys (exactly the 6) → signature. 3-part token & invalid-b64 sig → "signature invalid" (not a format error). Array payload → "manifest mismatch".

## BERserk / two-ended forgery — ATTEMPTED, all rejected
Implemented a working **two-ended forger**: fixes the low bytes via modular cube root AND the high bytes via cube-range search simultaneously (feasible because low_bits+high_bits ≤ ~341 at 1024-bit), leaving garbage in the middle for a lenient ASN.1 parser to skip. Verified it produces blocks with exact high header + exact low hash.
- Swept ~140 combos: high = `00 01 FF*p 00 [30]` (p=1..8), low = `HASH`/`0420||HASH`/`00||HASH`/`0500 0420||HASH`, over reps {compact, spaced, indent2, value-concat, concat-keys}. **All rejected.**
- Note: full ASN.1+SHA256 (OID included, ~440 fixed bits) does NOT fit the 341-bit budget at 1024-bit, so BERserk only works if `/dock`'s parser skips the OID — which it apparently doesn't (or the representation differs).

## Verdict
Across ~350+ forged submissions, `/dock` accepts nothing, and it rejects the legit valid PKCS#1-SHA256 token. A lenient PKCS#1-SHA256 verifier over compact/spaced would have accepted either the legit token or one of the forgeries. Therefore `/dock`'s scheme differs in **hash, byte-representation, or key** in a way not determinable black-box. The forger toolkit (high round-up / low modular-root / two-ended) is ready to fire the instant the exact scheme is known (from source or a more specific hint).

## Remaining theoretical avenues (untried / hard)
- **BERserk-style** e=3 forgery (attacker-controlled ASN.1 length absorbs middle garbage) — could fit 1024-bit if `/dock` uses a lenient ASN.1 parser; needs two-ended control, involved.
- `/dock` may hash a **fixed expected manifest** (ignoring submitted values) or use a **different modulus** than `/pubkey` — both unforgeable black-box without knowing the exact bytes/key.

## Conclusion / blocker
`/dock`'s exact verification (which hash, over which byte representation, with what padding/parsing rules) is the missing piece. Black-box model-guessing is exhausted. **Need the challenge source / handout** to see the verify function — then the forgery (if the scheme is custom-lenient) or the intended attack becomes constructible.

## SESSION 2026-06-21 — fresh instance 192.81.218.246:5000, blocker CONFIRMED
- pubkey e=3, n 1024-bit (new value). Token format = **`base64url(compactJSON).base64url(RSAsig)`** (JWT-like).
- **VERIFIED the legit signature is a textbook PKCS#1 v1.5 + SHA-256 over the COMPACT JSON**:
  `s^3 mod n = 0001 FF…FF 00 3031300d0609608648016503040201050004 20 || sha256(compact)` — exact match
  (also matches sha256(sorted-compact); does NOT match spaced/b64url-string).
- **`/dock` rejects this legit, valid token** (`signature invalid`) — reproduced on fresh instance.
  Tampering values w/ same sig → also `signature invalid`.
- **Forgery (Bleichenbacher e=3, top-anchored, ±ASN.1, k=1..39) over {compact,spaced,sorted_spaced}** for
  clearances {transit,vault,archive,council} & manifests {civilian,command}: ALL `signature invalid`.
- **Auth-bypass attempts** (empty sig, no-dot, sig=AAAA/0x00/0x01/"none", double-dot, alg:none, null/dict
  token): no bypass — `signature invalid` or format errors. No JWT-none trick.

### Why it's stuck (confirmed, not a prior-session artifact)
A valid PKCS#1-SHA256 sig that **verifies correctly under the published n** is rejected by `/dock`. The only
self-consistent explanations are: `/dock` (a) hashes a **different representation** (spaced) AND requires full
ASN.1 padding ⇒ **not cube-forgeable at 1024-bit e=3**; or (b) uses a **different key/e** than `/pubkey`
publishes ⇒ unforgeable black-box. Either way the exact scheme is **not determinable black-box**.
Forger toolkit (high round-up / low modular-root / two-ended BERserk) is built & ready. **BLOCKED on source/handout
or a hint giving the precise representation + leniency (+ confirmation `/dock` uses the published key).**
