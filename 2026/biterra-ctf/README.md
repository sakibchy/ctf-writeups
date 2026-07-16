# Biterra CTF — Workspace Index

_Last organized: 2026-06-20_

Single source of truth for status. Detailed methods live in `docs/WALKTHROUGH.md`
(per-challenge) and `docs/all_writeups.md` (comprehensive). RIFFHACK specifics are in
`solved/riffhack/FLAGS.txt`.

## Status — 31 flags captured, 4 challenges open

### ✅ Solved (13 standalone + 18 RIFFHACK)

| Challenge | Category | Flag | Files |
|---|---|---|---|
| Moon Prism Packet Secrets | Forensics/Easy | `bitctf{m00n_pr15m_p4yl04d}` | `solved/moon-prism/` |
| Orbital Docking Handshake | RE/Easy | `bitctf{0rb1t4l_d0ck1ng_r0ut1n3}` | `solved/orbital-docking/` |
| Samus Stack Smash | Pwn/Easy | `bitctf{m37r01d_57ack_0v3rrun}` | `solved/samus-stack-smash/` |
| Barbieland Buffer Blowout | Pwn/Medium | `bitctf{b4rb13_buff3r_b10w0u7}` | `solved/barbieland/` |
| Aperture Test Chambers (GLaDOS) | Prog/Medium | `bitctf{gl4d0s_s4ys_y0u_p4ss3d_4ll_ch4mb3rs}` | `solved/glados/` |
| Spider-Verse Broadcast Leak | Crypto/Medium | `bitctf{sp1d3r_cub3d_br0adca57}` | _(remote only)_ |
| Vault-Tec Overseer Terminal | Web/Medium | `bitctf{w4r_n3v3r_ch4ng3s_0verseer_t3rm1nal_pwn3d}` | _(remote only)_ |
| Vecna's Memory Palace | Forensics/Hard | `bitctf{v3cn45_m3m0ry_p4l4c3_br34ch}` | `solved/vecna/` |
| InGen Systems Archive Breach | Web/Medium | `bitctf{l1f3_f1nds_4_w4y_CVE_2021_41773}` | _(remote only)_ |
| One Ring Nonce Collapse | Crypto/Hard | `bitctf{0n3_r1ng_n0nc3_70_ru13_7h3_curv3}` | `solved/one-ring/` |
| Black Mirror Memory Fragments | Forensics/Medium | `bitctf{sm1th3r33n_thr34d_r3assembled_4cross_fragments}` | `solved/black-mirror/` |
| Ghostbusters Template Possession | Web Ex/Medium | `bitctf{gh057ly_j1nj4_p0ss35510n}` | `solved/ghostbusters/` |
| RIFFHACK Marketplace A01–A18 | Web/Various | 18 flags → `solved/riffhack/FLAGS.txt` | `solved/riffhack/` |

> Note: this CTF prints flags with literal double braces (`bitctf{{...}}`); the table strips
> them for readability — submit in whichever form the scoreboard accepts.

### 🔴 In progress

| Challenge | Category | Target | Files | Blocker |
|---|---|---|---|---|
| Severance Overtime Memory Parasite | Forensics/Hard | `http://162.243.127.250:5000` (read-only) | `in-progress/severance-overtime/` → **resume from `NOTES_resume.md`** | Single-cipher decrypts exhausted. Best lead: **nonce-reuse many-time-pad** — B (key+nonce) is identical across the two captures, so `A1⊕A2 = P1⊕P2`; resume with deeper crib-dragging. |
| Jedi Archive Cube Forgery | Crypto/Hard | `http://107.170.45.38:5000` (per-instance n) | `in-progress/jedi-cube-forgery/` → **resume from `NOTES_new_ip.md`** | `/dock` rejects even the legit valid PKCS#1-SHA256 token; ~350+ forgeries (high/low/two-ended BERserk) all rejected. Blocked on `/dock`'s exact verify scheme (hash/representation/key) — need source or a more specific hint. Forger toolkit is built & ready to fire. |
| Biterra Photobooth | Misc/Medium | (rotating DO instance) | `in-progress/biterra-photobooth/` → `NOTES.md` (UPDATE 4) | ImageMagick 7 MVG/SVG. `/flag` exists; `label:@/flag` reads it but `image_info->font` is unsettable from MVG, `gray:` needs `-size`, rsvg blocks XXE/XInclude/href, MSL needs a persistent path (temps deleted). Best lead: find where the gallery persists a file → `image over 0,0 'msl:<path>'` with `<read font=…DejaVuSans.ttf>`. |

## Layout

```
README.md                  ← you are here (status source of truth)
docs/
  WALKTHROUGH.md           ← per-challenge methods, exploits, one-liner solvers
  all_writeups.md          ← comprehensive long-form writeups
solved/<challenge>/        ← artifacts + solver scripts, grouped per challenge
in-progress/<challenge>/   ← active artifacts + work-in-progress scripts
_attic/                    ← redundant/empty files kept for safety (see below)
```

`applications/` and `claude/` are unrelated Claude Code install artifacts, left untouched.

### `_attic/` contents
- `lumon_downloaded.mem`, `lumon_new.mem`, `lumon_new_stage.mem`, `lumon_overtime_new.mem`
  — all **byte-identical** (md5 `c4267d57…`) to `in-progress/severance-overtime/served.mem`.
  The unique haystack file `lumon_overtime.mem` (md5 `492ead72…`) is kept in-progress.
- `oring_sigs.txt` — empty stale stub from the (now solved) One Ring work.
