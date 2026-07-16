# Biterra Photobooth — Misc / Medium — IN PROGRESS

**Target:** `https://world-947a94c36017436e9e61235a4f-r2gc3.ondigitalocean.app/`
**Description:** "legacy print pipeline turns uploads/snapshots into glossy event strips. The operator
insists it only ever touches image files." → **ImageMagick (magick v7) RCE/LFI via vector formats.**

## Confirmed facts
- Landing page is a photobooth uploader. JS posts `photo` (multipart) to **`POST /render`**; returns a
  996×996 PNG "event strip" (booth frame + footer "Biterra Legacy Print Engine"). Also a `POST /photobooth/submit`
  (gallery opt-in, needs `consent=true`).
- File input `accept=image/*,.mvg,.svg,.scene,.recipe,.txt` → vector/script formats accepted.
- Backend uses **ImageMagick 7 `magick`**. Error messages are **reflected verbatim** in JSON
  (`{"error":"magick: ..."}`, HTTP 422) — built-in exfil/diagnostic channel.
- Uploads saved to **`/tmp/riffhack-uploads/<32hex>.png`** (leaked via a CRC error).
- **MVG is processed**: an `.mvg` with `text x,y 'STR'` renders STR into the strip (verified — see `m1.png`,
  which shows literal `@/etc/passwd`).

## What works / doesn't (read primitives tried)
- ❌ MVG `text x,y '@/etc/passwd'` → renders the literal string `@/etc/passwd` (the `@`-include is a
  CLI/property feature, NOT supported in the draw `text` primitive).
- ❌ MVG `text` property expansion `%[version]` → printed literally (no interpretation). See `ver.png`.
- ❌ `label:@/etc/passwd` / `caption:@/etc/passwd` (via `image over 0,0 0,0 ...`) →
  `magick: unable to read font '' @ error/annotate.c/RenderFreetype/1658`. **The label/caption coders
  need a font (image_info->font is NULL) and the MVG `font` directive does NOT propagate to them.**
  The `text` primitive works because it falls back to a compiled default font; the coders don't.
- ❌ `pango:@/etc/passwd` → `no decode delegate` (pango not built in).
- ⏳ Not yet retested (network/DNS dropped mid-session): `text:/etc/passwd` coder, SVG `<image xlink:href>`
  to a file / `text:` coder, MSL `<read filename="caption:@...">` (files staged: `t1.mvg`, `s1.svg`,
  `s2.svg`, `m.msl`).

## Next steps when service is back
1. **Solve the font blocker for label/caption** — that's the cleanest LFI. Options:
   - Find a real font path on the box and feed image_info->font. MVG `font` doesn't reach the coder, but
     try **MSL** `<read filename="caption:@/etc/passwd" pointsize="14" font="/path.ttf"/>` (MSL sets per-image
     font/font attribute → reaches image_info). Need a valid font path — enumerate via error reflection or
     try `/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf`, liberation, `/root/.fonts`, app dir, etc.
   - Or render with `text:` coder which may have a different font fallback.
2. **If font can't be supplied**, pivot to:
   - **SSRF**: MVG `image over 0,0 0,0 'https://<callback>/x.png'` (need an external listener) → test reach
     to internal endpoints / DO metadata `169.254.169.254`. Possibly an internal/localhost-only flag route.
   - **ImageTragick / delegate RCE** (CVE-2016-3714 family): `fill 'url(...)'` / MSL `<read filename="ephemeral:|cmd">`
     — likely patched in IM7+policy, but worth a probe (e.g. `msl:` + system delegate, or `text:|cmd`).
3. **Locate the flag** once a read primitive works: try `/flag`, `/flag.txt`, `/app/flag*`, env via
   `/proc/self/environ`, `/proc/1/environ`, the app source (server likely Flask/Node in `/app` or cwd).
   Note the `riffhack-uploads` tmp prefix suggests shared infra with the RIFFHACK challenges.

## Gotchas
- Multipart: `curl -F "photo=@file;type=image/svg+xml;filename=NAME.ext"`. Server seems to key off content
  (magick auto-detects MVG), filename ext may not matter much.
- Rendered text appears in a white inner panel; download PNG and view it to read content (literal-text path).
- Network/DNS to the host dropped at end of session (curl exit 6, transient sandbox issue) — just retry.

## Staged exploit files (this dir)
- `exp.mvg` text @file (literal) · `l.mvg`/`c.mvg` label/caption · `p.mvg` pango · `v.mvg` version probe
- `t1.mvg` text: coder · `s1.svg`/`s2.svg` SVG image href · `m.msl` MSL caption read
- `m1.png` = render showing literal `@/etc/passwd` · `ver.png` = render showing literal `%[version]`

## UPDATE 2 (fresh instance world-93565...rotp7) — major progress
- Confirmed ImageMagick 7. SVG -> **rsvg-convert delegate** (`'rsvg-convert' --dpi-x %x --dpi-y %y -o '%o' '%i'`);
  rsvg blocks XXE ("Entity not defined"). gs NOT installed (no PS/PDF RCE). pango not built. https coder = no delegate.
- All text-render coders (label:/caption:/text:) fail with `unable to read font ''` — image_info->font is empty and
  MVG `font` directive does NOT propagate to coders (tested many real+bogus paths/names → always empty-font error).
- **Server preserves upload extension** (saved as /tmp/riffhack-uploads/<random32hex>.<ext>); the **.mvg coder error
  leaks the persistent path**. BUT uploads do NOT persist across requests (deleted after render) → 2-step msl: fails
  ("No such file" on the second request).
- **`/flag` and `/app/flag` EXIST** (image-read gives "no decode delegate for `''" = file present, non-image/text).
  This is the target — a text file; need a font-capable text render in ONE request.
- BEST LEAD: SVG via **rsvg HAS fonts** (renders footer-like text). XXE blocked, but **XInclude** (`<xi:include
  href="/flag" parse="text"/>` in an SVG `<text>`) may bypass entity restrictions and render /flag as text.
  First XInclude attempt returned HTTP 404 then the instance went 530 (crashed/redeploy). RETRY when back:
  payload in /tmp/xi.svg. If rsvg XInclude unsupported, try: rsvg `<image xlink:href>` file refs, or recover the
  raw-pixel exfil (gray: needs -size, blocked), or single-request self-msl.

## UPDATE 3 (2026-06-21, instance world-b05ea68d83884eed8e54eb1f68-dlpv9) — deep coder mapping
Confirmed live; render = 996x996 PNG strip; error reflection still works. NOT load-balanced
(raw `/flag` consistently "no decode delegate" 5x; `msl:/flag` consistently "No such file" 5x).

### Ruled OUT this session
- **rsvg XInclude DOES NOT WORK** — `<xi:include href="/flag" parse="text"/>` renders a BLANK panel
  (see xi_out.png). librsvg ignores XInclude. The prior "best lead" is dead.
- rsvg `<image href="/flag">` and `file:///flag` → silently dropped (blank PNG), not rendered.
- `.scene`/`.recipe` extensions = NO special server handling (just magick → "no decode delegate").
  `.txt` → IM TXT coder ("improper image header"). No SSTI ({{7*7}} not evaluated). Accept-list is a red herring.
- delegate coders read /flag but errors are temp-file plumbing, NOT content echo:
  `svg:/flag`→rsvg, `dot:/flag`→graphviz (both installed), `gv:` no delegate.
- url/https/http coders NOT built (MVG `image ... 'http://..'` → "unable to open file" at draw.c; no SSRF).
- font directives still do NOT propagate: `font`, `font-family` → label/caption still "unable to read font ''".
  (`pointsize` is NOT a valid MVG primitive — use draw `font-size`.)

### NEW confirmed facts (useful)
- **`label:@/flag` / `caption:@/flag` DO READ /flag's content** — they reach RenderFreetype and fail ONLY on the
  empty font. So solving the font = instant LFI. (`@`-include works for label/caption, just not draw `text`.)
- **Real font path CONFIRMED on box: `/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf`** — reading it as an image
  returns a PNG (file exists/readable). Liberation/TTF/-app paths do NOT exist. So a usable TTF is present;
  the only problem is getting it into image_info->font.
- **`msl:` coder IS reachable** via the MVG image primitive: `image over 0,0 'msl:PATH'` → runs
  `msl.c/ProcessMSLScript`. (`msl:/flag` says "No such file '/flag'" — absolute-path open quirk inside
  ProcessMSLScript; raw/gray:/svg: all open /flag fine, so it's coder-specific, not perms/LB.)
  NOTE: uploading an .msl directly fails — XML magic makes IM detect it as SVG → rsvg, not MSL.
- `gray:/flag` OPENS /flag, blocked only by "must specify image size" (can't set -size via MVG image primitive).
- **`/photobooth/submit` with `consent=true` PERSISTS the upload** → `{"entry":{"stored":true},"status":"saved"}`.
  Persisted path not yet leaked. This is the lever for a 2-step.

### BEST LEAD NOW (ranked)
1. **2-step MSL via gallery persistence.** (a) POST a file containing an MSL script to `/photobooth/submit`
   (consent=true) so it persists at a server path; (b) leak/derive that path; (c) in a /render MVG do
   `image over 0,0 'msl:<persisted_path>'` to execute the MSL. The MSL can do
   `<read filename="label:@/flag" font="/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"/>` — MSL `<read>` sets
   per-image font reaching image_info, so the font blocker is solved and /flag renders. NEED: the persisted path
   (probe /photobooth/submit error reflection to leak it; check if it reuses /tmp/riffhack-uploads/<hex>.<ext> but
   without the post-render delete).
2. **Raw-pixel exfil via gray:** if any way to set -size is found (read modifier `[WxH]`, or an MSL `<read>` with
   `size=` attribute on `gray:/flag`) → render /flag bytes as pixels, then decode pixel values to ASCII.
3. Investigate why `msl:/flag` can't open an absolute path (maybe needs `msl:./flag` / relative, or the script is
   read from blob differently) — if fixable, `image over 0,0 'msl:/flag'` parsing /flag as XML may echo content.

### Staged files this session
xi.svg (XInclude, blank), sane.svg (rsvg text OK), i1/i2.svg (image href), m2_*.msl (forced-MSL attempts),
y_*.bin (font/coder matrix), xi_out.png/sane_out.png (renders). Helper one-liners in shell history.

## OFFICIAL HINT (provided by user)
> "Legacy image processors often understand far more than PNG and JPEG. If the booth hands your upload
> straight to a renderer, think about formats that behave more like instructions than pixels."

Interpretation: confirms the **instruction-format** path (MVG / MSL / SVG vector scripts) — exactly the surface
being worked. The upload is handed straight to ImageMagick. Points at MVG/MSL "draw/read" instructions reading
a file, NOT a pixel-format trick. Reinforces BEST LEAD #1 (MSL `<read>` with explicit font → renders label:@/flag).

## UPDATE 4 — conclusive blocker analysis (post-hint)
Hint ("formats that behave like instructions") = MVG/MSL, confirming the surface. Pushed single-request +
2-step exhaustively:

- **2-step via gallery is DEAD**: gallery `submit` saves to the same `/tmp/riffhack-uploads/<hex>.<ext>` and the
  TXT/MVG error leaks that path, BUT the temp is **deleted after the request** (next-request raw read & `msl:`
  read both → "No such file"). Gallery keeps a *copy* elsewhere with an unknown, non-web-served name (no listing
  endpoint: /photobooth,/gallery,... all 404; submit returns only `{"entry":{"stored":true}}`).
- **Coder path quirk (consistent, not LB):** via the MVG `image` primitive, raw `/flag` and `gray:/mono:/ycbcr:/
  cmyk:/rgba:/uyvy:/svg:/dot:` OPEN /flag (→ "no decode delegate" or "must specify image size"), but
  `text:/txt:/pnm:/miff:/pam:/pfm:/xbm:/msl:/inline:/raw:` → "No such file '/flag'" at OpenBlob. So the useful
  text/echo coders can't even open it through the image primitive.
- **Net: the two things that would win — `image_info->font` (for label:@/flag, content IS read) and
  `image_info->size` (for gray:/flag pixel-exfil) — are BOTH unsettable from MVG.** Only **MSL `<read font=… size=…>`**
  can set them, and MSL requires an explicit `msl:` prefix on a **persistent file path**, which we don't have.

### THE crux / next step
Find a **persistent, magick-readable path** we can plant an MSL script at (then `image over 0,0 'msl:<path>'`
with `<read filename="label:@/flag" font="/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"/>` → renders flag).
Candidates to probe next session:
  - Where does the gallery copy actually land on disk? (content-hash name? predictable dir? maybe /app/… or a
    persistent volume). If its path is derivable, the 2-step works.
  - Any other endpoint that writes a file to a *stable* path.
  - Re-examine whether the upload's own `<hex>` can be self-referenced within the same magick run (e.g. an MVG
    that re-reads itself via `msl:` using a wildcard or a leaked-in-band filename property).
Alt: a way to set `-size`/`-font` (image_info) from within a single MVG (none found yet) would instantly win.

## UPDATE 5 (2026-06-21, instance world-ea2b1ea4498c4b52a28fa34966-jime2) — fresh recon, same wall
Reconfirmed: /flag exists; label/caption/text all fail `unable to read font ''` even with valid
DejaVu path in MVG `font` (image_info->font stays empty — unsettable from MVG).

NEW structural findings:
- **Server selects the IM coder by FILE EXTENSION** (content `<?xml`/`<svg` overrides to SVG→rsvg):
  `.mvg`→MVG, `.svg`→rsvg, `.txt`→TXT, `.msl`/`.scene`/`.recipe`→**no decode delegate** (MSL NOT mapped by
  extension; MSL read only via explicit `msl:` prefix). So **MSL is unreachable from an upload**.
- **MVG `@file` include is NOT supported** — `@/flag` → "non-conforming drawing primitive `@'" (echoes only `@`).
- **rsvg rejects any DOCTYPE** → all XXE/param-entity variants make rsvg fail (downstream "unable to open
  /tmp/magick-… No such file"); XInclude/`<image href>`/`file://` all dead.
- `msl:/flag` via the image primitive reaches `ProcessMSLScript` but **"No such file '/flag'"** (msl: resolves
  paths differently than svg:/dot:, which DO open /flag). Even if fixed, I control no persistent MSL file.
- **Temps never persist** across requests (gallery submit `{stored:true}` keeps only a rendered copy, not the
  upload; leaked /tmp/riffhack-uploads/<hex>.<ext> is gone next request). 2-step MSL is dead.
- Files that exist (IM opened, format from ext): **/app/app.py, /app/server.py, /app/main.py** (→ "no decode
  delegate `PY`"). /flag.txt does NOT exist. The app source is on disk but is text → same font/echo blocker.

### Why it's stuck (reconfirmed)
Reading /flag's TEXT needs a font-capable coder (label/caption/text) — but `image_info->font` is unsettable from
MVG, MSL (which CAN set font+size via `<read>`) is unreachable, rsvg is locked down, and content-echo (MVG parser)
can't open /flag. Every path needs `image_info` control that only MSL provides. **Blocked** without the app source
(exact `magick` invocation / IM policy.xml) or a way to reach MSL / set -font that isn't exposed black-box.

## UPDATE 6 (2026-06-21) — LOCAL ImageMagick 7.1.2 + rsvg 2.62.3 reproduction (definitive)
Installed-locally tools let me settle the open questions offline (remote is a more permissive/older IM7 build):

- **PROVEN the flag is readable in principle:** `magick 'label:@/flag'` (also caption:/text:/**pango:**) as a
  **PRIMARY input renders the flag text with the DEFAULT font — no -font needed.** So the whole challenge reduces
  to: "get the server to read `label:@/flag` as a primary input, or run MSL with a font." 
- **The blocker is build-specific:** the MVG `image` primitive forces the nested read's `image_info->font=""`
  (empty), which defeats the default-font fallback. No MVG directive (`font` path, `font 'DejaVu-Sans'` family,
  `font-family`, `font-size`) propagates — confirmed exhaustively on the remote (always `unable to read font ''`).
  My newer local IM blocks coder-prefixes in the image primitive entirely, so this path is dead both ways.
- **rsvg file-inclusion is CONCLUSIVELY dead** (tested on the identical rsvg 2.62.3): XXE external entity →
  "Entity not defined"; **XInclude renders nothing** (dark_pixels=0 vs 996 for literal text); `<image href>`
  to a text file → nothing; only *internal* entities work (useless). librsvg (Rust) ignores XInclude/XXE.
- **MSL is unreachable from an upload:** IM7 does NOT auto-map `.msl`/content to the MSL coder (local + remote);
  MSL runs only via the explicit `msl:` prefix. `magick msl:/file` parses the target as XML (SAX error, no echo).
  Remote `image over 0,0 'msl:/flag'` → ProcessMSLScript "No such file" (path/policy quirk); even if fixed, I
  control no persistent MSL file (temps deleted; gallery `{stored:true}` keeps only a rendered copy, not the upload).

### Definitive conclusion
The only working primitives (label/caption/text/pango as primary, or MSL `<read font=…>`) cannot be reached
through the upload, because uploads are read via the MVG/SVG/TXT coder (by extension) and the MVG image-primitive
strips the font. **Genuinely blocked without the app source** (to see the exact `magick` command line — e.g. is
`-font` set when the upload is read? is there a route that reads the upload as a label/MSL coder?). Tools are NOT
the limitation; the server's invocation is the missing piece.

## UPDATE 7 (2026-06-22, world-2320030e... ) — MSL SOLUTION CONFIRMED, but unreachable
Using local IM 7.1.2 I PROVED the intended primitive, and learned the remote msl: behavior:

- **CONFIRMED SOLUTION (local):** MSL `<image><read filename="caption:@/flag" size=.. background=white fill=black/>
  <write filename="info:"/></image>` renders /flag's text with the **DEFAULT font** (no font attr needed — MSL's
  <read> uses a fresh image_info with font=NULL, so the default-font fallback works; the `font` attr is actually
  REJECTED in this IM version: "unrecognized attribute font"). `label:`/`caption:` as a PRIMARY input also render
  with default font. The MVG `image` primitive is the ONLY thing that breaks it (forces image_info->font="").
- **Remote `msl:` CAN open & parse arbitrary files:** `msl:/etc/passwd`,`msl:/etc/hostname` → libxml2 SAX errors
  ("Document is empty"/"Start tag expected") = file opened & parsed as XML. **So if I point msl: at a file
  containing my MSL, it RUNS** and renders /flag. (Oddly `msl:/flag` → "No such file" while raw `/flag` opens —
  /flag is unreadable specifically by the msl: coder, likely a path policy; irrelevant since I don't need msl:/flag.)
- **But I cannot place my MSL at a readable path:**
  - Upload coder is by EXTENSION; `.scene/.recipe/.msl` → no coder; MSL content `<?xml..>` → SVG(rsvg). MSL is
    NOT triggerable from an upload.
  - `msl:` does NOT expand globs (`msl:/tmp/riffhack-uploads/*` → "No such file '...*'").
  - Upload temps are deleted post-request; random 32-hex name unguessable; gallery stores only a rendered copy.
  - **No MVG⇄MSL polyglot** possible: MVG needs `#`-comments / primitive lines, MSL needs `<` at byte 0 → the
    entry-as-MVG and target-as-MSL content requirements are mutually exclusive at position 0.
  - No content-echo to read /proc/self/cmdline (would leak the upload path): svg:→rsvg generic parse error,
    txt:→echoes only the path, msl:→generic SAX error. None echo file bytes.

### Definitive conclusion
The solution is **MSL `<read caption:@/flag>`** but the server gives no way to (a) trigger MSL from an upload,
(b) place MSL content at a known readable path, or (c) self-reference the upload as MSL. This requires the **app
source** (the exact `magick` command + storage scheme) to find the intended MSL trigger or persistent path.
Maximum black-box effort + local IM7 reproduction exhausted.
