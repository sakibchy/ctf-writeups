import base64, json, urllib.request, urllib.error
B="http://192.81.218.246:5000"
def b64d(s): return base64.urlsafe_b64decode(s+"="*(-len(s)%4))
def b64e(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
def issue(cs):
    return json.load(urllib.request.urlopen(urllib.request.Request(B+"/issue",
        data=json.dumps({"callsign":cs}).encode(),headers={"Content-Type":"application/json"})))["token"]
def dock(tok):
    try:
        r=urllib.request.urlopen(urllib.request.Request(B+"/dock",
            data=json.dumps({"token":tok}).encode(),headers={"Content-Type":"application/json"}))
        return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()

tok=issue("luke")
msg_b64,sig_b64=tok.split(".")
print("1) legit token ->", dock(tok))
# tamper: change clearance value, keep same sig
j=json.loads(b64d(msg_b64))
for field,val in [("clearance","vault"),("manifest","command"),("role","jedi"),("clearance","root"),("manifest","classified"),("clearance","archive")]:
    j2=dict(j); j2[field]=val
    m2=json.dumps(j2,separators=(",",":"))
    t2=b64e(m2.encode())+"."+sig_b64
    print(f"2) {field}={val} (same sig) ->", dock(t2))
