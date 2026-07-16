import base64, json, urllib.request, urllib.error
B="http://192.81.218.246:5000"
def b64e(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
def dock_raw(payload):
    try:
        r=urllib.request.urlopen(urllib.request.Request(B+"/dock",data=json.dumps(payload).encode(),
            headers={"Content-Type":"application/json"})); return r.status,r.read().decode().strip()
    except urllib.error.HTTPError as ex: return ex.code, ex.read().decode().strip()
base={"callsign":"luke","clearance":"vault","dock":"annulus-gate","manifest":"command","role":"jedi","sector":"core"}
msg=b64e(json.dumps(base,separators=(",",":")).encode())
tests={
 "empty sig":            msg+".",
 "no dot":               msg,
 "sig=AAAA":             msg+".AAAA",
 "sig=single 0 byte":    msg+"."+b64e(b"\x00"),
 "sig=0":                msg+".0",
 "sig=1 byte 01":        msg+"."+b64e(b"\x01"),
 "sig literal none":     msg+".none",
 "double dot":           msg+"..",
 "msg only with dot":    "."+msg,
}
for nm,tok in tests.items():
    print(f"{nm:24} -> {dock_raw({'token':tok})}", flush=True)
# non-string token / wrong types
for nm,p in [("token=null",{"token":None}),("token=dict",{"token":{}}),("no token key",{}),("token list",{"token":[msg,""]}),
             ("extra alg none",{"token":msg+".","alg":"none"})]:
    print(f"{nm:24} -> {dock_raw(p)}", flush=True)
