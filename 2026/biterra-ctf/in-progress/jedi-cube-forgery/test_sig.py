import base64, json, urllib.request

service = "http://159.223.178.220:5000"

def b64url_encode(b):
    if isinstance(b, str): b = b.encode()
    return base64.urlsafe_b64encode(b).rstrip(b'=').decode()

def post_dock(token_str):
    try:
        payload = json.dumps({'token': token_str}).encode()
        req = urllib.request.Request(f"{service}/dock", data=payload, headers={'Content-Type': 'application/json'}, method='POST')
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.read().decode()
    except urllib.error.HTTPError as e:
        return e.read().decode()
    except Exception as e:
        return str(e)

# 1. Fetch new token
req = urllib.request.Request(f"{service}/issue", data=json.dumps({'callsign':'vader'}).encode(), headers={'Content-Type':'application/json'}, method='POST')
with urllib.request.urlopen(req) as r:
    tok_resp = json.loads(r.read())
original_token = tok_resp['token']

msg_b64, sig_b64 = original_token.split('.')
print("vader token signature received.")

# 2. Test valid transit payload but with NEW sig
base_dict_transit = {"callsign":"luke","clearance":"transit","dock":"annulus-gate","manifest":"civilian","role":"pilot","sector":"outer-rim"}
msg = json.dumps(base_dict_transit, separators=(',',':')).encode()
print("Transit payload with NEW sig:", post_dock(f"{b64url_encode(msg)}.{sig_b64}"))

