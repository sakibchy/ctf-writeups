import urllib.request
import json
import hashlib
from fractions import Fraction
import random

service = "http://192.241.166.148:5000"

# secp256k1 params
p = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f
a = 0
b = 7
n = 115792089237316195423570985008687907852837564279074904382605163141518161494337
Gx = 55066263022277343669578718895168534326250603453777594175500187360389116729240
Gy = 32670510020758816978083085130507043184471273380659243275938904335757337482424
G = (Gx, Gy)

# Mod inverse
def mod_inv(x, modulus):
    return pow(x, modulus - 2, modulus)

# EC arithmetic
def point_add(P, Q):
    if P is None: return Q
    if Q is None: return P
    x1, y1 = P
    x2, y2 = Q
    if x1 == x2 and y1 == -y2 % p:
        return None
    if x1 == x2 and y1 == y2:
        slope = (3 * x1 * x1) * mod_inv(2 * y1, p) % p
    else:
        slope = (y2 - y1) * mod_inv(x2 - x1, p) % p
    x3 = (slope * slope - x1 - x2) % p
    y3 = (slope * (x1 - x3) - y1) % p
    return (x3, y3)

def point_mul(k, P):
    R = None
    Q = P
    while k > 0:
        if k & 1:
            R = point_add(R, Q)
        Q = point_add(Q, Q)
        k >>= 1
    return R

# LLL algorithm
def dot_product(v1, v2):
    return sum(x * y for x, y in zip(v1, v2))

def lll(basis, delta=Fraction(99, 100)):
    n_basis = len(basis)
    d = len(basis[0])
    B = [[Fraction(x) for x in row] for row in basis]
    
    mu = [[Fraction(0)] * n_basis for _ in range(n_basis)]
    B_star = [[Fraction(0)] * d for _ in range(n_basis)]
    
    def update_gs(i):
        B_star[i] = list(B[i])
        for j in range(i):
            num = dot_product(B[i], B_star[j])
            den = dot_product(B_star[j], B_star[j])
            mu[i][j] = num / den if den != 0 else Fraction(0)
            B_star[i] = [B_star[i][k] - mu[i][j] * B_star[j][k] for k in range(d)]

    for i in range(n_basis):
        update_gs(i)
        
    k = 1
    while k < n_basis:
        for j in range(k - 1, -1, -1):
            if abs(mu[k][j]) > Fraction(1, 2):
                q = round(mu[k][j])
                B[k] = [B[k][idx] - q * B[j][idx] for idx in range(d)]
                update_gs(k)
                
        lhs = dot_product(B_star[k], B_star[k])
        rhs = (delta - mu[k][k-1]**2) * dot_product(B_star[k-1], B_star[k-1])
        if lhs >= rhs:
            k += 1
        else:
            B[k], B[k-1] = B[k-1], B[k]
            update_gs(k-1)
            update_gs(k)
            k = max(k - 1, 1)
            
    return [[int(x) for x in row] for row in B]

# 1. Fetch public key
req = urllib.request.Request(f"{service}/pubkey")
with urllib.request.urlopen(req) as r:
    pub_info = json.loads(r.read())
pub_x = int(pub_info['pub_x'])
pub_y = int(pub_info['pub_y'])
target_pub = (pub_x, pub_y)
protected_msg = pub_info['protected_message']
print(f"Target Public Key: {target_pub}")

# 2. Collect signatures
m = 16
sigs = []
print(f"Collecting {m} signatures from /sign...")
for i in range(m):
    msg = f"message_nonce_leak_{i}_{random.randint(0, 100000)}"
    req = urllib.request.Request(
        f"{service}/sign",
        data=json.dumps({"message": msg}).encode(),
        headers={"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(req) as r:
        resp = json.loads(r.read())
        h_val = int(resp['h'])
        r_val = int(resp['r'])
        s_val = int(resp['s'])
        nonce_msb = int(resp['nonce_msb'])
        sigs.append((h_val, r_val, s_val, nonce_msb))
    print(f"Collected signature {i+1}/{m}")

# 3. Setup HNP equations
# k_i = K_msb * 2^20 + e_i
# s_i * (K_msb * 2^20 + e_i) = h_i + r_i * d
# e_i = s_i^-1 * r_i * d + s_i^-1 * h_i - K_msb * 2^20
# e_i = a_i * d + c_i
# e_i - 2^19 = a_i * d + c_i - 2^19  =>  e'_i = a_i * d + c'_i where e'_i in [-2^19, 2^19]

a_coeffs = []
c_primes = []
for h_i, r_i, s_i, kmsb in sigs:
    s_inv = mod_inv(s_i, n)
    a_i = (s_inv * r_i) % n
    c_i = (s_inv * h_i - kmsb * (1 << 20)) % n
    c_prime = (c_i - (1 << 19)) % n
    a_coeffs.append(a_i)
    c_primes.append(c_prime)

# 4. Formulate Lattice Matrix
# Scale first m columns by 2^237
# column m: multiplied by 1 (d)
# column m+1: multiplied by 2^256 (centered error term)
scale = 1 << 237
last_col_scale = 1 << 256

matrix = []
for i in range(m):
    row = [0] * (m + 2)
    row[i] = n * scale
    matrix.append(row)

row_m = [a_coeffs[i] * scale for i in range(m)] + [1, 0]
matrix.append(row_m)

row_mp1 = [c_primes[i] * scale for i in range(m)] + [0, last_col_scale]
matrix.append(row_mp1)

print("Running SymPy LLL algorithm...")
import sympy
M = sympy.Matrix(matrix)
M_reduced = M.lll()
reduced = [[int(x) for x in M_reduced.row(i)] for i in range(M_reduced.rows)]
print("LLL finished. Checking reduced basis for private key...")

# Find d
recovered_d = None
for row in reduced:
    # check if the last element is last_col_scale or -last_col_scale
    last = row[-1]
    if abs(last) == last_col_scale:
        coef = 1 if last == last_col_scale else -1
        # The m-th element (index m) should be d
        d_candidate = (row[-2] * coef) % n
        # Verify
        if point_mul(d_candidate, G) == target_pub:
            recovered_d = d_candidate
            print(f"SUCCESS! Private key recovered: {recovered_d}")
            break
        # Try negative candidate
        d_candidate_neg = (-d_candidate) % n
        if point_mul(d_candidate_neg, G) == target_pub:
            recovered_d = d_candidate_neg
            print(f"SUCCESS! Private key recovered: {recovered_d}")
            break

if recovered_d is None:
    print("Failed to find private key in reduced basis.")
    exit(1)

# 5. Forge signature on protected message
print(f"Forging signature on protected message: '{protected_msg}'")
h_target = int(hashlib.sha256(protected_msg.encode()).hexdigest(), 16)

# Choose k
k_forge = random.randint(1, n - 1)
R = point_mul(k_forge, G)
r_forge = R[0] % n
s_forge = (mod_inv(k_forge, n) * (h_target + r_forge * recovered_d)) % n

# Verify signature locally
# u1 = h_target * s_inv % n, u2 = r_forge * s_inv % n
# u1 * G + u2 * Pub == R
s_forge_inv = mod_inv(s_forge, n)
u1 = (h_target * s_forge_inv) % n
u2 = (r_forge * s_forge_inv) % n
R_prime = point_add(point_mul(u1, G), point_mul(u2, target_pub))
assert R_prime[0] == R[0]
print("Signature verified locally.")

# 6. Submit signature to /verify
payload = {
    "message": protected_msg,
    "r": str(r_forge),
    "s": str(s_forge)
}
print(f"Submitting payload to /verify...")
req = urllib.request.Request(
    f"{service}/verify",
    data=json.dumps(payload).encode(),
    headers={"Content-Type": "application/json"}
)
try:
    with urllib.request.urlopen(req) as r:
        resp = json.loads(r.read())
        print("Response:", resp)
except urllib.error.HTTPError as e:
    print("HTTP Error:", e.read().decode())
