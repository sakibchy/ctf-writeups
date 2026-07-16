import sys
import hashlib
import json

n = 725459330755803651169918409514486339706583042946049321442486968334146712873038057690656634700019442002005605679823696259738653555396564571983348285723934548664529468973331459014553065917060909230067184183817545529068196405305585515994999755628230782639660058179237993268883681585682935775604130934407959893
e = 3

# The target prefix (55 bytes)
payload = {"callsign":"luke","clearance":"vault","dock":"vault","manifest":"restricted","role":"archivist","sector":"inner-sanctum"}
msg = json.dumps(payload, separators=(',',':')).encode()
h = hashlib.sha256(msg).digest()
asn1 = bytes.fromhex('3031300d060960864801650304020105000420')
prefix = b'\x00\x01\xff\x00' + asn1 + h

# We want x^3 = P_int * 2^(8 * 73) + GARBAGE (mod n)
shift = 8 * 73 # 584 bits of garbage
P_int = int.from_bytes(prefix, 'big')

# We want x^3 - P_int * 2^584 = GARBAGE mod n
# Let c = P_int * 2^584 mod n
c = (P_int << shift) % n

# We want to find x and GARBAGE such that x^3 - c - GARBAGE = 0 mod n.
# Actually, Coppersmith finds small roots of polynomials mod n.
# Let f(x) = x^3 - c - y = 0 mod n
# But we don't know y (GARBAGE).
# Wait, GARBAGE is small! GARBAGE < 2^584.
# We want to find x such that x^3 mod n is close to c.
# Equivalently, x^3 - c is small mod n!
# Let f(x) = x^3 - c. We want to find an x such that f(x) mod n is small (< 2^584).
# This is EXACTLY the stereotypical Coppersmith's algorithm for finding a signature with known padding!
# Wait, Coppersmith's `small_roots` finds roots of f(x) = 0 mod n.
# If f(x) = x^3 - c = y mod n. This is a bit different.

# Alternatively, Bleichenbacher's attack on e=3 with PKCS#1 v1.5 padding:
# The server verifies if `(s^3 mod n)` STARTS with `00 01 ff ... 00 ASN1 HASH`.
# We want to find `s` such that `P_int * 2^584 <= s^3 mod n < (P_int + 1) * 2^584`.
# We can just write this as an inequality:
# A <= s^3 mod n <= B
# A = P_int * 2^584
# B = (P_int + 1) * 2^584 - 1
# This is finding a cube root modulo n in an interval.
# Since e=3 is very small, we can use a lattice approach or Halfin's algorithm.

# Let's try Coppersmith directly:
# We know the high bits of s^3 mod n.
# Let y = s^3 mod n. We know y = A + r, where r < 2^584.
# So s^3 - r - A = 0 mod n.
# We want to find small s and r.
# This is a 2-variable Coppersmith problem, which is harder.
# Wait, do we know ANY bits of s? No.

# If we don't use Coppersmith, we can just use the fact that e=3 and the gap is 584 bits.
# If we set s^3 = k*n + A + r.
# We did a brute force over k up to 1,000,000, which failed.
# What is the expected k?
# s ~ n^(1/3) ~ 2^339.
# s^3 ~ n. So k is small!
# Wait, s^3 = k*n + A + r.
# A + r is the 1017-bit block. A + r < 2^1017.
# Since n is 1017 bits, k MUST BE EXACTLY 0 !!
# Wait!
# If A + r < n, and s^3 < n, then s^3 mod n == s^3!
# And I proved earlier that NO PERFECT CUBE EXISTS in the range [A, B]!
# So s^3 < n is IMPOSSIBLE!
# What if A + r > n? But A + r must be a valid 128 byte block.
# Since n begins with 01 08..., and A begins with 00 01..., A + r is ALWAYS LESS THAN n!
# If `s^3 mod n = A + r`, then `s^3 = k*n + A + r`.
# Since A + r < n, if k = 0, s^3 < n (which we know has no solution).
# So k MUST BE >= 1 !

# Let's write a script to check if k >= 1 works!
for k in range(1, 100000):
    target_A = k * n + (P_int << shift)
    # We want to find if there is a perfect cube in [target_A, target_A + 2^584 - 1]
    # We can just take integer_cbrt of target_A and check if its cube is in range!
    
