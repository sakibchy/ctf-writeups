from pwn import remote, context
import re, time
context.log_level='error'

def solve(grid, n):
    # unknowns/equations indexed by cell i = r*n+c
    N = n*n
    rows = []   # each row: (bitmask over presses, rhs)
    for r in range(n):
        for c in range(n):
            i = r*n+c
            mask = 1 << i
            for dr,dc in ((1,0),(-1,0),(0,1),(0,-1)):
                rr,cc = r+dr, c+dc
                if 0<=rr<n and 0<=cc<n:
                    mask |= 1 << (rr*n+cc)
            rows.append([mask, grid[r][c]])
    # Gaussian elimination over GF(2)
    where = [-1]*N
    row = 0
    for col in range(N):
        piv = -1
        for k in range(row, len(rows)):
            if (rows[k][0] >> col) & 1:
                piv = k; break
        if piv == -1:
            continue
        rows[row], rows[piv] = rows[piv], rows[row]
        for k in range(len(rows)):
            if k != row and ((rows[k][0] >> col) & 1):
                rows[k][0] ^= rows[row][0]
                rows[k][1] ^= rows[row][1]
        where[col] = row
        row += 1
    # consistency check
    for k in range(len(rows)):
        if rows[k][0] == 0 and rows[k][1] == 1:
            return None
    x = [0]*N
    for col in range(N):
        if where[col] != -1:
            x[col] = rows[where[col]][1]
    presses = [(i//n, i%n) for i in range(N) if x[i]]
    return presses

io = remote('107.170.0.145', 9000)
buf = b""
def readline(timeout=8):
    global buf
    while b"\n" not in buf:
        d = io.recv(timeout=timeout)
        if not d: break
        buf += d
    if b"\n" in buf:
        line, buf = buf.split(b"\n",1)
        return line.decode(errors='replace')
    out, buf = buf.decode(errors='replace'), b""
    return out

flag = None
chamber = 0
deadline = time.time()+120
while time.time() < deadline:
    line = readline()
    if line is None: break
    s = line.strip()
    if not s:
        continue
    #print("S:", s)
    if 'bitctf' in s.lower() or 'bitflag' in s.lower() or 'flag{' in s.lower() or '{{' in s:
        print("LINE:", s)
        flag = s
        # keep reading a bit more
        continue
    m = re.match(r'GRID (\d+)', s)
    if m:
        n = int(m.group(1))
        grid = []
        for _ in range(n):
            gl = readline()
            grid.append([int(x) for x in gl.split()])
        # expect AWAITING SOLUTION
        pr = solve(grid, n)
        if pr is None:
            print("NO SOLUTION for chamber", grid); break
        payload = "PRESSES %d\n" % len(pr) + "".join("%d %d\n" % (r,c) for r,c in pr)
        io.send(payload.encode())
        chamber += 1
        #print("solved chamber", chamber, "presses", len(pr))
    elif 'CHAMBER' in s:
        pass
if flag:
    print("\n=== FLAG LINE ===\n", flag)
# drain remaining
time.sleep(1)
try:
    rest = io.recv(timeout=3).decode(errors='replace')
    print("=== TAIL ===\n", rest)
except Exception:
    pass
io.close()
