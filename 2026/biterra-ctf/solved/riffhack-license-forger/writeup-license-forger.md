---
title: "Riffhack License Forger"
ctf: "BitCTF"
date: 2026-06-21
category: reverse
difficulty: easy
points: 100
flag_format: "bitctf{{...}}"
author: "sakib"
---

# Riffhack License Forger

## Summary

A stripped x86-64 PIE ELF gates "paid" features behind a two-stage local activation
check. Stage 1 validates a 20-char license key through layered byte/XOR/sum
constraints (not a single `strcmp`); stage 2 rebuilds a "builder secret" at runtime,
prints it, and uses its hash as an XOR keystream to decrypt the receipt that contains
the flag.

## Solution

### Step 1: Reverse the stage-1 validator

`file` shows a stripped PIE ELF; `strings` shows a two-stage flow and `strcmp`/`strncmp`.
The "garbage" strings (`<Ru(`, `<Tu%`…) are actually `cmp al, imm8` opcodes — the key is
checked character-by-character. Disassembling the validator (`objdump -d -M intel`) gives
the constraints (`len==0x14`; `key[1]=key[0]-0xA`; digit run `key[9..12]` accumulates to
`0x7EA`=2026; XOR/sum relations on `OPEN`; `key[18]='!'`, `key[19]==key[18]`):

```
RH-TRIAL-2026-OPEN!!
```

### Step 2: Let the binary rebuild the stage-2 secret, then decrypt

The hint ("activation key is rebuilt at runtime") is literal: once stage 1 passes, the
program prints the recovered builder secret `FORGE-STAGE-2`. That string hashes (FNV-1a
variant, seed `0x8f31a5`, prime `0x1000193`, `rol 5`, 20 bytes) to `0xc7662a57`, which is
the required value *and* the XOR key used to decrypt the receipt. Feeding it back drops
the flag:

```bash
# from the challenge binary to the flag, no patching needed
F=1782035205_riffhack_license_forger
chmod +x "$F"
printf 'RH-TRIAL-2026-OPEN!!\nFORGE-STAGE-2\n' | ./"$F"
# license> stage one accepted. builder secret recovered:
# FORGE-STAGE-2
# builder secret> paid builder receipt unlocked:
# bitctf{{r1ff_l1c3n53_m4k3r_unl0ck3d}}
```

Note: the flag uses the double-brace `bitctf{{...}}` format (as printed).

## Flag

```
bitctf{{r1ff_l1c3n53_m4k3r_unl0ck3d}}
```
