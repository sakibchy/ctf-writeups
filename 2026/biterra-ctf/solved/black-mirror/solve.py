#!/usr/bin/env python3
"""Black Mirror Memory Fragments — reconstruct the t_river key from the backup.

The two chat fragments live in recovered_messages (t_river seq 6 & 8); the tail
is the porch-still JPEG EXIF UserComment. Concatenate in order, base64-decode.
"""
import base64

# river seq 6 (deleted-row rebuild): "Start the base64 key with ..."
frag1 = "Yml0Y3Rme3tzbTF0aDNy"
# river seq 8 (freelist carve): "Then continue ..."
frag2 = "MzNuX3RocjM0ZF9y"
# att_river_photo porch still EXIF UserComment (ch_x7 + ch_y4)
porch = "M2Fzc2VtYmxlZF80Y3Jvc3NfZnJhZ21lbnRzfX0="

combined = frag1 + frag2 + porch
print("combined b64:", combined)
print("flag:", base64.b64decode(combined).decode())
# -> bitctf{{sm1th3r33n_thr34d_r3assembled_4cross_fragments}}
