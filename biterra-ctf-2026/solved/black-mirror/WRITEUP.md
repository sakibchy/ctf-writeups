# Black Mirror Memory Fragments — Forensics / Medium — SOLVED ✅

**Flag:** `bitctf{sm1th3r33n_thr34d_r3assembled_4cross_fragments}`
(scoreboard prints/accepts double braces: `bitctf{{sm1th3r33n_thr34d_r3assembled_4cross_fragments}}`)

**File:** `1781949803_black-mirror-memory-fragments-backup.tar` (corrupted Smithereen mobile backup).

## Structure
```
app_export/messages.db                 SQLite (tables: contacts, threads, messages, recovered_messages)
app_export/cache/ch_*.dat              attachment chunks (reassemble per attachment_index.json)
app_export/metadata/contacts.json      thread trust scores / source buckets
app_export/metadata/attachment_index.json   chunk_files order per attachment
decoy/quarantine_note.txt              red herring
```

## Sorting real evidence from noise
Three threads; only **`t_river`** matters:
- **`t_echo` / echo.support** — `trust_score 14`, `unsigned`, `quarantine_restore`. Banner chunks
  `ch_e1.dat`+`ch_e2.dat` reassemble to a **PNG** phishing lure ("official_support_only::ignore other
  threads"). The `quarantine_note.txt` hint ("reassembles to a different file type than the signed
  camera media") flags it as the decoy. **Discard.**
- **`t_mara`** — receipt PDF (`ch_m1/m2`) + parking-stub JPEG (`ch_s1/s2`); messages explicitly say the
  images prove "nothing about the cabin". **Irrelevant.**
- **`t_river`** — `trust_score 88`, `signed`. Real evidence, scattered across the live `messages` table
  and the `recovered_messages` table (recovery_source: freelist carve, WAL merge, deleted-row rebuild,
  page-slack carve, overflow-page rebuild).

## Reassembly steps
1. **Draft note** (`att_river_final` = `ch_5a` + `ch_2c` + `ch_9f`, order from `attachment_index.json`):
   > "Recovered draft note: combine both chat fragments first, then append the porch still UserComment
   > and base64-decode the result."
2. **Two chat fragments** from `recovered_messages` (t_river):
   - seq 6 (deleted-row rebuild): "Start the base64 key with `Yml0Y3Rme3tzbTF0aDNy`"
   - seq 8 (freelist carve): "Then continue `MzNuX3RocjM0ZF9y`"
3. **Porch still** (`att_river_photo` = `ch_x7` + `ch_y4`), JPEG EXIF `UserComment=M2Fzc2VtYmxlZF80Y3Jvc3NfZnJhZ21lbnRzfX0=`
4. Concatenate **in order** (frag1 ‖ frag2 ‖ porch UserComment) and base64-decode:

| piece | base64 | decodes to |
|---|---|---|
| frag1 | `Yml0Y3Rme3tzbTF0aDNy` | `bitctf{{sm1th3r` |
| frag2 | `MzNuX3RocjM0ZF9y` | `33n_thr34d_r` |
| porch | `M2Fzc2VtYmxlZF80Y3Jvc3NfZnJhZ21lbnRzfX0=` | `3assembled_4cross_fragments}}` |

```
Yml0Y3Rme3tzbTF0aDNyMzNuX3RocjM0ZF9yM2Fzc2VtYmxlZF80Y3Jvc3NfZnJhZ21lbnRzfX0=
  -> bitctf{{sm1th3r33n_thr34d_r3assembled_4cross_fragments}}
```

## One-liner solver
See `solve.py`. The `att_river_route` (`ch_r1/r2`) and `att_mara_*` attachments are filler;
the echo PNG is the trap.
