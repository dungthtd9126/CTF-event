# Session checkpoint — L Language Revenge

## Objective
Finish the supplied BKISC CTF pwn challenge and leave a runnable solver and write-up.

## Confirmed state
- Local exploit succeeds against the supplied binary in Ubuntu 24.04.
- The bug is stale target/index state in an indexed string assignment with side effects.
- Chain: byte-wise memory access → PIE leak → DT_DEBUG/link_map → GNU hash lookup of libc system/environ → stack return-slot overwrite → system("/bin/sh").
- The bundled flag is a placeholder; no real flag or remote endpoint was provided.
- A public exact-challenge write-up influenced the solve, so it is not independent.

## Files
- solve.py: complete local and optional remote runner.
- solve.md: short solve notes.
- write_up_train/l-language/: submission-style write-up, metadata, attempts, and reusable technique note.

## Remaining work
- None for the local exploit/write-up. A real flag requires an organizer endpoint or non-placeholder flag file.

