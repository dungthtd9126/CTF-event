# L Language Revenge — solve notes

## Result

- Category: pwn; native x86-64 C++ interpreter.
- Supplied ELF: Build ID `b74a42f9afdb303e860f7484331335f5eb979d01`, SHA-256 `2305406e6d6528075818071198b7df46037b47f63bd8d58e54d78b871fbbf250`.
- Mitigations: PIE, Full RELRO, stack canary, NX, and SHSTK/IBT GNU properties.
- Input is an L program terminated by `__EOF__`; the prompt is `Send your program (end with __EOF__):`.
- Local validation reached a shell and read the bundled flag file. That file contains a placeholder, so no organizer flag was recovered.
- Reuse disclosure: the related predecessor write-up in the local training mirror informed the initial primitive and chain. The current build’s leak and ELF offsets were checked against this binary; this was not an independent solve.

## Bug and primitives

`KVisitor::visitAssignstat` validates an indexed string target, evaluates the right-hand side, and then evaluates the index expression again for the store. The `ix()` helper returns zero the first time and attacker-controlled `o` afterward. The right-hand-side helper replaces `s` and allocates or reuses another `Value`, leaving the first target pointer stale.

The trigger is `o=-8; v=200; n=0; s[ix()]=rm();`. GDB stopped before the final store with index `-8`, byte value `0xc8`, and the stale target’s string buffer at `r15+0x18`. The write changes the string length field from 8 to 200. Reusing the stale `Value` with `h=b` makes the same assignment form a byte-wise arbitrary write. Repointing the string data pointer and setting its size to `65535` gives arbitrary reads through `c[x]`.

The confirmed leaks for this build are:

- String buffer: `d = rr(144) - 160` (`rr(144)` reads `d + 0xa0`).
- PIE base: `p = rr(88) - 1011136` (`rr(88)` reads a pointer at PIE offset `0xf6dc0`).

The predecessor’s PIE subtraction was 32 bytes smaller and produced a non-page-aligned result on this binary.

## Control-flow chain

The payload reads `DT_DEBUG` from the value field at PIE offset `0xfbaf8`, follows `r_debug` and `link_map` to libc, and resolves `system` and `environ` through libc’s GNU hash and dynamic symbol table. It scans down from `environ` for the saved return address `p+0x3c884`, writes `/bin/sh\0` to `d`, then replaces the return slot with `ret` (`p+0x1401a`), `pop rdi; ret` (`p+0x2218e`), `d`, and `system`.

The ELF’s SHSTK property note does not establish that shadow-stack enforcement is active. The ROP chain was validated only in the local host runtime.

## Run

From this directory:

```sh
python3 solve.py
python3 solve.py REMOTE HOST=host PORT=5000
```

The local runner invokes the ELF through `/lib64/ld-linux-x86-64.so.2`. The remote runner sends `cat /home/ctf/flag.txt` after the shell is reached, matching the supplied Dockerfile.
