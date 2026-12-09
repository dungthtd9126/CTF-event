# BKISC CTF 2026 — L Language Revenge

## Summary

- Category: pwn, native x86-64 C++ interpreter.
- Status: local shell validated; bundled flag is a placeholder; no remote endpoint was supplied.
- Supplied ELF Build ID: `b74a42f9afdb303e860f7484331335f5eb979d01`.
- Reuse: a related predecessor write-up in the local training mirror informed the vulnerability mechanism and exploit outline. The current build’s leaks and ELF offsets were verified locally, so this is an adapted solve, not an independent solve.

## Vulnerability

`KVisitor::visitAssignstat` validates an indexed string target before evaluating the right-hand side, then evaluates the index again for the final store. The first `ix()` call returns zero and changes `n`; the second returns attacker-controlled `o`. During the right-hand side, `rm()` replaces `s` and `c`, allowing the stale target `Value` to refer to a reused string object.

The trigger is:

```text
o=-8; v=200; n=0; s[ix()]=rm();
```

GDB confirmed the final store used index `-8` and byte `0xc8`, overwriting the string’s length field from 8 to 200. The exploit then uses the stale `Value` reuse in `am()` to create a byte-wise arbitrary write. `pt()` redirects the string data pointer and sets its length to `65535`, enabling arbitrary reads through `c[x]`.

## Exploit chain

For this supplied build, `d=rr(144)-160` recovers the string buffer and `p=rr(88)-1011136` recovers the PIE base. The predecessor’s corresponding PIE subtraction was 32 bytes short for this ELF.

The solver reads the `DT_DEBUG` value at `p+0xfbaf8`, walks `r_debug` and `link_map` to libc, then resolves `system` and `environ` from libc’s GNU hash and symbol table. Starting from `environ`, it finds the stack slot holding `p+0x3c884`. It writes `/bin/sh\0` at `d` and replaces that return slot with:

```text
p+0x1401a       ret
p+0x2218e       pop rdi; ret
d               "/bin/sh"
system
```

When the interpreter returns, the chain invokes `system("/bin/sh")`. The script sends a command to read `/home/ctf/flag.txt`.

The binary has PIE, Full RELRO, a stack canary, NX, and SHSTK/IBT GNU properties. The property note alone does not prove SHSTK was enabled; the ROP validation applies to the local host runtime used here.

## Run and validation

```sh
python3 solve.py
python3 solve.py REMOTE HOST=host PORT=5000
```

The local run reached the shell and read the bundled file. Its contents are a placeholder, not the competition flag. The remote mode is prepared for an organizer endpoint but was not exercised.

The pwntools script follows the local `genscr` scaffold style (`context.binary`, short tube aliases, and an optional `GDB()` helper). It uses `flat()` and `p64()` for the ROP and `/bin/sh` qwords; a FILE structure is not involved.
