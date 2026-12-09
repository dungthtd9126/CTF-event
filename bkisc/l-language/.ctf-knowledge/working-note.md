# Working note — L Language Revenge

- Date: 2026-12-02
- Mode: resume
- Scope: supplied BKISC CTF challenge files and any organizer-provided endpoint; no endpoint was supplied.
- Artifact: x86-64 native interpreter, Build ID 49cfb4e3fbda7aeca400af6c28015dc55573aa7e; provided loader/libc; Dockerfile specifies Ubuntu 24.04.
- Reuse: exact public write-up material influenced the mechanism and strategy; do not claim independent solving.
- Confirmed: indexed assignment permits stale Value state after RHS mutation; on this build the trigger expanded string length to 200. Byte-wise memory access leaked PIE and allowed the solver to reach a shell.
- Exploit chain: PIE leak → DT_DEBUG/r_debug/link_map → libc GNU hash resolution of system/environ → stack scan for interpreter return site → ROP to system("/bin/sh").
- Runtime note: host libraries fail with a GLIBC_ABI_DT_X86_64_PLT mismatch; Ubuntu 24.04 container works.
- Flag state: local flag.txt is a fake placeholder; no organizer flag/remote host was available.
- Files: solve.py, solve.md, write_up_train/l-language/wu.md.
- Next: provide the organizer endpoint or real local flag artifact if the actual flag is needed.
- Redaction: no real credentials or challenge secrets captured.

