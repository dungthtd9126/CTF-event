# L Language Revenge — solve notes

## Status

Locally validated: the supplied interpreter was driven to a shell in Ubuntu 24.04. The bundled flag.txt is a fake placeholder, so this is not a recovered competition flag. No remote host and port were provided.

## Weakness and chain

Indexed string assignment retains stale Value state while its right-hand side mutates the target string. A repeated index/target evaluation turns this into string length corruption and byte-wise memory read/write. The solver leaks PIE, follows DT_DEBUG to libc, resolves system and environ through GNU hash, finds the interpreter return slot, and writes a ROP chain for system("/bin/sh").

## Run

Install the solver dependency:

    python3 -m pip install -r requirements.txt

Then run:

    python3 solve.py

The solver launches chall_release in Ubuntu 24.04 with Docker and reads the local flag path after obtaining the shell. For a supplied endpoint:

    python3 solve.py --remote HOST PORT

The host's system libraries are incompatible with the supplied libc; use the Docker runner.

## Reuse note

A public “L Language Revenge” write-up informed the bug mechanism and exploitation approach. This write-up and solver are adapted to this workspace's binary Build ID; they are not an independent solve.

