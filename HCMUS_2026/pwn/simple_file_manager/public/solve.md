# simple_file_manager local exploit

## Run locally

From the workspace root, run the exploit against the bundled binary and glibc:

```bash
python3 simple_file_manager/public/simple_file_manager_exploit_fix.py
```

The script resolves its binary, libc, and loader from its own directory. It
uses the local process by default and returns after the `PWNED` marker is seen.
To exercise the Docker service on loopback:

```bash
cd simple_file_manager/public
docker compose up -d
python3 simple_file_manager_exploit_fix.py --host 127.0.0.1 --port 5000
docker compose down
```

## Exploit outline

`read_file()` frees the selected file but leaves its pointer in the current
directory. The stale pointer can be reused as a directory and read as a file,
leaking heap and libc addresses.

The final write uses two overlapping fake `0xa0` chunks, `B` and `A`. Freeing
both and reallocating `B` overwrites `A`'s safe-linked tcache `next` pointer.
The next allocation returns `A`; the following allocation lands at
`_IO_list_all - 0x20` and installs a fake wide FILE. Exiting triggers the wide
FILE path and reaches `system()`.

The local process launcher invokes the bundled glibc loader with
`--library-path`, instead of exporting `LD_LIBRARY_PATH` to the child shell.
That keeps the target on the challenge libc while allowing `/bin/sh` and
`cat` to load the host runtime.

## Local verification

Validated against both the bundled local runtime and the loopback Docker
service. The exploit reached the `PWNED` marker in each run.
