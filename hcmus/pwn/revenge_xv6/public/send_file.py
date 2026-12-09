#!/usr/bin/env python3
from pwn import *
import argparse
import sys

def main():
    parser = argparse.ArgumentParser(description="Upload an xv6-revenge init program")
    parser.add_argument("host")
    parser.add_argument("port", type=int)
    parser.add_argument("file")
    parser.add_argument("--no-interactive", action="store_true", help="collect output until the service closes")
    args = parser.parse_args()

    with open(args.file, "rb") as f:
        payload = f.read()

    io = remote(args.host, args.port)

    # Protocol: first line = decimal byte length, then exactly that many raw bytes.
    # The server reads precisely `len` bytes, so no shutdown/EOF is needed.
    io.sendline(str(len(payload)).encode())
    io.send(payload)

    if args.no_interactive:
        sys.stdout.buffer.write(io.recvall(timeout=12))
    else:
        io.interactive()

if __name__ == "__main__":
    main()
