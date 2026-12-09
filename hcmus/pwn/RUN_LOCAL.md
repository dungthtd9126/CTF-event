# Local challenge runs

Compose services bind to loopback. Run each service from its challenge folder
and stop it with `docker compose down` when finished.

## xv6

The local service listens on `127.0.0.1:1337`:

```bash
cd xv6/public
docker compose up -d
python3 solve_xv6_player.py 127.0.0.1 1337
python3 send_file.py 127.0.0.1 1337 /path/to/init.elf --no-interactive
docker compose down
```

The upload protocol is a decimal byte length followed by the raw ELF bytes.

## xv6 revenge

The local service listens on `127.0.0.1:6666`:

```bash
cd revenge_xv6/public
docker compose up -d
python3 xv6_revenge_solve.py . --output /tmp/revenge-payload.bin --host 127.0.0.1 --port 6666
docker compose down
```

To build and upload with the separate sender, omit `--host` and `--port` from
the solver command, then run:

```bash
python3 xv6_revenge_solve.py . --output /tmp/revenge-payload.bin
python3 send_file.py 127.0.0.1 6666 /tmp/revenge-payload.bin --no-interactive
```

## simple_file_manager

The exploit defaults to the bundled local binary, libc, and loader:

```bash
python3 simple_file_manager/public/simple_file_manager_exploit_fix.py
```

To run against the local container on `127.0.0.1:5000`:

```bash
cd simple_file_manager/public
docker compose up -d
python3 simple_file_manager_exploit_fix.py --host 127.0.0.1 --port 5000
docker compose down
```

## to_player_remote_bundle_auto

Run from the challenge directory; the solver scripts use the bundled process
and runtime by default:

```bash
cd notebook/to_player_remote_bundle_auto
python3 ai.py
python3 ai_in_your_style.py
python3 solve.py
```

`ai_in_your_style.py` routes local runs through `ai.py`; use `REMOTE=1` only
when intentionally targeting a remote service.
