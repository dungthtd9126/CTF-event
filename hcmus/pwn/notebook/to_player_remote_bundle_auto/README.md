# Local run guide

Run commands from this directory. The bundled `prob`, `prob_patched`, and
`libs/` files provide the challenge binary and runtime. Local runs use the
bundled process by default; `ai_in_your_style.py` routes to the verified local
solver because its original remote stack scan is too slow for local execution.

```bash
cd /home/saitomu/workspace/main/CTF-event/hcmus/pwn/notebook/to_player_remote_bundle_auto
python3 ai.py
python3 ai_in_your_style.py
python3 solve.py
```

To regenerate the patched local binary:

```bash
bash patched.sh ./prob ./prob_patched
```

For an explicitly authorized remote service, `ai.py` accepts `--remote
--host HOST --port PORT`. `solve.py` accepts `REMOTE=1 HOST=HOST PORT=PORT`.
