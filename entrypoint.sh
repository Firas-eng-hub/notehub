#!/usr/bin/env bash
set -e
# The attacker's collector and the app run side by side in this lab container,
# so the admin bot's in-container browser can reach http://127.0.0.1:8000.
cp db.seed.json db.json   # every start begins from the clean seed
python listener.py &
exec python app.py
