#!/usr/bin/env bash
set -e
if [ ! -x ".venv/bin/python" ]; then python3 -m venv .venv; fi
.venv/bin/python -m pip install -r requirements.txt
if [ "$#" -eq 0 ]; then
  .venv/bin/python fortqrf.py --help
else
  .venv/bin/python fortqrf.py "$@"
fi
