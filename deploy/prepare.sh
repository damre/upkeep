#!/usr/bin/env bash
# Build the Python environment, also when a system upgrade brought a new Python version and broke it.
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"
venv/bin/python -c 'import fastapi, uvicorn, httpx, pydantic_core' 2>/dev/null && exit 0
echo "Building the Python environment"
rm -rf venv.new
python3 -m venv venv.new
venv.new/bin/python -m pip install --quiet --disable-pip-version-check -r requirements.txt
rm -rf venv
mv venv.new venv  # only `venv/bin/python -m ...` is used, which keeps working after a rename
