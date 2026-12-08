#!/usr/bin/env bash
set -euo pipefail

# Demo scan against localhost (safe local test)
python bonel.py scan --target 127.0.0.1 --profile quick --no-ai --output demo_localhost --i-have-authorization
