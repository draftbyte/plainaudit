#!/bin/sh
# Run the plainaudit test suite. stdlib only, offline.
set -e
cd "$(dirname "$0")"
python3 -m unittest test_plainaudit -v 2>&1
