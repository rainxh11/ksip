#!/bin/sh
set -eu
python3 /lab/probe.py
if [ "${LAB_TARGET}" = a ]; then
  python3 /lab/proxy-deny.py trusted
fi
