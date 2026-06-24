#!/usr/bin/env bash
# Cereblix CPU miner (POOL) - Linux
cd "$(dirname "$0")"

# ====== SET YOUR OWN CEREBLIX ADDRESS HERE (crb1...) ======
ADDR="YOUR_CRB_ADDRESS_HERE"
THREADS="${THREADS:-$(nproc)}"
WORKER="${WORKER:-$(hostname)}"

if [ "$ADDR" = "YOUR_CRB_ADDRESS_HERE" ]; then
  echo "Edit run-pool.sh and set ADDR to your Cereblix address (crb1...)."
  echo "Create one at https://cereblix.com/wallet/"
  exit 1
fi
chmod +x ./crbminer_cpu 2>/dev/null || true
exec ./crbminer_cpu -addr "$ADDR" -threads "$THREADS" -worker "$WORKER"
