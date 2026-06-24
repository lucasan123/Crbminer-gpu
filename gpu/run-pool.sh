#!/usr/bin/env bash
cd "$(dirname "$0")"

# ============ PUT YOUR CEREBLIX ADDRESS HERE (crb1...) ============
ADDR="YOUR_CRB_ADDRESS_HERE"
# Pool mining = port 3333.  For SOLO mining, change 3333 to 3334.
POOL="stratum.cereblix.com:3333"

if [ "$ADDR" = "YOUR_CRB_ADDRESS_HERE" ]; then
  echo "Edit run-pool.sh and set ADDR to your Cereblix address (crb1...)."
  exit 1
fi
chmod +x ./crbminer_gpu 2>/dev/null || true
# One process drives ALL GPUs (each card shows as worker gpu0/gpu1).
exec ./crbminer_gpu -addr "$ADDR" --pool "$POOL"
