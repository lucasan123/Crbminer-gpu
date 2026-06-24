#!/usr/bin/env bash
# Build the optimized CPU miner on Linux (AES-NI + libcurl).
# Dependencies:  sudo apt install build-essential libcurl4-openssl-dev
set -e
cd "$(dirname "$0")"

# miner (uses libcurl for the pool HTTPS API)
g++ -O3 -march=native -maes -mavx2 -msse4.1 -ffp-contract=off -pthread \
    crbminer_cpu.cpp -lcurl -o crbminer_cpu
echo "[OK] crbminer_cpu"

# benchmark (no network; verifies the hash against the golden test vectors)
g++ -O3 -march=native -maes -mavx2 -msse4.1 -ffp-contract=off -pthread \
    bench_cpu.cpp -o bench_cpu
echo "[OK] bench_cpu"

echo
echo "Huge pages on Linux (recommended, big speedup):"
echo "  sudo sysctl -w vm.nr_hugepages=1280     # ~2.5 GB of 2 MB pages"
echo "  then run with sudo."
