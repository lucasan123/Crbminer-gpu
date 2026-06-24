#!/usr/bin/env bash
# Build the GPU miner on Linux. Requires the NVIDIA CUDA Toolkit (nvcc) and libcurl.
#   sudo apt install libcurl4-openssl-dev
# Use a specific CUDA toolkit by overriding NVCC, e.g.:
#   NVCC=/usr/local/cuda-12/bin/nvcc ./build-linux.sh
set -e
cd "$(dirname "$0")"
NVCC="${NVCC:-nvcc}"

# Multi-arch: Turing(75) Ampere(86) Ada(89) Blackwell(120) + PTX for forward compat.
GEN="-gencode arch=compute_75,code=sm_75 -gencode arch=compute_86,code=sm_86 -gencode arch=compute_89,code=sm_89 -gencode arch=compute_120,code=sm_120 -gencode arch=compute_120,code=compute_120"

# -DAES_MODE=1 selects the shared-memory T-table AES path (fastest on GPU).
# IEEE float (no FMA contraction) so hashes match the network consensus.
$NVCC -O3 $GEN --fmad=false -prec-div=true -prec-sqrt=true -DAES_MODE=1 -Xcompiler -pthread \
    crbminer_gpu.cu -lcurl -o crbminer_gpu
echo "[OK] crbminer_gpu"
