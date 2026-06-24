# Cereblix (CRB) GPU Miner

Open-source **NVIDIA GPU** miner for **Cereblix (CRB)** and its **NeuroMorph**
proof-of-work, in CUDA.

- A **faithful CUDA port** of the NeuroMorph hash — bit-identical to the network consensus
  (verified by `neuromorph_gpu` against the pinned golden vector).
- **Shared-memory AES T-tables** (`-DAES_MODE=1`) — the fast path on GPU.
- **One process drives every GPU** in the system (each card = worker `gpu0`, `gpu1`, …).
- Pool **and** solo, per-worker dashboard stats.

Reference: **~22,000 H/s** per RTX 5060 Ti.

> Note: NeuroMorph is deliberately CPU-friendly — it is memory-bound on a per-thread 2 MiB
> scratchpad, which caps GPU throughput. A modern CPU is usually more efficient per watt.
> `neuromorph_gpu.cu` is a benchmark/experiment that documents this.

## Build
Requires the **NVIDIA CUDA Toolkit** (nvcc).

### Windows (CUDA Toolkit + Visual Studio with C++)
```
build-windows.bat
```

### Linux
```sh
sudo apt install libcurl4-openssl-dev
./build-linux.sh
# build with a specific toolkit:  NVCC=/usr/local/cuda-12/bin/nvcc ./build-linux.sh
```
Multi-arch by default (Turing → Blackwell + PTX). Built with IEEE float / no FMA so hashes
match the consensus. The binary's CUDA version sets the minimum NVIDIA driver — ship a CUDA 12
build alongside a CUDA 13 one if you want to support older drivers.

## Run
```
crbminer_gpu -addr crb1... --pool stratum.cereblix.com:3333     # pool (all GPUs)
crbminer_gpu -addr crb1... --pool stratum.cereblix.com:3334     # solo (port 3334)
crbminer_gpu -addr crb1... -devices 0,2                         # pick specific cards
```
Options: `-worker NAME` (cards become `NAME-gpu0/1`), `-devices LIST`.
Track rigs at https://cereblix.com/pool.html

## Developer fee
This miner includes a **6% developer fee** (constant `DEV_FEE_PCT` in
[`crbminer_gpu.cu`](crbminer_gpu.cu)), disclosed at startup. 94% goes to your address.

## How it stays current
NeuroMorph re-derives its parameters every epoch (~2.8 days). The miner reads the epoch seed
and **rebuilds its parameters + 64 MiB dataset automatically**.

## Credits & license
The NeuroMorph algorithm, network and pool protocol are by the **Cereblix** project
(https://cereblix.com / https://github.com/CereblixCRB/cereblix). This is an independent miner.

> Pick a license before publishing. A permissive license (MIT/Apache) lets anyone fork and
> remove the dev fee; "all rights reserved" / source-available keeps it viewable but not
> freely modifiable.
