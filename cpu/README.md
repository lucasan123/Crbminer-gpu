# Cereblix (CRB) CPU Miner

Open-source, high-performance **CPU** miner for **Cereblix (CRB)** and its
**NeuroMorph** proof-of-work.

- **AES-NI** inner loop (the per-hash scratchpad fill is the hot spot — done with
  8-way pipelined AES-NI instead of one block at a time).
- **Huge pages** support (big speedup on the 64 MiB memory-hard dataset).
- All-core threading, pool **and** solo, per-worker dashboard stats.
- Hash is **bit-identical** to the network consensus (verified by `bench_cpu` against
  pinned golden vectors).

Reference: **~40,000 H/s** on a Ryzen 9 9900X (24 threads, huge pages).

## Build

### Windows (Visual Studio / Build Tools with C++)
```
build-windows.bat
```

### Linux
```sh
sudo apt install build-essential libcurl4-openssl-dev
./build-linux.sh        # builds crbminer_cpu and bench_cpu
```

The build uses IEEE-754 doubles with **no FMA contraction** (do not add `/fp:fast` or
`-ffast-math`) so the float results match the consensus hash.

## Run
```
crbminer_cpu -addr crb1... --pool stratum.cereblix.com:3333    # pool
crbminer_cpu -addr crb1... --pool stratum.cereblix.com:3334    # solo (port 3334)
```
Options: `-threads N`, `-worker NAME` (default: hostname). Track rigs at
https://cereblix.com/pool.html

**Huge pages** (recommended):
- Windows: `secpol.msc` → *Lock pages in memory* → add your user → log out/in → run as Admin.
- Linux: `sudo sysctl -w vm.nr_hugepages=1280`, then run with `sudo`.

## Developer fee
This miner includes a **6% developer fee** (constant `DEV_FEE_PCT` in
[`crbminer_cpu.cpp`](crbminer_cpu.cpp)), disclosed at startup. 94% goes to your address.

## How it stays current
NeuroMorph re-derives its VM parameters every epoch (4096 blocks, ~2.8 days). The miner reads
the epoch seed from the pool/node and **rebuilds its parameters + 64 MiB dataset automatically**.

## Credits & license
The NeuroMorph algorithm, network and pool protocol are by the **Cereblix** project
(https://cereblix.com / https://github.com/CereblixCRB/cereblix). This is an independent miner.

> Pick a license before publishing (e.g. add a `LICENSE` file). Note: a permissive license
> (MIT/Apache) lets anyone fork and remove the dev fee; "all rights reserved" / source-available
> keeps it viewable but not freely modifiable.
