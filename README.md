# Cereblix (CRB) Miner — CPU & GPU

Open-source, high-performance miner for **Cereblix (CRB)** and its **NeuroMorph**
CPU proof-of-work. Windows and Linux.

- ⚙️ **CPU** — AES-NI inner loop, huge pages, all-core scaling (~40 kH/s on a Ryzen 9 9900X).
- 🎮 **GPU (NVIDIA)** — CUDA, shared-memory AES T-tables, **one process drives every GPU** (~22 kH/s per RTX 5060 Ti).
- 🌐 Pool **and** solo, selectable pool/port, per-worker dashboard stats.
- 🔁 Auto-adapts to the NeuroMorph epoch change (~2.8 days) — no updates needed.
- ✅ Hash is **bit-identical** to the network consensus (verified against pinned golden vectors).

## Get it

**Prebuilt binaries:** see the [**Releases**](../../releases) page (Windows `.zip`, Linux `.tar.gz`).

**Build from source:** the code is in [`cpu/`](cpu) and [`gpu/`](gpu).

## Build from source

### CPU
```sh
# Windows (Visual Studio / Build Tools with C++)
cpu\build-windows.bat

# Linux
sudo apt install build-essential libcurl4-openssl-dev
cd cpu && ./build-linux.sh
```

### GPU (needs the NVIDIA CUDA Toolkit)
```sh
# Windows (CUDA Toolkit + Visual Studio)
gpu\build-windows.bat

# Linux
sudo apt install libcurl4-openssl-dev
cd gpu && ./build-linux.sh          # NVCC=/usr/local/cuda-12/bin/nvcc ./build-linux.sh to pick a toolkit
```
Built with IEEE-754 doubles and no FMA contraction so hashes match the consensus — don't add
`/fp:fast` or `-ffast-math`.

## Run
Select the pool with `--pool HOST:PORT` — **port 3333 = pool**, **port 3334 = solo**:
```
crbminer_cpu -addr crb1... --pool stratum.cereblix.com:3333     # CPU, pool
crbminer_gpu -addr crb1... --pool stratum.cereblix.com:3334     # GPU, solo
```
Options: `-worker NAME`, `-threads N` (CPU), `-devices 0,1` (GPU).
Each rig shows separately on the dashboard (CPU = hostname, GPUs = `gpu0`, `gpu1`, …):
👉 https://cereblix.com/pool.html

**Huge pages** (big CPU speedup):
- Windows: `secpol.msc` → *Lock pages in memory* → add your user → log out/in → run as Administrator.
- Linux: `sudo sysctl -w vm.nr_hugepages=1280`, then run with `sudo`.

## Developer fee
This miner includes a **6% developer fee** (constant `DEV_FEE_PCT` in the source), disclosed at
startup. The remaining 94% goes to your address.

## Notes
- The NeuroMorph algorithm changes its parameters every epoch (~2.8 days); the miner detects this
  and **rebuilds itself automatically**.
- Antivirus software may flag miners as PUA — add an exclusion for the miner folder.
- The GPU binary's CUDA version sets the minimum NVIDIA driver. On Linux, a **CUDA 12** build is
  provided alongside **CUDA 13** for older drivers.

## License & credits
[MIT](LICENSE). The NeuroMorph algorithm, network and pool protocol are by the **Cereblix**
project (https://cereblix.com · https://github.com/CereblixCRB/cereblix). This is an independent
miner implementation.
