# Cereblix (CRB) Miner — CPU & GPU

A fast miner for **Cereblix (CRB)** and its **NeuroMorph** CPU proof-of-work, for
**Windows** and **Linux**.

- **CPU miner** — AES-NI inner loop, huge pages, all-core scaling.
- **GPU miner (NVIDIA)** — CUDA, shared-memory AES T-tables, **one process drives all GPUs**.
- Pool **and** solo, selectable pool/port, per-worker dashboard stats, automatic epoch adaptation.

## Download

| Platform | Folder | Notes |
|---|---|---|
| Windows x64 | [`windows/`](windows) | needs a recent NVIDIA driver for the GPU miner (CUDA 13) |
| Linux x64 | [`linux/`](linux) | GPU comes in **CUDA 12** and **CUDA 13** builds — pick by your driver |

## Quick start
1. Create a wallet at https://cereblix.com/wallet/ and copy your `crb1…` address.
2. Open the run script and set your address:
   - Windows: edit `run-cpu.bat` / `run-gpu.bat`
   - Linux: edit `run-cpu.sh` / `run-gpu.sh`
3. Start it (double-click the `.bat`, or `./run-cpu.sh` on Linux).

## Selecting the pool / solo
Use `--pool HOST:PORT` like other miners. **Port 3333 = pool**, **port 3334 = solo**:
```
crbminer_cpu -addr crb1... --pool stratum.cereblix.com:3333     # pool (steady payouts)
crbminer_cpu -addr crb1... --pool stratum.cereblix.com:3334     # solo (whole 50 CRB blocks, lottery)
crbminer_gpu -addr crb1... --pool ru.cereblix.com:3333          # RU/CIS relay
```
All options:
```
-addr crb1...           your payout address (required)
--pool HOST:PORT        pool host; 3333 = pool, 3334 = solo
-worker NAME            rig name on the dashboard (CPU default: hostname; GPU: gpu0/gpu1)
-threads N              CPU threads (default: all logical cores)
-devices 0,1            GPU: pick specific cards (default: all)
```
Track your rigs at **https://cereblix.com/pool.html** (enter your address).

## CPU performance — huge pages
The single biggest speedup. Enabled automatically once the OS allows it:
- **Windows:** `secpol.msc` → Local Policies → User Rights Assignment → *Lock pages in memory*
  → add your user → log out/in → run as Administrator. Startup should say `large pages: yes`.
- **Linux:** `sudo sysctl -w vm.nr_hugepages=1280`, then run with `sudo`.

Reference: ~40,000 H/s on a Ryzen 9 9900X (24 threads, huge pages); ~22,000 H/s per RTX 5060 Ti.

## Developer fee
This miner contributes **6%** of mining time to the developer. This is disclosed, shown at
startup, and standard for mining software. The remaining 94% goes to your address.

## Notes
- The NeuroMorph algorithm changes its parameters every epoch (~2.8 days). The miner detects this
  and **rebuilds itself automatically** — it keeps working across epochs with no updates.
- Antivirus software may flag miners as PUA. Add an exclusion for the miner folder.
- **GPU drivers:** the GPU miner needs an NVIDIA driver matching its CUDA version. On Linux, if the
  CUDA 13 build won't start, use the **CUDA 12** build (`crbminer_gpu_cuda12`).

## License & credits
Proprietary freeware — see [NOTICE.txt](NOTICE.txt). The NeuroMorph algorithm, network and pool
protocol are by the **Cereblix** project (https://cereblix.com). This is an independent miner.
