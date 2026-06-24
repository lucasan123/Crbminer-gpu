@echo off
cd /d "%~dp0"
title Cereblix GPU miner (POOL)

REM ====== SET YOUR OWN CEREBLIX ADDRESS HERE (crb1...) ======
set "ADDR=YOUR_CRB_ADDRESS_HERE"

if "%ADDR%"=="YOUR_CRB_ADDRESS_HERE" (
  echo Edit run-pool.bat and set ADDR to your Cereblix address ^(crb1...^).
  echo Create one at https://cereblix.com/wallet/
  pause & exit /b 1
)
REM One process drives ALL detected GPUs. Each card shows as worker gpu0/gpu1.
REM Pick specific cards with:  -devices 0,1
crbminer_gpu.exe -addr %ADDR%
pause
