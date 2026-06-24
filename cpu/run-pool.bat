@echo off
cd /d "%~dp0"
title Cereblix CPU miner (POOL)

REM ====== SET YOUR OWN CEREBLIX ADDRESS HERE (crb1...) ======
set "ADDR=YOUR_CRB_ADDRESS_HERE"
REM Threads: default = all logical CPUs. Override if you want.
set "THREADS=%NUMBER_OF_PROCESSORS%"
REM Worker name on the pool dashboard (default = this PC's name).
set "WORKER=%COMPUTERNAME%"

if "%ADDR%"=="YOUR_CRB_ADDRESS_HERE" (
  echo Edit run-pool.bat and set ADDR to your Cereblix address ^(crb1...^).
  echo Create one at https://cereblix.com/wallet/
  pause & exit /b 1
)
crbminer_cpu.exe -addr %ADDR% -threads %THREADS% -worker %WORKER%
pause
