@echo off
REM Build the GPU miner on Windows. Requires the CUDA Toolkit and Visual Studio
REM (or Build Tools) with the C++ workload.
setlocal
cd /d "%~dp0"
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" set "VSWHERE=%ProgramFiles%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" ( echo [!] Visual Studio not found. & exit /b 1 )
for /f "usebackq delims=" %%i in (`"%VSWHERE%" -latest -property installationPath`) do set "VSPATH=%%i"
if not defined VSPATH ( echo [!] Visual Studio installation not found. & exit /b 1 )
call "%VSPATH%\VC\Auxiliary\Build\vcvars64.bat" >nul
REM -DAES_MODE=1 selects the shared-memory T-table AES path (fastest on GPU).
REM Multi-arch: Turing(75) Ampere(86) Ada(89) Blackwell(120) + PTX for forward compat.
set GENCODE=-gencode arch=compute_75,code=sm_75 -gencode arch=compute_86,code=sm_86 -gencode arch=compute_89,code=sm_89 -gencode arch=compute_120,code=sm_120 -gencode arch=compute_120,code=compute_120
nvcc -O3 %GENCODE% --fmad=false -prec-div=true -prec-sqrt=true -allow-unsupported-compiler -DAES_MODE=1 -o crbminer_gpu.exe crbminer_gpu.cu
if errorlevel 1 ( echo [!] Build failed & exit /b 1 )
echo [OK] crbminer_gpu.exe (multi-arch)
