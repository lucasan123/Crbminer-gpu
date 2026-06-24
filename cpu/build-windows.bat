@echo off
REM Build the CPU miner on Windows. Requires Visual Studio (or Build Tools) with
REM the "Desktop development with C++" workload.
setlocal
cd /d "%~dp0"
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" set "VSWHERE=%ProgramFiles%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" ( echo [!] Visual Studio not found. Install VS Build Tools with C++. & exit /b 1 )
for /f "usebackq delims=" %%i in (`"%VSWHERE%" -latest -property installationPath`) do set "VSPATH=%%i"
if not defined VSPATH ( echo [!] Visual Studio installation not found. & exit /b 1 )
call "%VSPATH%\VC\Auxiliary\Build\vcvars64.bat" >nul
cl /nologo /O2 /arch:AVX2 /MT /EHsc /Fe:crbminer_cpu.exe crbminer_cpu.cpp
if errorlevel 1 ( echo [!] Build failed & exit /b 1 )
echo [OK] crbminer_cpu.exe
