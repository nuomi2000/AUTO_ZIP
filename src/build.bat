@echo off
setlocal
set "SRC_DIR=%~dp0"
set "OUT_EXE=%SRC_DIR%..\AUTO_ZIP.exe"
set "OBJ_FILE=%SRC_DIR%auto_zip.obj"

set "VCVARS="
for %%P in (
    "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
    "C:\Program Files\Microsoft Visual Studio\2022\Professional\VC\Auxiliary\Build\vcvars64.bat"
    "C:\Program Files\Microsoft Visual Studio\2022\Enterprise\VC\Auxiliary\Build\vcvars64.bat"
    "C:\Program Files\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
    "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
) do (
    if not defined VCVARS if exist %%P set "VCVARS=%%~P"
)

if not defined VCVARS (
    echo [ERROR] Visual Studio 2022 vcvars64.bat not found.
    exit /b 1
)

call "%VCVARS%" >nul
if errorlevel 1 (
    echo [ERROR] Failed to initialize MSVC x64 environment.
    exit /b 1
)

cl /nologo /std:c++20 /O2 /GL /MT /EHsc /utf-8 /DNDEBUG /W4 /Fo"%OBJ_FILE%" /Fe"%OUT_EXE%" "%SRC_DIR%auto_zip.cpp" ^
   /link /LTCG /OPT:REF /OPT:ICF kernel32.lib user32.lib advapi32.lib shell32.lib ole32.lib uuid.lib
set "ERR=%ERRORLEVEL%"

if exist "%OBJ_FILE%" del /f /q "%OBJ_FILE%" >nul 2>&1
if not "%ERR%"=="0" (
    echo [ERROR] Build failed with code %ERR%.
    exit /b %ERR%
)

echo [OK] Built %OUT_EXE%
exit /b 0
