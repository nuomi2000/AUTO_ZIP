@echo off
setlocal
set "SRC_DIR=%~dp0"
set "REPO_DIR=%SRC_DIR%.."
set "BUILD_DIR=%REPO_DIR%\third_party\_build"
set "OBJ_DIR=%BUILD_DIR%\obj_main"
set "OUT_EXE=%REPO_DIR%\AUTO_ZIP.exe"

set "VCVARS="
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if exist "%VSWHERE%" (
    for /f "usebackq delims=" %%I in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do (
        if exist "%%I\VC\Auxiliary\Build\vcvars64.bat" set "VCVARS=%%I\VC\Auxiliary\Build\vcvars64.bat"
    )
)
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
    echo [ERROR] Visual Studio 2022 x64 vcvars64.bat not found.
    exit /b 1
)

if /i not "%VSCMD_ARG_TGT_ARCH%"=="x64" (
    call "%VCVARS%" >nul
    if errorlevel 1 (
        echo [ERROR] Failed to initialize MSVC x64 environment.
        exit /b 1
    )
)

call "%SRC_DIR%build_libs.bat"
if errorlevel 1 (
    echo [ERROR] Failed to build native static libraries.
    exit /b 1
)

if not exist "%OBJ_DIR%" mkdir "%OBJ_DIR%"

cl /nologo /std:c++20 /O2 /GL /MT /EHsc /MP /utf-8 /DNDEBUG /W4 ^
   /DZ7_EXTRACT_ONLY /DUNICODE /D_UNICODE /DWIN32_LEAN_AND_MEAN /DNOMINMAX /D_CRT_SECURE_NO_WARNINGS ^
   /Fo"%OBJ_DIR%\\" /Fe"%OUT_EXE%" ^
   "%SRC_DIR%auto_zip.cpp" ^
   "%SRC_DIR%engine_zip.cpp" ^
   "%SRC_DIR%engine_stream.cpp" ^
   "%SRC_DIR%engine_7z.cpp" ^
   "%SRC_DIR%engine_rar.cpp" ^
   /link /LTCG /OPT:REF /OPT:ICF ^
   /WHOLEARCHIVE:"%BUILD_DIR%\lib7z_extract.lib" ^
   "%BUILD_DIR%\libdeflate.lib" ^
   "%BUILD_DIR%\libunrar.lib" ^
   kernel32.lib user32.lib advapi32.lib shell32.lib ole32.lib oleaut32.lib uuid.lib
set "ERR=%ERRORLEVEL%"

if exist "%OBJ_DIR%\*.obj" del /f /q "%OBJ_DIR%\*.obj" >nul 2>&1
if not "%ERR%"=="0" (
    echo [ERROR] Build failed with code %ERR%.
    exit /b %ERR%
)

echo [OK] Built %OUT_EXE%
exit /b 0
