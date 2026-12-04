@echo off
setlocal
set "SRC_DIR=%~dp0"
set "REPO_DIR=%SRC_DIR%.."
set "TP_DIR=%REPO_DIR%\third_party"
set "BUILD_DIR=%TP_DIR%\_build"
set "STAMP_FILE=%BUILD_DIR%\.libs_stamp"

if not exist "%TP_DIR%\libdeflate\libdeflate.h" (
    powershell -ExecutionPolicy Bypass -File "%SRC_DIR%fetch_deps.ps1"
    if errorlevel 1 exit /b 1
)
if not exist "%TP_DIR%\7zip\CPP\7zip\Archive\7z\7zHandler.h" (
    powershell -ExecutionPolicy Bypass -File "%SRC_DIR%fetch_deps.ps1"
    if errorlevel 1 exit /b 1
)
if not exist "%TP_DIR%\unrar\dll.hpp" (
    powershell -ExecutionPolicy Bypass -File "%SRC_DIR%fetch_deps.ps1"
    if errorlevel 1 exit /b 1
)

set "FETCH_SZ=0"
for %%F in ("%SRC_DIR%fetch_deps.ps1") do set "FETCH_SZ=%%~zF"
set "VER_LD=none"
set "VER_7Z=none"
set "VER_UR=none"
if exist "%TP_DIR%\libdeflate\.dep_version" set /p VER_LD=<"%TP_DIR%\libdeflate\.dep_version"
if exist "%TP_DIR%\7zip\.dep_version" set /p VER_7Z=<"%TP_DIR%\7zip\.dep_version"
if exist "%TP_DIR%\unrar\.dep_version" set /p VER_UR=<"%TP_DIR%\unrar\.dep_version"
set "CUR_STAMP=x64_v40_b%~z0_f%FETCH_SZ%_%VER_LD%_%VER_7Z%_%VER_UR%"

set "NEED_BUILD=1"
if not "%FORCE_REBUILD%"=="" goto :do_build
if not exist "%STAMP_FILE%" goto :do_build
set "OLD_STAMP="
set /p OLD_STAMP=<"%STAMP_FILE%"
if not "%OLD_STAMP%"=="%CUR_STAMP%" goto :do_build
for %%L in ("%BUILD_DIR%\libdeflate.lib" "%BUILD_DIR%\lib7z_extract.lib" "%BUILD_DIR%\libunrar.lib") do (
    if not exist "%%~L" goto :do_build
    if "%%~zL"=="0" goto :do_build
)
echo [OK] Static native engine libraries already up to date in %BUILD_DIR%
exit /b 0
:do_build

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

for %%D in ("%BUILD_DIR%\obj_deflate" "%BUILD_DIR%\obj_7z" "%BUILD_DIR%\obj_unrar") do (
    if exist "%%~D" rmdir /s /q "%%~D"
    mkdir "%%~D"
)

echo [1/3] Building libdeflate.lib (AVX2/SSE2/PCLMULQDQ decompression)...
set "LD=%TP_DIR%\libdeflate"
cl /nologo /c /O2 /MT /Gy /MP /std:c11 /DNDEBUG /W1 /I"%LD%" /Fo"%BUILD_DIR%\obj_deflate\\" ^
    "%LD%\lib\utils.c" ^
    "%LD%\lib\x86\cpu_features.c" ^
    "%LD%\lib\deflate_decompress.c" ^
    "%LD%\lib\adler32.c" ^
    "%LD%\lib\zlib_decompress.c" ^
    "%LD%\lib\crc32.c" ^
    "%LD%\lib\gzip_decompress.c"
if errorlevel 1 exit /b 1
lib /nologo /OUT:"%BUILD_DIR%\libdeflate.lib.tmp" "%BUILD_DIR%\obj_deflate\*.obj"
if errorlevel 1 exit /b 1
move /y "%BUILD_DIR%\libdeflate.lib.tmp" "%BUILD_DIR%\libdeflate.lib" >nul
if errorlevel 1 exit /b 1

echo [2/3] Building lib7z_extract.lib (7z + 7zAES + LZMA2-MT + BZip2 + PPMd + XZ + ZSTD + SHA/AES-NI)...
set "SZ=%TP_DIR%\7zip"
set "SZ_FLAGS=/nologo /c /O2 /MT /EHsc /Gy /MP /DNDEBUG /DZ7_EXTRACT_ONLY /DUNICODE /D_UNICODE /D_CRT_SECURE_NO_WARNINGS /W1"
cl %SZ_FLAGS% /Fo"%BUILD_DIR%\obj_7z\\" ^
    "%SZ%\C\7zCrc.c" ^
    "%SZ%\C\7zCrcOpt.c" ^
    "%SZ%\C\7zStream.c" ^
    "%SZ%\C\Aes.c" ^
    "%SZ%\C\AesOpt.c" ^
    "%SZ%\C\Alloc.c" ^
    "%SZ%\C\Bcj2.c" ^
    "%SZ%\C\Bra.c" ^
    "%SZ%\C\Bra86.c" ^
    "%SZ%\C\BraIA64.c" ^
    "%SZ%\C\CpuArch.c" ^
    "%SZ%\C\Delta.c" ^
    "%SZ%\C\Lzma2Dec.c" ^
    "%SZ%\C\Lzma2DecMt.c" ^
    "%SZ%\C\LzmaDec.c" ^
    "%SZ%\C\MtDec.c" ^
    "%SZ%\C\Ppmd7.c" ^
    "%SZ%\C\Ppmd7Dec.c" ^
    "%SZ%\C\Ppmd8.c" ^
    "%SZ%\C\Ppmd8Dec.c" ^
    "%SZ%\C\Sha1.c" ^
    "%SZ%\C\Sha1Opt.c" ^
    "%SZ%\C\Sha256.c" ^
    "%SZ%\C\Sha256Opt.c" ^
    "%SZ%\C\SwapBytes.c" ^
    "%SZ%\C\Threads.c" ^
    "%SZ%\C\Xz.c" ^
    "%SZ%\C\XzCrc64.c" ^
    "%SZ%\C\XzCrc64Opt.c" ^
    "%SZ%\C\XzDec.c" ^
    "%SZ%\C\XzIn.c" ^
    "%SZ%\C\ZstdDec.c" ^
    "%SZ%\C\Xxh64.c"
if errorlevel 1 exit /b 1

cl %SZ_FLAGS% /Fo"%BUILD_DIR%\obj_7z\\" ^
    "%SZ%\CPP\Common\CRC.cpp" ^
    "%SZ%\CPP\Common\CrcReg.cpp" ^
    "%SZ%\CPP\Common\IntToString.cpp" ^
    "%SZ%\CPP\Common\MyString.cpp" ^
    "%SZ%\CPP\Common\MyVector.cpp" ^
    "%SZ%\CPP\Common\NewHandler.cpp" ^
    "%SZ%\CPP\Common\Sha256Prepare.cpp" ^
    "%SZ%\CPP\Common\Sha256Reg.cpp" ^
    "%SZ%\CPP\Common\StringConvert.cpp" ^
    "%SZ%\CPP\Common\StringToInt.cpp" ^
    "%SZ%\CPP\Common\Wildcard.cpp" ^
    "%SZ%\CPP\Windows\PropVariant.cpp" ^
    "%SZ%\CPP\Windows\Synchronization.cpp" ^
    "%SZ%\CPP\Windows\System.cpp" ^
    "%SZ%\CPP\7zip\Common\CreateCoder.cpp" ^
    "%SZ%\CPP\7zip\Common\CWrappers.cpp" ^
    "%SZ%\CPP\7zip\Common\InBuffer.cpp" ^
    "%SZ%\CPP\7zip\Common\FilterCoder.cpp" ^
    "%SZ%\CPP\7zip\Common\LimitedStreams.cpp" ^
    "%SZ%\CPP\7zip\Common\MethodId.cpp" ^
    "%SZ%\CPP\7zip\Common\MethodProps.cpp" ^
    "%SZ%\CPP\7zip\Common\OutBuffer.cpp" ^
    "%SZ%\CPP\7zip\Common\ProgressUtils.cpp" ^
    "%SZ%\CPP\7zip\Common\PropId.cpp" ^
    "%SZ%\CPP\7zip\Common\StreamBinder.cpp" ^
    "%SZ%\CPP\7zip\Common\StreamObjects.cpp" ^
    "%SZ%\CPP\7zip\Common\StreamUtils.cpp" ^
    "%SZ%\CPP\7zip\Common\VirtThread.cpp" ^
    "%SZ%\CPP\7zip\Archive\Common\CoderMixer2.cpp" ^
    "%SZ%\CPP\7zip\Archive\Common\HandlerOut.cpp" ^
    "%SZ%\CPP\7zip\Archive\Common\ItemNameUtils.cpp" ^
    "%SZ%\CPP\7zip\Archive\Common\OutStreamWithCRC.cpp" ^
    "%SZ%\CPP\7zip\Archive\Common\ParseProperties.cpp" ^
    "%SZ%\CPP\7zip\Archive\7z\7zCompressionMode.cpp" ^
    "%SZ%\CPP\7zip\Archive\7z\7zDecode.cpp" ^
    "%SZ%\CPP\7zip\Archive\7z\7zExtract.cpp" ^
    "%SZ%\CPP\7zip\Archive\7z\7zHandler.cpp" ^
    "%SZ%\CPP\7zip\Archive\7z\7zHeader.cpp" ^
    "%SZ%\CPP\7zip\Archive\7z\7zIn.cpp" ^
    "%SZ%\CPP\7zip\Archive\7z\7zProperties.cpp" ^
    "%SZ%\CPP\7zip\Compress\Bcj2Coder.cpp" ^
    "%SZ%\CPP\7zip\Compress\Bcj2Register.cpp" ^
    "%SZ%\CPP\7zip\Compress\BcjCoder.cpp" ^
    "%SZ%\CPP\7zip\Compress\BcjRegister.cpp" ^
    "%SZ%\CPP\7zip\Compress\BitlDecoder.cpp" ^
    "%SZ%\CPP\7zip\Compress\BranchMisc.cpp" ^
    "%SZ%\CPP\7zip\Compress\BranchRegister.cpp" ^
    "%SZ%\CPP\7zip\Compress\ByteSwap.cpp" ^
    "%SZ%\CPP\7zip\Compress\BZip2Crc.cpp" ^
    "%SZ%\CPP\7zip\Compress\BZip2Decoder.cpp" ^
    "%SZ%\CPP\7zip\Compress\BZip2Register.cpp" ^
    "%SZ%\CPP\7zip\Compress\CopyCoder.cpp" ^
    "%SZ%\CPP\7zip\Compress\CopyRegister.cpp" ^
    "%SZ%\CPP\7zip\Compress\DeflateDecoder.cpp" ^
    "%SZ%\CPP\7zip\Compress\DeflateRegister.cpp" ^
    "%SZ%\CPP\7zip\Compress\DeltaFilter.cpp" ^
    "%SZ%\CPP\7zip\Compress\Lzma2Decoder.cpp" ^
    "%SZ%\CPP\7zip\Compress\Lzma2Register.cpp" ^
    "%SZ%\CPP\7zip\Compress\LzmaDecoder.cpp" ^
    "%SZ%\CPP\7zip\Compress\LzmaRegister.cpp" ^
    "%SZ%\CPP\7zip\Compress\LzOutWindow.cpp" ^
    "%SZ%\CPP\7zip\Compress\PpmdDecoder.cpp" ^
    "%SZ%\CPP\7zip\Compress\PpmdRegister.cpp" ^
    "%SZ%\CPP\7zip\Crypto\7zAes.cpp" ^
    "%SZ%\CPP\7zip\Crypto\7zAesRegister.cpp" ^
    "%SZ%\CPP\7zip\Crypto\MyAes.cpp" ^
    "%SZ%\CPP\7zip\Crypto\MyAesReg.cpp" ^
    "%SZ%\CPP\7zip\Crypto\HmacSha1.cpp" ^
    "%SZ%\CPP\7zip\Crypto\HmacSha256.cpp" ^
    "%SZ%\CPP\7zip\Crypto\Pbkdf2HmacSha1.cpp"
if errorlevel 1 exit /b 1
lib /nologo /OUT:"%BUILD_DIR%\lib7z_extract.lib.tmp" "%BUILD_DIR%\obj_7z\*.obj"
if errorlevel 1 exit /b 1
move /y "%BUILD_DIR%\lib7z_extract.lib.tmp" "%BUILD_DIR%\lib7z_extract.lib" >nul
if errorlevel 1 exit /b 1

echo [3/3] Building libunrar.lib (RAR4/RAR5 + RAR_SMP)...
set "UR=%TP_DIR%\unrar"
cl /nologo /c /O2 /MT /EHsc /Gy /MP /DNDEBUG /DRARDLL /DSILENT /DUNICODE /D_UNICODE /D_CRT_SECURE_NO_WARNINGS /W1 /Fo"%BUILD_DIR%\obj_unrar\\" ^
    "%UR%\rar.cpp" "%UR%\strlist.cpp" "%UR%\strfn.cpp" "%UR%\pathfn.cpp" "%UR%\smallfn.cpp" "%UR%\global.cpp" ^
    "%UR%\file.cpp" "%UR%\filefn.cpp" "%UR%\filcreat.cpp" "%UR%\archive.cpp" "%UR%\arcread.cpp" "%UR%\unicode.cpp" ^
    "%UR%\system.cpp" "%UR%\crypt.cpp" "%UR%\crc.cpp" "%UR%\rawread.cpp" "%UR%\encname.cpp" "%UR%\resource.cpp" ^
    "%UR%\match.cpp" "%UR%\timefn.cpp" "%UR%\rdwrfn.cpp" "%UR%\consio.cpp" "%UR%\options.cpp" "%UR%\errhnd.cpp" ^
    "%UR%\rarvm.cpp" "%UR%\secpassword.cpp" "%UR%\rijndael.cpp" "%UR%\getbits.cpp" "%UR%\sha1.cpp" "%UR%\sha256.cpp" ^
    "%UR%\blake2s.cpp" "%UR%\hash.cpp" "%UR%\extinfo.cpp" "%UR%\extract.cpp" "%UR%\volume.cpp" "%UR%\list.cpp" ^
    "%UR%\find.cpp" "%UR%\unpack.cpp" "%UR%\headers.cpp" "%UR%\threadpool.cpp" "%UR%\rs16.cpp" "%UR%\cmddata.cpp" ^
    "%UR%\ui.cpp" "%UR%\largepage.cpp" "%UR%\filestr.cpp" "%UR%\scantree.cpp" "%UR%\dll.cpp" "%UR%\qopen.cpp" ^
    "%UR%\isnt.cpp" "%UR%\motw.cpp"
if errorlevel 1 exit /b 1
lib /nologo /OUT:"%BUILD_DIR%\libunrar.lib.tmp" "%BUILD_DIR%\obj_unrar\*.obj"
if errorlevel 1 exit /b 1
move /y "%BUILD_DIR%\libunrar.lib.tmp" "%BUILD_DIR%\libunrar.lib" >nul
if errorlevel 1 exit /b 1

>"%STAMP_FILE%" echo %CUR_STAMP%
echo [OK] Built all 3 native static libraries in %BUILD_DIR%
exit /b 0
