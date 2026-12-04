$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$TpRoot = Join-Path $RepoRoot "third_party"
New-Item -ItemType Directory -Force -Path $TpRoot | Out-Null

# Explicitly use Windows built-in System32 curl.exe & bsdtar tar.exe to avoid MSYS2/Git GNU tar
# misinterpreting Windows drive paths (C:\...) as remote hosts.
$SysCurl = Join-Path $env:SystemRoot "System32\curl.exe"
$SysTar  = Join-Path $env:SystemRoot "System32\tar.exe"
if (-not (Test-Path $SysCurl)) { $SysCurl = "curl.exe" }
if (-not (Test-Path $SysTar))  { $SysTar  = "tar.exe" }

function Fetch-Tarball {
    param(
        [string]$Name,
        [string]$Version,
        [string]$Url,
        [string]$TargetDir,
        [string]$CheckFile
    )
    $checkPath = Join-Path $TargetDir $CheckFile
    $verPath = Join-Path $TargetDir ".dep_version"
    if ((Test-Path $checkPath) -and (Test-Path $verPath)) {
        $curVer = (Get-Content -Raw $verPath).Trim()
        if ($curVer -eq $Version) {
            Write-Host "[OK] $Name ($Version) already present at $TargetDir"
            return
        }
    } elseif (Test-Path $checkPath) {
        # Existing tree fetched before .dep_version was introduced
        Set-Content -NoNewline -Path $verPath -Value $Version
        Write-Host "[OK] $Name ($Version) already present at $TargetDir"
        return
    }

    Write-Host "[FETCH] Downloading $Name ($Version) from $Url ..."
    $tmpDir = Join-Path $TpRoot ("_tmp_" + $Name + "_" + [Guid]::NewGuid().ToString("N").Substring(0, 8))
    New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null
    try {
        $tgz = Join-Path $tmpDir "$Name.tar.gz"
        & $SysCurl -fsSL --retry 3 --connect-timeout 30 --max-time 300 -o $tgz $Url
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path $tgz) -or (Get-Item $tgz).Length -eq 0) {
            throw "Failed to download $Name from $Url"
        }

        $extractDir = Join-Path $tmpDir "out"
        New-Item -ItemType Directory -Force -Path $extractDir | Out-Null
        & $SysTar -xzf $tgz -C $extractDir
        if ($LASTEXITCODE -ne 0) {
            throw "Failed to extract $Name tarball"
        }

        $topItems = @(Get-ChildItem -Force $extractDir)
        if ($topItems.Count -eq 1 -and $topItems[0].PSIsContainer) {
            $srcDir = $topItems[0].FullName
        } else {
            $srcDir = $extractDir
        }
        $stagedCheck = Join-Path $srcDir $CheckFile
        if (-not (Test-Path $stagedCheck)) {
            throw "Verification failed for ${Name}: missing $CheckFile in downloaded archive"
        }
        if (Test-Path $TargetDir) { Remove-Item -Recurse -Force $TargetDir }
        Move-Item -Path $srcDir -Destination $TargetDir
        Set-Content -NoNewline -Path $verPath -Value $Version
        Write-Host "[OK] Extracted $Name ($Version) -> $TargetDir"
    } finally {
        if (Test-Path $tmpDir) {
            Remove-Item -Recurse -Force $tmpDir -ErrorAction SilentlyContinue
        }
    }
}

Fetch-Tarball -Name "libdeflate" -Version "v1.27" `
    -Url "https://github.com/ebiggers/libdeflate/archive/refs/tags/v1.27.tar.gz" `
    -TargetDir (Join-Path $TpRoot "libdeflate") `
    -CheckFile "libdeflate.h"

Fetch-Tarball -Name "7zip" -Version "26.06" `
    -Url "https://github.com/ip7z/7zip/archive/refs/tags/26.06.tar.gz" `
    -TargetDir (Join-Path $TpRoot "7zip") `
    -CheckFile "CPP\7zip\Archive\7z\7zHandler.h"

Fetch-Tarball -Name "unrar" -Version "7.2.1" `
    -Url "https://www.rarlab.com/rar/unrarsrc-7.2.1.tar.gz" `
    -TargetDir (Join-Path $TpRoot "unrar") `
    -CheckFile "dll.hpp"

Write-Host "[DONE] All native engine dependencies are ready under $TpRoot"
