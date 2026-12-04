# AUTO_ZIP (v4.0)

**完全獨立、免安裝任何外部軟體**的 Windows x64 原生 C++20 遞迴與偽裝壓縮檔自動解壓工具。  
自 **`v4.0`** 起內建靜態連結的原生解壓引擎（**`libdeflate`** + **`7-Zip`** + **`RARLAB UnRAR`**），不再依賴 Bandizip 即可直接高速解壓 **ZIP / ZIP64、7z、RAR4 / RAR5、TAR、GZIP、BZIP2、XZ、ZSTD**，並保留可選的 Bandizip (`bz.exe`) 備援以相容罕見封存格式（ALZ / EGG / CAB / ISO / WIM / DMG / VHD / ACE / LZH 等）。

## 主要特色

- **真正的零外部相依單一執行檔**：
  - 採用 MSVC `/MT` 全靜態編譯連結（約 **1.16 MB**），僅相依 Windows 內建系統 DLL（`KERNEL32.dll`、`USER32.dll`、`ADVAPI32.dll`、`ole32.dll`、`OLEAUT32.dll`），無 VC++ Runtime、無第三方 DLL、**無需安裝 Bandizip 或任何套件**，直接複製到其他 Windows 10/11 電腦即可使用。
- **內建高效能原生解壓引擎（同行程、零子行程開銷）**：
  - **ZIP / ZIP64 (`src/engine_zip.cpp`)**：整合 `libdeflate v1.27`（AVX2/SSE2/PCLMULQDQ）多執行緒並發解壓、串流 Deflate（>64 MB）、BZip2 (Method 12)、LZMA (Method 14)、ZSTD (Method 93)、傳統 ZipCrypto 與 **WinZip AES-128/192/256 (AE-1/AE-2)**（硬體 SHA-NI PBKDF2-HMAC-SHA1 + AES-NI/VAES-256 CTR + Encrypt-then-MAC 記憶體並行破解）。
  - **7z (`src/engine_7z.cpp`)**：靜態連結 `7-Zip 26.06` 核心（LZMA / LZMA2 / PPMd / BZip2 / Deflate / BCJ2 / 7zAES），搭配自訂虛擬多卷位移串流（`MultiVolumeOffsetInStream`）與純記憶體並行密碼驗證（`SharedMemoryInStream`）。
  - **RAR4 / RAR5 (`src/engine_rar.cpp`)**：靜態連結 `RARLAB UnRAR 7.2.1` 完整支援 RAR4/RAR5 與多卷解壓，並內建無鎖 8 核硬體 SHA-NI **RAR5 PBKDF2-HMAC-SHA256 `PswCheck`** 並行密碼掃描器。
  - **串流壓縮格式 (`src/engine_stream.cpp`)**：原生零複製位移串流支援 **TAR**（POSIX / GNU / PAX / legacy v7）、**GZIP**（`libdeflate` 快速路徑 + 多成員串流）、**BZIP2**、**XZ** 與 **ZSTD**。
  - **內建資安防護**：全原生引擎統一執行 **Zip-Slip 路徑穿越阻擋**（拒絕 `..`、磁碟機前綴、UNC 與異常絕對路徑）以及 **Windows 保留裝置名稱淨化**（`CON`、`PRN`、`AUX`、`NUL`、`COM1-9`、`LPT1-9`）。
- **零複製（Zero-Copy）位移串流與虛擬分卷**：
  - 媒體容器夾帶的隱藏壓縮檔（例如 MP4 / PNG / MKV / AVI / PDF 後方附掛 ZIP / 7z / GZ / BZ2）直接從指定 `payload_offset` 串流解壓，**完全不複製暫存切片檔**。
  - 偽裝或異常編號分卷（如 `.7z.000/.001`、`.7z.001.jpg + .7z.002.png`、`.z01.jpg + .zip.mp4`）透過虛擬串流直接在記憶體對接多卷，無需建立硬連結或重新命名原始檔案。
- **多層壓縮與偽裝檔偵測架構**：
  - **Layer 1**：直接檔頭／檔尾魔數檢查（含 7z CRC32、RAR4 CRC16、RAR5 CRC32 精確校驗），最低可辨識至 32 bytes 的微小單檔。
  - **Layer 2**：結構化媒體容器結尾跳躍（MP4/MOV、PNG `IEND`、RIFF/OpenDML `AVIX`、BMP、JPEG `FF D9`、GIF、PDF `%%EOF`、MKV/WebM EBML、FLV），零誤判放行正常媒體檔，並精準攔截尾端夾帶壓縮檔。
  - **Layer 3**：32 MB 記憶體映射 + SSE2 SIMD 嵌入式特徵掃描（7z / RAR4 / RAR5）與尾段 ZIP EOCD 定位（含 `.exe` 防誤切守衛，並原生支援 ZIP 自解壓檔）。
  - **Layer 4（可選）**：若系統有安裝 Bandizip（且未加 `--no-bz`），對罕見格式自動啟用 `bz.exe` 備援。
- **智慧密碼提示與防誤判過濾**：
  - 自動從檔名、上層資料夾、ZIP / RAR4 / RAR5 壓縮檔註解，以及同目錄 `.txt`/`.nfo`/`.md` 邊車檔案（UTF-8 / ACP / UTF-16 LE & BE BOM）擷取候選密碼，命中後原子寫回 `passwords.txt`。
  - 原生解析 ZIP Central Directory 自動略過 Office / App 容器（`.docx`、`.xlsx`、`.pptx`、`.apk`、`.epub`、`.jar`、`.vsix` 等）與相簿純媒體資料夾。

## 快速使用

1. 前往本專案的 [GitHub Releases](https://github.com/nuomi2000/AUTO_ZIP/releases) 下載最新版的 `AUTO_ZIP.exe`（可選擇一併下載 `AUTO_ZIP.bat`）。
2. **開箱即用，無需安裝 Bandizip**（若本機另有安裝 Bandizip 則會自動作為罕見格式的選用備援；加上 `--no-bz` 可強制純原生獨立模式）。
3. 使用方式：
   - **直接拖放**：將壓縮檔、偽裝檔或資料夾直接拖曳到 `AUTO_ZIP.exe`（或 `AUTO_ZIP.bat`）上。
   - **雙擊執行**：開啟 Windows 檔案總管多選對話方塊挑選要處理的檔案。
   - **命令列參數**：

```text
AUTO_ZIP.exe [-v|--version] [--scan-only DIR] [--pwd-file PATH] [--log-dir DIR] [--bz PATH] [--no-bz] [--max-files N] [--min-mb N] [--max-depth N] [--workers N] [targets...]
```

| 參數 / 環境變數 | 說明 | 預設值 |
| :--- | :--- | :--- |
| `-v` / `--version` | 顯示版本資訊 (`AUTO_ZIP v4.0`) | — |
| `-h` / `--help` | 顯示使用說明 | — |
| `--scan-only DIR` | 僅掃描指定目錄並輸出偵測結果，不執行解壓 | — |
| `--no-bz` | 停用 Bandizip 備援，強制 100% 純內建原生引擎運作 | 關閉（自動偵測選用備援） |
| `--pwd-file PATH` / `PWDFILE` | 指定密碼清單檔路徑（支援 UTF-8 / UTF-16 LE & BE BOM） | 同目錄 `passwords.txt` |
| `--log-dir DIR` / `LOGDIR` | 指定執行紀錄輸出目錄（自動保留最新 30 份） | 同目錄 `logs\` |
| `--bz PATH` / `BZ` | 手動指定選用備援 `bz.exe` 路徑 | 自動搜尋（找不到仍可正常執行） |
| `--max-files N` / `MAXFILES` | 相簿媒體檔數快速略過門檻 | `10` |
| `--min-mb N` / `MINARCHSIZE_MB` | 媒體相簿中非已知副檔名的最小深層掃描大小 (MB) | `10` |
| `--max-depth N` / `MAX_DEPTH` | 巢狀壓縮檔最大遞迴深度 | `15` |
| `--workers N` / `PARALLEL_WORKERS` | 並行密碼破解與多檔 ZIP 解壓工作執行緒數量 | `8` |

## 自行編譯

需要 Visual Studio 2022（含 C++ 桌面開發工具鏈）與 Windows 內建 `curl.exe` / `tar.exe`：

```bat
src\build.bat
```

建置流程會自動執行：
1. 若 `third_party\` 尚未就緒，自動呼叫 `src\fetch_deps.ps1` 從官方上游下載 `libdeflate v1.27`、`7-Zip 26.06` 與 `RARLAB UnRAR 7.2.1` 原始碼。
2. 呼叫 `src\build_libs.bat` 編譯三個 `/O2 /MT` 靜態函式庫（`libdeflate.lib`、`lib7z_extract.lib`、`libunrar.lib`）。
3. 以 `/std:c++20 /O2 /GL /MT /EHsc /utf-8 /DNDEBUG /W4` 與 `/LTCG /OPT:REF /OPT:ICF` 連結輸出單一可攜執行檔 `AUTO_ZIP.exe`。

第三方開源授權聲明詳見 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

## 品質與效能實測 (`v4.0`)

- **編譯與靜態分析**：MSVC `/W4` **0 警告 0 錯誤**；MSVC `/analyze` 針對全部 5 個專案原始檔（`auto_zip.cpp`、`engine_zip.cpp`、`engine_stream.cpp`、`engine_7z.cpp`、`engine_rar.cpp`）**0 警告**；歷經三輪獨立深度代碼與資安審查簽核通過。
- **自動化測試**：**82 項**自動化測試全數通過（65 項全功能與壓測套件 + 17 項審查回歸測試，另額外驗證 `.zst` 與 ZIP Method 93 原生解壓），涵蓋純 `--no-bz` 獨立模式、WinZip AES-256 (Deflate/BZip2)、RAR5、Multi-Stream BZip2、XZ/ZSTD/ZIP-LZMA、虛擬多卷（含 `.zip.001/.tar.001`）、Zero-Copy 位移串流、Zip-Slip / Symlink / NTFS 保留名 / OOM 炸彈防護與 20 種畸形壞檔模糊測試（0 崩潰）。
- **同機實測效能對比（`AUTO_ZIP v4.0 --no-bz` vs 傳統呼叫外部 `bz.exe`）**：

| 測試項目 | 呼叫外部 `bz.exe` | `AUTO_ZIP v4.0` 原生引擎 (`--no-bz`) | 加速倍率 |
| :--- | ---: | ---: | ---: |
| 100 候選密碼加密 ZIP 並行破解（第 85 組命中，8 執行緒） | `249.1 ms` | **`16.9–19.9 ms`** | **12.5x–14.7x** |
| 40 個小壓縮檔批次解壓（20 ZIP + 20 7z） | `626.2 ms` | **`123.4–125.9 ms`** | **5.0x–5.1x** |
| 33 候選密碼加密 7z 並行破解（第 28 組命中，8 執行緒） | `285.1 ms` (`v3.6`: `303.1 ms`) | **`115.9 ms`** | **2.46x–2.62x** |
| 120 檔 ZIP 解壓（8 執行緒 `libdeflate`） | `73.4 ms` | **`66.2–67.5 ms`** | **1.09x–1.11x** |
| WinZip AES-256 (AE-2) 50 密碼並行破解 + 解壓 | — | **`30.1–49.8 ms`** | 原生 SHA-NI / AES-NI |
| RAR5 20 密碼無鎖 SHA-NI 掃描 + 原生 UnRAR 解壓 | — | **`17.0 ms`** | 原生無鎖 SHA-NI |
| 250 張純 JPG 相簿快速略過 / 70.0 MB 多格式容器掃描 | — | **`11.7 ms` / `17.7 ms`** | 0 誤判 |
