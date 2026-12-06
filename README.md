# AUTO_ZIP (v4.3)

**完全獨立、免安裝任何外部軟體**的 Windows x64 原生 C++20 遞迴與偽裝壓縮檔自動解壓工具。  
自 **`v4.0`** 起內建靜態連結的原生解壓引擎（**`libdeflate`** + **`7-Zip`** + **`RARLAB UnRAR`**），不再依賴 Bandizip 即可直接高速解壓 **ZIP / ZIP64、7z、RAR4 / RAR5、TAR、GZIP、BZIP2、XZ、ZSTD**，並保留可選的 Bandizip (`bz.exe`) 備援以相容罕見封存格式（ALZ / EGG / CAB / ISO / WIM / DMG / VHD / ACE / LZH 等）。

## 主要特色

- **真正的零外部相依單一執行檔**：
  - 採用 MSVC `/MT` 全靜態編譯連結（約 **1.25 MB**），僅相依 Windows 內建系統 DLL（`KERNEL32.dll`、`USER32.dll`、`ADVAPI32.dll`、`ole32.dll`、`OLEAUT32.dll`），無 VC++ Runtime、無第三方 DLL、**無需安裝 Bandizip 或任何套件**，直接複製到其他 Windows 10/11 電腦即可使用。
- **內建高效能原生解壓引擎（同行程、零子行程開銷）**：
  - **ZIP / ZIP64 (`src/engine_zip.cpp`)**：整合 `libdeflate v1.27`（AVX2/SSE2/PCLMULQDQ）多執行緒並發解壓、串流 Deflate（>64 MB）、BZip2 (Method 12)、LZMA (Method 14)、ZSTD (Method 93)、傳統 ZipCrypto 與 **WinZip AES-128/192/256 (AE-1/AE-2)**（硬體 SHA-NI PBKDF2-HMAC-SHA1 + AES-NI/VAES-256 CTR + Encrypt-then-MAC 記憶體並行破解）。
    - **`v4.1` 三段式容錯 MP4／容器夾帶 ZIP 解析器**：原生支援尾端反審查雜訊與後置 `moov`（16 MiB 滑動視窗掃描 + >16 MiB LFH 鏈步進定位完整 CD）、半調整／縮短封面有號位移（`int64_t base_shift`）自動校準、非標準單碟 `eocd_disk` 與 `PK\x05\x05` 數位簽章容錯、**ZIP 偽加密自動偵測與免密碼解鎖**（單旗標與雙旗標皆支援），以及針對非標準結構的直開 Bandizip 無縫備援。
  - **7z (`src/engine_7z.cpp`)**：靜態連結 `7-Zip 26.06` 核心（LZMA / LZMA2 / PPMd / BZip2 / Deflate / BCJ2 / 7zAES），搭配自訂虛擬多卷位移串流（`MultiVolumeOffsetInStream`）與純記憶體並行密碼驗證（`SharedMemoryInStream`）。
  - **RAR4 / RAR5 (`src/engine_rar.cpp`)**：靜態連結 `RARLAB UnRAR 7.2.1` 完整支援 RAR4/RAR5 與多卷解壓，內建無鎖 8 核硬體 SHA-NI **RAR5 PBKDF2-HMAC-SHA256 `PswCheck`** 並行密碼掃描器，並透過 **`UCM_CHANGEVOLUMEW` 跨目錄／偽裝分卷回呼**免搬移直接跨資料夾解壓多卷 RAR / SFX。
  - **串流壓縮格式 (`src/engine_stream.cpp`)**：原生零複製位移串流支援 **TAR**（POSIX / GNU / PAX / legacy v7）、**GZIP**（`libdeflate` 快速路徑 + 多成員串流）、**BZIP2**、**XZ** 與 **ZSTD**。
  - **內建資安防護**：全原生引擎統一執行 **Zip-Slip 路徑穿越阻擋**（拒絕 `..`、磁碟機前綴、UNC 與異常絕對路徑）以及 **Windows 保留裝置名稱淨化**（`CON`、`PRN`、`AUX`、`NUL`、`COM1-9`、`LPT1-9`）。
- **零複製（Zero-Copy）位移串流與非破壞性跨目錄虛擬分卷 (`v4.2`–`v4.3`)**：
  - 媒體容器夾帶的隱藏壓縮檔（例如 MP4 / PNG / MKV / AVI / PDF 後方附掛 ZIP / 7z / GZ / BZ2）直接從指定 `payload_offset` 串流解壓，**完全不複製暫存切片檔**。
  - **跨子目錄與巢狀偽裝分卷自動配對（不搬移原始檔案）**：支援如 `root/1/test.part1.exe` + `root/2/test.part2.rar`、`root/001/test.mp4`（內含 `1.7z.001`、多層巢狀壓縮檔，甚至直接將 `1.7z.001` 改名或夾帶為 `test.mp4`）+ `root/1.7z.002/.003`、`root/1/vid.part1.mp4` + `root/2/vid.part2.mp4`、`root/1/legacy.exe` + `root/2/legacy.r00`、跨目錄 `.7z.000/.001` / `.z01/.zip`，以及「`1.mp4` 偽裝檔內含 `part1`、`2.mp4`（甚至更深巢狀壓縮檔）內含 `part2`」的範圍優先自動延遲等候與跨目錄配對解壓；無論拖放 `root/`、單選 `root/001/test.mp4`（包含雙擊檔案選擇對話方塊）、拖放 `root/001/` 或 `Ctrl+A` 混合拖放，均自動回溯 `origin_dir` 與安全多層父目錄原地唯讀配對並輸出至共同上層目錄（如 `root/1_extracted/`）。
  - **7z 32-bit `NextHeaderCRC` 孤兒分卷精準配對 (`v4.3`)**：當 `test.mp4` 直接為改名或 `[MP4 封面] + [1.7z.001]` 的殘缺第 1 卷（檔名與續卷無關）時，透過 7z StartHeader 宣告總大小與 **32-bit `NextHeaderCRC`** 跨虛擬串流驗證，零誤配對接同區或上層孤兒 `.7z.002/.003`（含加密與延遲解出之續卷），並於缺少續卷時回報精確 `MissingVolume` 診斷。
  - 偽裝或異常編號分卷（如 `.7z.000/.001`、`.7z.001.jpg + .7z.002.png`、`.z01.jpg + .zip.mp4`）透過虛擬串流直接在記憶體對接多卷，無需建立硬連結或重新命名原始檔案。
- **多層壓縮與偽裝檔偵測架構**：
  - **Layer 1**：直接檔頭／檔尾魔數檢查（含 7z CRC32、RAR4 CRC16、RAR5 CRC32 精確校驗），最低可辨識至 32 bytes 的微小單檔。
  - **Layer 2**：結構化媒體容器結尾跳躍（MP4/MOV 含 `free`/`skip`/`uuid`/`mdat` Box 內嵌與擴容 `mdat` 內嵌 ZIP / 7z / RAR 偵測、PNG `IEND`、RIFF/OpenDML `AVIX`、BMP、JPEG `FF D9`、GIF、PDF `%%EOF`、MKV/WebM EBML、FLV），零誤判放行正常媒體檔，並精準攔截夾帶壓縮檔。
  - **Layer 3**：32 MB 記憶體映射 + SSE2 SIMD 嵌入式特徵掃描（7z / RAR4 / RAR5，含 PE Overlay 與 NSIS/Inno 安裝檔過濾，獨立模式即可原生辨識 `.part1.exe` RAR/7z SFX）與尾段 ZIP EOCD 定位（含 `.exe` 防誤切守衛）。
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
| `-v` / `--version` | 顯示版本資訊 (`AUTO_ZIP v4.3`) | — |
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

## 品質與效能實測 (`v4.3`)

- **編譯與靜態分析**：MSVC `/W4` **0 警告 0 錯誤**；MSVC `/analyze` 針對全部 5 個專案原始檔（`auto_zip.cpp`、`engine_zip.cpp`、`engine_stream.cpp`、`engine_7z.cpp`、`engine_rar.cpp`）**0 警告**；`v4.0`–`v4.3` 歷經多輪獨立深度代碼與資安審查簽核 `RELEASE READY`。
- **自動化測試**：**112 項**自動化測試全數通過（65 項全功能與壓測套件 + 47 項資安、MP4 夾帶、跨目錄／偽裝巢狀分卷與 7z CRC 孤兒配對回歸測試），涵蓋純 `--no-bz` 獨立模式、`root/001/test.mp4`（內含 `1.7z.001` / 兩層巢狀 / 擴容 `mdat` / 直接改名或 MP4+原始 `1.7z.001`）+ `root/1.7z.002/.003` 全拖放與單選模式、多層安全父目錄上探與 8.3 短路徑防護、跨目錄 `root/1/test.part1.exe + root/2/test.part2.rar`（0 搬移原檔）、偽裝檔內含 `part1` / 非對稱深度 `part2` 範圍優先延遲配對、跨目錄偽裝 `.part1.mp4/.part2.mp4` 與 `.exe/.r00` / `.z01/.zip`、缺中間分卷嚴格拒絕、重複與備份分卷隔離、MP4 夾帶 ZIP 全變體與偽加密解鎖、WinZip AES-256、RAR5、Multi-Stream BZip2、XZ/ZSTD/ZIP-LZMA、Zero-Copy 位移串流、Zip-Slip / Symlink / NTFS 保留名 / OOM 炸彈防護與 20 種畸形壞檔模糊測試（0 崩潰）。
- **同機實測效能對比（`AUTO_ZIP v4.3 --no-bz` vs 傳統呼叫外部 `bz.exe`）**：

| 測試項目 | 呼叫外部 `bz.exe` | `AUTO_ZIP v4.3` 原生引擎 (`--no-bz`) | 加速倍率 |
| :--- | ---: | ---: | ---: |
| 100 候選密碼加密 ZIP 並行破解（第 85 組命中，8 執行緒） | `249.1 ms` | **`23.4 ms`** | **10.6x** |
| 40 個小壓縮檔批次解壓（20 ZIP + 20 7z） | `626.2 ms` | **`172.0 ms`** | **3.6x** |
| 33 候選密碼加密 7z 並行破解（第 28 組命中，8 執行緒） | `285.1 ms` (`v3.6`: `303.1 ms`) | **`118.8 ms`** | **2.40x–2.55x** |
| 120 檔 ZIP 解壓（8 執行緒 `libdeflate`） | `73.4 ms` | **`72.9 ms`** | **1.01x** |
| WinZip AES-256 (AE-2) 50 密碼並行破解 + 解壓 | — | **`30.8 ms`** | 原生 SHA-NI / AES-NI |
| RAR5 20 密碼無鎖 SHA-NI 掃描 + 原生 UnRAR 解壓 | — | **`23.1 ms`** | 原生無鎖 SHA-NI |
| 250 張純 JPG 相簿快速略過 / 70.0 MB 多格式容器掃描 | — | **`22.4 ms` / `20.5 ms`** | 0 誤判 |
