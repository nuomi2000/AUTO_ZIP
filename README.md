# AUTO_ZIP (v3.6)

獨立可攜的 Windows x64 原生 C++20 遞迴與偽裝壓縮檔自動解壓工具，結合多層二進位特徵檢測、分卷與偽裝副檔名自動重組、原生加密預判及並行密碼破解，搭配 Bandizip CLI (`bz.exe`) 完成高效解壓。

## 主要特色

- **零外部執行期相依**：採用 MSVC `/MT` 靜態連結編譯，僅相依 Windows 內建系統 DLL（`KERNEL32.dll`、`USER32.dll`、`ADVAPI32.dll`、`ole32.dll`），複製到其他 Windows 10/11 電腦即可直接執行（僅需本機已安裝 Bandizip 或將 `bz.exe` 放在同一目錄下）。
- **5 層壓縮與偽裝檔偵測架構**：
  - **Layer 1**：直接檔頭／檔尾魔數檢查（ZIP/ZIP64、7z CRC32 校驗、RAR4 CRC16、RAR5 CRC32、TAR/legacy v7 TAR、GZIP、BZIP2、XZ、ZSTD、LZ4、CAB、WIM、ISO/UDF、ACE、VHD/VHDX、DMG 等），最低可辨識至 32 bytes 的微小單檔。
  - **Layer 2**：結構化媒體容器結尾跳躍（MP4/MOV、PNG `IEND`、RIFF/OpenDML `AVIX`、BMP、JPEG `FF D9`、GIF、PDF `%%EOF`、MKV/WebM EBML、FLV），精準辨別「正常媒體檔」與「容器後方夾帶隱藏壓縮檔」並自動零破壞切片解壓。
  - **Layer 3**：32 MB 記憶體映射 + SSE2 SIMD 嵌入式特徵掃描（7z、RAR4、RAR5）與尾段 ZIP EOCD / `tail_zip_slice` 定位（含 `.exe` 防誤切守衛，同時相容標準 ZIP 自解壓檔）。
  - **Layer 4**：Bandizip `bz.exe` 智慧探測（自動排除 PE/ELF/NSIS/Inno 執行檔）。
- **分卷歸組與多重偽裝剝除**：
  - 自動識別 `.000`/`.001`、`.partN`、`.z01`/`.zx01`、`.r00` 等分卷格式，支援零複製 NTFS 硬連結補齊（包含 `.000/.001` 自動 `+1` 偏移對齊以相容 `bz.exe`）與可逆重新命名備援。
  - 支援多層剝離常見偽裝副檔名、Windows 複製後綴（` - 副本` / ` - copy` 等）、中文提示標籤（如 `.删掉我`、`.改名`）及任意自訂後綴（排除 `.sha256`/`.downloading`/`.crdownload` 等非偽裝與未完成檔案）。
- **全格式原生加密預判與並行密碼破解**：
  - 原生讀取 **ZIP/ZIP64** Central Directory、**RAR4** (`MHD_PASSWORD`)、**RAR5** (Block Type 4) 與 **7z** (`0x17 kEncodedHeader` `7zAES` Coder)，已加密檔案直接跳過無密碼嘗試，並以最小的加密單檔先做「探針驗證（Probe-First）」。
  - 結合 `WaitForMultipleObjects` 核心事件並行密碼掃描，並支援從檔名、上層資料夾、ZIP/RAR4/RAR5 壓縮檔註解，以及同目錄 `.txt`/`.nfo`/`.md` 邊車檔案（UTF-8 / ACP / UTF-16 LE & BE BOM）自動擷取密碼提示。
- **智慧防誤判過濾**：
  - 原生解析 ZIP Central Directory 識別 Office/App 容器（`.docx`、`.xlsx`、`.pptx`、`.apk`、`.epub`、`.jar`、`.vsix` 等）並略過不拆包。
  - 相簿／純媒體資料夾快速略過，同時對小規模相簿與純文字檔補做快速檔頭預檢避免漏網偽裝壓縮檔。

## 快速使用

1. 前往本專案的 [GitHub Releases](https://github.com/nuomi2000/AUTO_ZIP/releases) 下載最新版的 `AUTO_ZIP.exe`（可選擇一併下載 `AUTO_ZIP.bat`）。
2. 確認系統已安裝 [Bandizip](https://www.bandisoft.com/bandizip/)（程式會自動搜尋安裝路徑、環境變數 `BZ`、PATH 或登錄檔），或直接將 `bz.exe` 放在 `AUTO_ZIP.exe` 同目錄。
3. 使用方式：
   - **直接拖放**：將壓縮檔、偽裝檔或資料夾直接拖曳到 `AUTO_ZIP.exe`（或 `AUTO_ZIP.bat`）上。
   - **雙擊執行**：會開啟 Windows 檔案總管多選對話方塊挑選要處理的檔案。
   - **命令列參數**：

```text
AUTO_ZIP.exe [-v|--version] [--scan-only DIR] [--pwd-file PATH] [--log-dir DIR] [--bz PATH] [--max-files N] [--min-mb N] [--max-depth N] [--workers N] [targets...]
```

| 參數 / 環境變數 | 說明 | 預設值 |
| :--- | :--- | :--- |
| `-v` / `--version` | 顯示版本資訊 (`AUTO_ZIP v3.6`) | — |
| `-h` / `--help` | 顯示使用說明 | — |
| `--scan-only DIR` | 僅掃描指定目錄並輸出偵測結果，不執行解壓 | — |
| `--pwd-file PATH` / `PWDFILE` | 指定密碼清單檔路徑（支援 UTF-8 / UTF-16 LE & BE BOM） | 同目錄 `passwords.txt` |
| `--log-dir DIR` / `LOGDIR` | 指定執行紀錄輸出目錄（自動保留最新 30 份） | 同目錄 `logs\` |
| `--bz PATH` / `BZ` | 手動指定 `bz.exe` 路徑 | 自動搜尋 |
| `--max-files N` / `MAXFILES` | 相簿媒體檔數快速略過門檻 | `10` |
| `--min-mb N` / `MINARCHSIZE_MB` | 媒體相簿中非已知副檔名的最小深層掃描大小 (MB) | `10` |
| `--max-depth N` / `MAX_DEPTH` | 巢狀壓縮檔最大遞迴深度 | `15` |
| `--workers N` / `PARALLEL_WORKERS` | 並行密碼破解工作執行緒數量 | `8` |

## 自行編譯

需要 Visual Studio 2022（含 C++ 桌面開發工具鏈）：

```bat
src\build.bat
```

編譯選項採用 `/std:c++20 /O2 /GL /MT /EHsc /utf-8 /DNDEBUG /W4` 與 `/LTCG /OPT:REF /OPT:ICF`，會在專案根目錄產生獨立執行的 `AUTO_ZIP.exe`。

## 品質與效能實測 (`v3.6`)

- 編譯與靜態分析：MSVC `/W4` **0 警告 0 錯誤**，MSVC `/analyze` 針對 `src\auto_zip.cpp` **0 警告**。
- 自動化測試：56 項全功能、邊界案例、模糊壞檔穩定性（20 種畸形與截斷檔 **0 崩潰**）與壓力基準測試 **56/56 通過**：
  - 250 張純 JPG 相簿快速略過：`11.4 ms`
  - 162 檔相簿內藏偽裝 `.7z`/`.zip` 並行預檢：`28.9 ms`
  - 70.0 MB 多格式完整媒體容器掃描（MP4 / MKV / OpenDML AVI / PDF / PNG / JPG）：`16.2 ms`（0 誤判）
  - `--workers 8` 並行密碼破解 33 組密碼（第 28 組命中加密 `.7z`）：`303.1 ms`
