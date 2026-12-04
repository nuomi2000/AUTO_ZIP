# Third-Party Notices

AUTO_ZIP v4.0 statically links the following open-source / freeware decompression libraries (fetched automatically by `src/fetch_deps.ps1` during compilation):

## 1. libdeflate (v1.27)
- Upstream: https://github.com/ebiggers/libdeflate
- License: MIT License (Copyright 2016 Eric Biggers)
- Used for: AVX2/SSE2/PCLMULQDQ DEFLATE, GZIP decompression and hardware-accelerated CRC-32.

## 2. 7-Zip (26.06)
- Upstream: https://github.com/ip7z/7zip
- License: GNU LGPL v2.1+ (with LZMA / C SDK components in the Public Domain) — Copyright (C) 1999-2026 Igor Pavlov
- Used for: In-process 7z archive extraction (`7zAES`, `LZMA`, `LZMA2-MT`, `BCJ/BCJ2`, `PPMd`, `BZip2`, `Deflate`), `XZ`, `ZSTD`, and hardware-accelerated `AES-NI`/`SHA-NI` primitives.
- Note: Full upstream license texts are preserved in `third_party/7zip/DOC/License.txt` and `third_party/7zip/DOC/copying.txt`.

## 3. RARLAB UnRAR (7.2.1)
- Upstream: https://www.rarlab.com/rar_add.htm (`unrarsrc-7.2.1.tar.gz`)
- License: RARLAB Freeware UnRAR Source License — Copyright (C) 1993-2025 Alexander Roshal
- Used for: In-process RAR4 / RAR5 decompression only. The UnRAR source is used solely for decompression and may not be used to recreate the RAR compression algorithm.
