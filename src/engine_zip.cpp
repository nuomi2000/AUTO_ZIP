#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>
#include <objbase.h>
#include <oleauto.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "native_engines.h"

#include "../third_party/libdeflate/libdeflate.h"

#include "../third_party/7zip/C/7zCrc.h"
#include "../third_party/7zip/C/Aes.h"
#include "../third_party/7zip/C/Alloc.h"
#include "../third_party/7zip/C/LzmaDec.h"
#include "../third_party/7zip/C/Sha1.h"
#include "../third_party/7zip/C/Sha256.h"
#include "../third_party/7zip/C/XzCrc64.h"
#include "../third_party/7zip/C/ZstdDec.h"

#include "../third_party/7zip/CPP/Common/MyCom.h"
#include "../third_party/7zip/CPP/7zip/Compress/BZip2Decoder.h"
#include "../third_party/7zip/CPP/7zip/Compress/DeflateDecoder.h"
#include "../third_party/7zip/CPP/7zip/Crypto/HmacSha1.h"
#include "../third_party/7zip/CPP/7zip/Crypto/Pbkdf2HmacSha1.h"

namespace autozip::native {

namespace {

inline uint16_t rd16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

inline uint32_t rd32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

inline uint64_t rd64(const uint8_t* p) {
    return static_cast<uint64_t>(rd32(p)) | (static_cast<uint64_t>(rd32(p + 4)) << 32);
}

bool read_handle_at(HANDLE h, uint64_t off, uint8_t* dst, DWORD want, DWORD& got) {
    got = 0;
    LARGE_INTEGER li{};
    li.QuadPart = static_cast<LONGLONG>(off);
    if (!SetFilePointerEx(h, li, nullptr, FILE_BEGIN)) return false;
    return ReadFile(h, dst, want, &got, nullptr) != 0;
}

static void* capped_sz_alloc(ISzAllocPtr, size_t size) {
    constexpr size_t MAX_SINGLE_ALLOC = 256ULL * 1024 * 1024;
    if (size > MAX_SINGLE_ALLOC) return nullptr;
    return g_Alloc.Alloc(&g_Alloc, size);
}

static void capped_sz_free(ISzAllocPtr, void* addr) {
    g_Alloc.Free(&g_Alloc, addr);
}

static const ISzAlloc kCappedAlloc = {capped_sz_alloc, capped_sz_free};

struct DeflateDecompGuard {
    libdeflate_decompressor* ptr = nullptr;
    DeflateDecompGuard() : ptr(libdeflate_alloc_decompressor()) {}
    ~DeflateDecompGuard() { if (ptr) libdeflate_free_decompressor(ptr); }
    DeflateDecompGuard(const DeflateDecompGuard&) = delete;
    DeflateDecompGuard& operator=(const DeflateDecompGuard&) = delete;
};

bool is_reserved_win_name(std::wstring_view comp) {
    size_t dot = comp.find(L'.');
    std::wstring_view base = (dot == std::wstring_view::npos) ? comp : comp.substr(0, dot);
    // Strip trailing spaces before dot (Windows RtlIsDosDeviceName_U ignores them, e.g. "NUL .txt")
    while (!base.empty() && base.back() == L' ') base.remove_suffix(1);
    if (base.size() < 3 || base.size() > 4) return false;
    wchar_t up[5]{};
    for (size_t i = 0; i < base.size(); ++i) {
        wchar_t c = base[i];
        up[i] = (c >= L'a' && c <= L'z') ? static_cast<wchar_t>(c - 32) : c;
    }
    std::wstring_view u(up, base.size());
    if (u == L"CON" || u == L"PRN" || u == L"AUX" || u == L"NUL") return true;
    if (u.size() == 4 && (u.starts_with(L"COM") || u.starts_with(L"LPT"))) {
        wchar_t d = u[3];
        if ((d >= L'1' && d <= L'9') || d == L'\x00B9' || d == L'\x00B2' || d == L'\x00B3') {
            return true;
        }
    }
    return false;
}

const std::array<uint32_t, 256>& zip_crc_table() {
    static const std::array<uint32_t, 256> tbl = [] {
        std::array<uint32_t, 256> t{};
        for (size_t i = 0; i < t.size(); ++i) {
            uint32_t c = static_cast<uint32_t>(i);
            for (int k = 0; k < 8; ++k) {
                c = (c & 1U) ? (0xEDB88320U ^ (c >> 1)) : (c >> 1);
            }
            if (i < t.size()) t.data()[i] = c;
        }
        return t;
    }();
    return tbl;
}

bool is_valid_tar_hdr_512(const uint8_t* buf, size_t n) {
    if (n < 512 || buf[0] < 0x20U) return false;
    if (buf[156] != 0 && (buf[156] < 0x20U || buf[156] > 0x7EU)) return false;
    uint32_t stored = 0;
    bool saw = false;
    for (size_t i = 148; i < 156; ++i) {
        uint8_t c = buf[i];
        if (c >= '0' && c <= '7') {
            stored = (stored << 3) | static_cast<uint32_t>(c - '0');
            saw = true;
        } else if (c == ' ' || c == '\0') {
            if (saw) break;
        } else {
            return false;
        }
    }
    if (!saw) return false;
    uint32_t usum = 0;
    int32_t ssum = 0;
    for (size_t i = 0; i < 512; ++i) {
        uint8_t v = (i >= 148 && i < 156) ? static_cast<uint8_t>(' ') : buf[i];
        usum += v;
        ssum += static_cast<int8_t>(v);
    }
    return usum >= 256 && (stored == usum || (ssum >= 0 && stored == static_cast<uint32_t>(ssum)));
}

bool has_zip_eocd_tail(HANDLE h, uint64_t fsize, uint64_t base_off) {
    if (base_off > fsize || fsize - base_off < 22ULL) return false;
    uint64_t avail = fsize - base_off;
    uint64_t tlen = std::min<uint64_t>(avail, 262144ULL);
    uint64_t toff = fsize - tlen;
    std::vector<uint8_t> buf(static_cast<size_t>(tlen));
    DWORD got = 0;
    if (!read_handle_at(h, toff, buf.data(), static_cast<DWORD>(tlen), got) || got < 22) return false;

    // Pass 1: exact-EOF EOCD (fast path for standard ZIP/SFX, including empty ZIPs)
    for (size_t i = got - 22; ; --i) {
        if (buf[i] == 0x50 && buf[i + 1] == 0x4B && buf[i + 2] == 0x05 && buf[i + 3] == 0x06) {
            uint16_t clen = rd16(buf.data() + i + 20);
            if (i + 22 + clen == got) return true;
        }
        if (i == 0) break;
    }

    // Pass 2: trailing bytes after EOCD -> require corroborating PK\x01\x02 CD or PK\x06\x07 ZIP64 Locator
    // so non-ZIP archives containing uncompressed inner ZIP/DOCX files are never misclassified.
    int checked = 0;
    for (size_t i = got - 22; ; --i) {
        if (buf[i] == 0x50 && buf[i + 1] == 0x4B && buf[i + 2] == 0x05 && buf[i + 3] == 0x06) {
            uint64_t eocd_abs = toff + static_cast<uint64_t>(i);
            uint64_t cd_size = rd32(buf.data() + i + 12);
            uint64_t cd_off = rd32(buf.data() + i + 16);
            uint8_t sig[4]{};
            DWORD sgot = 0;
            if (eocd_abs >= 20ULL && read_handle_at(h, eocd_abs - 20ULL, sig, 4, sgot) &&
                sgot == 4 && std::memcmp(sig, "\x50\x4B\x06\x07", 4) == 0) {
                return true;
            }
            if (cd_size > 0 && cd_size <= eocd_abs) {
                uint64_t cands[3]{};
                size_t nc = 0;
                uint64_t shifted = 0;
                if (base_off > 0 && checked_add_u64(base_off, cd_off, shifted) && shifted + 4ULL <= eocd_abs) {
                    cands[nc++] = shifted;
                }
                if (cd_off + 4ULL <= eocd_abs) cands[nc++] = cd_off;
                if (eocd_abs - cd_size + 4ULL <= eocd_abs) cands[nc++] = eocd_abs - cd_size;
                for (size_t k = 0; k < nc; ++k) {
                    if (read_handle_at(h, cands[k], sig, 4, sgot) && sgot == 4 &&
                        std::memcmp(sig, "\x50\x4B\x01\x02", 4) == 0) {
                        return true;
                    }
                }
            }
            if (++checked >= 8) break;
        }
        if (i == 0) break;
    }
    return false;
}

bool is_known_non_zip_archive(HANDLE h, uint64_t file_size, uint64_t base_off, const uint8_t* head, DWORD got) {
    if (got >= 4) {
        if (std::memcmp(head, "MSCF", 4) == 0 || std::memcmp(head, "xar!", 4) == 0 ||
            std::memcmp(head, "ALZ\x01", 4) == 0 || std::memcmp(head, "EGGA", 4) == 0 ||
            std::memcmp(head, "\xED\xAB\xEE\xDB", 4) == 0 ||
            std::memcmp(head, "\x04\x22\x4D\x18", 4) == 0) {
            return true;
        }
    }
    if (got >= 6 && (std::memcmp(head, "070701", 6) == 0 || std::memcmp(head, "070702", 6) == 0)) return true;
    if (got >= 8 && (std::memcmp(head, "MSWIM\x00\x00\x00", 8) == 0 ||
                     std::memcmp(head, "vhdxfile", 8) == 0 ||
                     std::memcmp(head, "!<arch>\n", 8) == 0)) {
        return true;
    }
    if (got >= 14 && std::memcmp(head + 7, "**ACE**", 7) == 0) return true;
    if (base_off == 0) {
        static constexpr uint64_t ISO_OFFS[3] = {32769ULL, 34817ULL, 36865ULL};
        uint8_t iso_sig[5]{};
        DWORD igot = 0;
        for (uint64_t ioff : ISO_OFFS) {
            if (file_size >= ioff + 5ULL && read_handle_at(h, ioff, iso_sig, 5, igot) &&
                igot == 5 && std::memcmp(iso_sig, "CD001", 5) == 0) {
                return true;
            }
        }
        if (file_size >= 512ULL) {
            uint8_t ftr[12]{};
            DWORD fgot = 0;
            if (read_handle_at(h, file_size - 512ULL, ftr, sizeof(ftr), fgot) && fgot == sizeof(ftr)) {
                if ((std::memcmp(ftr, "koly", 4) == 0 && ftr[4] == 0 && ftr[5] == 0 && ftr[6] == 0 && ftr[7] == 4) ||
                    std::memcmp(ftr, "conectix", 8) == 0) {
                    return true;
                }
            }
        }
    }
    return false;
}

}  // namespace

void init_native_engines() {
    static std::once_flag once;
    std::call_once(once, [] {
        CrcGenerateTable();
        Crc64GenerateTable();
        AesGenTables();
        Sha1Prepare();
        Sha256Prepare();
    });
}

const wchar_t* format_display_name(NativeFormat fmt) {
    switch (fmt) {
        case NativeFormat::Zip: return L"ZIP";
        case NativeFormat::SevenZip: return L"7z";
        case NativeFormat::Rar: return L"RAR";
        case NativeFormat::Tar: return L"TAR";
        case NativeFormat::Gzip: return L"GZIP";
        case NativeFormat::Bzip2: return L"BZIP2";
        case NativeFormat::Xz: return L"XZ";
        case NativeFormat::Zstd: return L"ZSTD";
        default: return L"Unknown";
    }
}

std::wstring to_long_path(const std::wstring& p) {
    if (p.empty()) return p;
    if (p.starts_with(L"\\\\?\\") || p.starts_with(L"\\\\.\\")) return p;
    std::wstring norm = p;
    for (wchar_t& ch : norm) {
        if (ch == L'/') ch = L'\\';
    }
    // Always canonicalize via GetFullPathNameW when long, relative, or containing '.'/'..'/'\\'
    bool is_abs_drive = norm.size() >= 3 && norm[1] == L':' && norm[2] == L'\\';
    bool is_unc = norm.starts_with(L"\\\\");
    if (norm.size() < 240 && (is_abs_drive || is_unc)) {
        return norm;
    }
    DWORD needed = GetFullPathNameW(norm.c_str(), 0, nullptr, nullptr);
    std::wstring full = norm;
    if (needed > 0) {
        std::wstring tmp(needed, L'\0');
        DWORD got = GetFullPathNameW(norm.c_str(), needed, tmp.data(), nullptr);
        if (got > 0 && got < needed) {
            tmp.resize(got);
            full = std::move(tmp);
        }
    }
    if (full.size() < 240 || full.starts_with(L"\\\\?\\") || full.starts_with(L"\\\\.\\")) return full;
    if (full.starts_with(L"\\\\")) return L"\\\\?\\UNC\\" + full.substr(2);
    if (full.size() >= 3 && full[1] == L':' && full[2] == L'\\') return L"\\\\?\\" + full;
    return full;
}

bool ensure_dir_recursive(const std::wstring& dir) {
    if (dir.empty()) return false;
    std::wstring lp = to_long_path(dir);
    DWORD attr = GetFileAttributesW(lp.c_str());
    if (attr != INVALID_FILE_ATTRIBUTES) {
        return (attr & FILE_ATTRIBUTE_DIRECTORY) != 0;
    }

    // Iterative top-down creation: zero recursion stack overflow risk even on deep paths
    std::wstring full = dir;
    for (wchar_t& ch : full) {
        if (ch == L'/') ch = L'\\';
    }
    while (full.size() > 3 && full.back() == L'\\') full.pop_back();
    if (!full.starts_with(L"\\\\?\\") && !full.starts_with(L"\\\\.\\")) {
        DWORD needed = GetFullPathNameW(full.c_str(), 0, nullptr, nullptr);
        if (needed > 0) {
            std::wstring tmp(needed, L'\0');
            DWORD got = GetFullPathNameW(full.c_str(), needed, tmp.data(), nullptr);
            if (got > 0 && got < needed) {
                tmp.resize(got);
                full = std::move(tmp);
            }
        }
    }

    // Determine prefix boundary (drive root C:\, \\?\C:\, UNC \\server\share\, \\?\UNC\server\share\)
    size_t start_pos = 0;
    if (full.starts_with(L"\\\\?\\UNC\\")) {
        size_t s1 = full.find(L'\\', 8);
        size_t s2 = (s1 != std::wstring::npos) ? full.find(L'\\', s1 + 1) : std::wstring::npos;
        start_pos = (s2 != std::wstring::npos) ? (s2 + 1) : full.size();
    } else if (full.starts_with(L"\\\\?\\")) {
        start_pos = (full.size() >= 7 && full[5] == L':' && full[6] == L'\\') ? 7 : 4;
    } else if (full.starts_with(L"\\\\")) {
        size_t s1 = full.find(L'\\', 2);
        size_t s2 = (s1 != std::wstring::npos) ? full.find(L'\\', s1 + 1) : std::wstring::npos;
        start_pos = (s2 != std::wstring::npos) ? (s2 + 1) : full.size();
    } else if (full.size() >= 3 && full[1] == L':' && full[2] == L'\\') {
        start_pos = 3;
    }

    size_t pos = start_pos;
    while (pos < full.size()) {
        size_t next = full.find(L'\\', pos);
        size_t end = (next == std::wstring::npos) ? full.size() : next;
        if (end > pos) {
            std::wstring sub = full.substr(0, end);
            std::wstring sub_lp = to_long_path(sub);
            DWORD sa = GetFileAttributesW(sub_lp.c_str());
            if (sa == INVALID_FILE_ATTRIBUTES) {
                if (!CreateDirectoryW(sub_lp.c_str(), nullptr)) {
                    DWORD err = GetLastError();
                    if (err != ERROR_ALREADY_EXISTS) {
                        sa = GetFileAttributesW(sub_lp.c_str());
                        if (sa == INVALID_FILE_ATTRIBUTES || (sa & FILE_ATTRIBUTE_DIRECTORY) == 0) {
                            return false;
                        }
                    }
                }
            } else if ((sa & FILE_ATTRIBUTE_DIRECTORY) == 0) {
                return false;
            }
        }
        if (next == std::wstring::npos) break;
        pos = next + 1;
    }

    attr = GetFileAttributesW(to_long_path(full).c_str());
    return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

std::wstring utf8_or_acp_to_wide(std::string_view raw, bool prefer_utf8) {
    if (raw.empty()) return {};
    // Strict UTF-8 check first (even when EFS flag is unset, many modern tools write UTF-8 names);
    // fall back to system ACP if raw contains invalid UTF-8 sequences.
    (void)prefer_utf8;
    int len = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, raw.data(), static_cast<int>(raw.size()), nullptr, 0);
    if (len > 0) {
        std::wstring out(static_cast<size_t>(len), L'\0');
        MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, raw.data(), static_cast<int>(raw.size()), out.data(), len);
        return out;
    }
    len = MultiByteToWideChar(CP_ACP, 0, raw.data(), static_cast<int>(raw.size()), nullptr, 0);
    if (len <= 0) return {};
    std::wstring out(static_cast<size_t>(len), L'\0');
    MultiByteToWideChar(CP_ACP, 0, raw.data(), static_cast<int>(raw.size()), out.data(), len);
    return out;
}

std::string wide_to_utf8(std::wstring_view w) {
    if (w.empty()) return {};
    int len = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (len <= 0) return {};
    std::string out(static_cast<size_t>(len), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), out.data(), len, nullptr, nullptr);
    return out;
}

std::string wide_to_acp(std::wstring_view w) {
    if (w.empty()) return {};
    int len = WideCharToMultiByte(CP_ACP, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (len <= 0) return {};
    std::string out(static_cast<size_t>(len), '\0');
    WideCharToMultiByte(CP_ACP, 0, w.data(), static_cast<int>(w.size()), out.data(), len, nullptr, nullptr);
    return out;
}

bool sanitize_extract_relpath(std::wstring_view raw_rel, std::wstring& out_clean) {
    out_clean.clear();
    if (raw_rel.empty()) return false;

    std::vector<std::wstring> parts;
    size_t i = 0;
    while (i < raw_rel.size()) {
        while (i < raw_rel.size() && (raw_rel[i] == L'/' || raw_rel[i] == L'\\')) ++i;
        if (i >= raw_rel.size()) break;
        size_t start = i;
        while (i < raw_rel.size() && raw_rel[i] != L'/' && raw_rel[i] != L'\\') ++i;
        std::wstring_view seg = raw_rel.substr(start, i - start);

        if (seg.empty() || seg == L".") continue;
        if (seg == L"..") return false;  // Strictly block Zip-Slip traversal
        if (parts.empty() && seg.size() >= 2 && seg[1] == L':') return false;  // Block drive letters

        std::wstring clean_seg;
        clean_seg.reserve(seg.size());
        for (wchar_t ch : seg) {
            if (ch < 0x20 || ch == L'<' || ch == L'>' || ch == L':' || ch == L'"' || ch == L'|' || ch == L'?' || ch == L'*') {
                clean_seg.push_back(L'_');
            } else {
                clean_seg.push_back(ch);
            }
        }
        if (clean_seg.size() > 250) clean_seg.resize(250);
        while (!clean_seg.empty() && (clean_seg.back() == L' ' || clean_seg.back() == L'.')) {
            clean_seg.pop_back();
        }
        if (clean_seg.empty() || clean_seg == L"." || clean_seg == L"..") continue;
        if (is_reserved_win_name(clean_seg)) {
            clean_seg.insert(0, L"_");
        }
        if (parts.size() >= 128) return false;  // Guard against extreme path-depth bombs
        parts.push_back(std::move(clean_seg));
    }

    if (parts.empty()) return false;
    for (size_t k = 0; k < parts.size(); ++k) {
        if (k > 0) out_clean.push_back(L'\\');
        out_clean.append(parts[k]);
    }
    return true;
}

NativeFormat detect_native_format(const std::wstring& path, uint64_t payload_offset) {
    HANDLE h = CreateFileW(to_long_path(path).c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_FLAG_RANDOM_ACCESS, nullptr);
    if (h == INVALID_HANDLE_VALUE) return NativeFormat::Unknown;

    LARGE_INTEGER fsz{};
    if (!GetFileSizeEx(h, &fsz) || fsz.QuadPart <= 0 || static_cast<uint64_t>(fsz.QuadPart) <= payload_offset) {
        CloseHandle(h);
        return NativeFormat::Unknown;
    }
    uint64_t file_size = static_cast<uint64_t>(fsz.QuadPart);

    uint8_t head[512]{};
    DWORD got = 0;
    if (read_handle_at(h, payload_offset, head, sizeof(head), got) && got >= 4) {
        if ((head[0] == 0x50 && head[1] == 0x4B &&
             ((head[2] == 0x03 && head[3] == 0x04) || (head[2] == 0x05 && head[3] == 0x06) ||
              (head[2] == 0x07 && head[3] == 0x08))) ||
            (got >= 8 && std::memcmp(head, "PK00PK\x03\x04", 8) == 0)) {
            CloseHandle(h);
            return NativeFormat::Zip;
        }
        if (got >= 6 && std::memcmp(head, "\x37\x7A\xBC\xAF\x27\x1C", 6) == 0) {
            CloseHandle(h);
            return NativeFormat::SevenZip;
        }
        if ((got >= 7 && std::memcmp(head, "Rar!\x1A\x07\x00", 7) == 0) ||
            (got >= 8 && std::memcmp(head, "Rar!\x1A\x07\x01\x00", 8) == 0)) {
            CloseHandle(h);
            return NativeFormat::Rar;
        }
        if (got >= 6 && std::memcmp(head, "\xFD" "7zXZ\x00", 6) == 0) {
            CloseHandle(h);
            return NativeFormat::Xz;
        }
        if (head[0] == 0x28 && head[1] == 0xB5 && head[2] == 0x2F && head[3] == 0xFD) {
            CloseHandle(h);
            return NativeFormat::Zstd;
        }
        if (head[0] == 0x1F && head[1] == 0x8B && head[2] == 0x08 && (head[3] & 0xE0) == 0) {
            CloseHandle(h);
            return NativeFormat::Gzip;
        }
        if (head[0] == 'B' && head[1] == 'Z' && head[2] == 'h' && head[3] >= '1' && head[3] <= '9') {
            CloseHandle(h);
            return NativeFormat::Bzip2;
        }
        if ((got >= 262 && std::memcmp(head + 257, "ustar", 5) == 0) || is_valid_tar_hdr_512(head, got)) {
            CloseHandle(h);
            return NativeFormat::Tar;
        }
    }

    if (is_known_non_zip_archive(h, file_size, payload_offset, head, got)) {
        CloseHandle(h);
        return NativeFormat::Unknown;
    }

    if (has_zip_eocd_tail(h, file_size, payload_offset)) {
        CloseHandle(h);
        return NativeFormat::Zip;
    }

    CloseHandle(h);
    return NativeFormat::Unknown;
}

// ====================================================================
// Native ZIP / ZIP64 / Split-ZIP Engine (libdeflate + ZipCrypto + WzAES)
// ====================================================================
namespace {

struct ZipDisk {
    std::wstring path;
    uint64_t size = 0;
    uint64_t base_virtual = 0;
};

struct ZipEntry {
    std::wstring name;
    bool is_dir = false;
    bool is_special = false;   // Unix symlink / FIFO / device node (skipped safely)
    bool is_encrypted = false;
    bool is_strong_enc = false;
    bool is_aes = false;
    uint8_t aes_ver = 0;       // 1 = AE-1, 2 = AE-2
    uint8_t aes_strength = 0;  // 1=128, 2=192, 3=256
    uint16_t flags = 0;
    uint16_t method = 0;       // effective compression method
    uint16_t dos_time = 0;
    uint16_t dos_date = 0;
    uint32_t crc32 = 0;
    uint64_t comp_size = 0;
    uint64_t uncomp_size = 0;
    uint64_t lfh_offset = 0;
    uint32_t disk_start = 0;
    bool has_ntfs_mtime = false;
    uint64_t ntfs_mtime = 0;
};

struct ZipVolumeHandles {
    std::vector<HANDLE> handles;
    ~ZipVolumeHandles() {
        for (HANDLE h : handles) {
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        }
    }
    bool open_all(const std::vector<ZipDisk>& disks) {
        handles.reserve(disks.size());
        for (const auto& d : disks) {
            HANDLE h = CreateFileW(to_long_path(d.path).c_str(), GENERIC_READ,
                                   FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                   nullptr, OPEN_EXISTING, FILE_FLAG_RANDOM_ACCESS, nullptr);
            if (h == INVALID_HANDLE_VALUE) return false;
            handles.push_back(h);
        }
        return !handles.empty();
    }
    bool read_virtual(const std::vector<ZipDisk>& disks, uint64_t vpos, uint8_t* dst, size_t len) const {
        uint64_t end_vpos = 0;
        if (!checked_add_u64(vpos, static_cast<uint64_t>(len), end_vpos)) return false;
        size_t done = 0;
        while (done < len) {
            uint64_t cur = vpos + static_cast<uint64_t>(done);
            size_t di = 0;
            bool found = false;
            for (; di < disks.size(); ++di) {
                uint64_t dend = 0;
                if (checked_add_u64(disks[di].base_virtual, disks[di].size, dend) &&
                    cur >= disks[di].base_virtual && cur < dend) {
                    found = true;
                    break;
                }
            }
            if (!found) return false;
            uint64_t local_off = cur - disks[di].base_virtual;
            uint64_t avail = disks[di].size - local_off;
            DWORD chunk = static_cast<DWORD>(std::min<uint64_t>({avail, static_cast<uint64_t>(len - done), 32ULL * 1024 * 1024}));
            DWORD got = 0;
            if (!read_handle_at(handles[di], local_off, dst + done, chunk, got) || got == 0) return false;
            done += got;
        }
        return true;
    }
};

struct ParsedZip {
    std::vector<ZipDisk> disks;
    uint64_t total_virtual_size = 0;
    int64_t base_shift = 0;  // Signed shift for single-file ZIP appended to / shifted inside cover media
    std::vector<ZipEntry> entries;
    bool has_encrypted = false;
};

bool apply_shift_u64(uint64_t off, int64_t shift, uint64_t& out) {
    if (shift >= 0) {
        return checked_add_u64(off, static_cast<uint64_t>(shift), out);
    }
    uint64_t mag = static_cast<uint64_t>(-(shift + 1)) + 1ULL;
    if (off < mag) return false;
    out = off - mag;
    return true;
}

bool diff_u64_to_i64(uint64_t a, uint64_t b, int64_t& out) {
    if (a >= b) {
        uint64_t d = a - b;
        if (d > static_cast<uint64_t>(INT64_MAX)) return false;
        out = static_cast<int64_t>(d);
    } else {
        uint64_t d = b - a;
        if (d > static_cast<uint64_t>(INT64_MAX)) return false;
        out = -static_cast<int64_t>(d);
    }
    return true;
}

bool locate_entry_data_voff(
    const ParsedZip& z, const ZipVolumeHandles& vh, const ZipEntry& e, uint64_t& out_data_voff
) {
    if (e.disk_start >= z.disks.size()) return false;
    uint64_t lfh_voff = 0;
    if (!checked_add_u64(z.disks[e.disk_start].base_virtual, e.lfh_offset, lfh_voff)) return false;
    if (z.disks.size() == 1 && !apply_shift_u64(lfh_voff, z.base_shift, lfh_voff)) return false;
    uint64_t lfh_end = 0;
    if (!checked_add_u64(lfh_voff, 30ULL, lfh_end) || lfh_end > z.total_virtual_size) return false;
    uint8_t lfh[30]{};
    if (!vh.read_virtual(z.disks, lfh_voff, lfh, 30)) return false;
    if (std::memcmp(lfh, "\x50\x4B\x03\x04", 4) != 0) return false;
    uint16_t fn_len = rd16(lfh + 26);
    uint16_t ex_len = rd16(lfh + 28);
    if (!checked_add_u64(lfh_end, static_cast<uint64_t>(fn_len) + static_cast<uint64_t>(ex_len), out_data_voff)) {
        return false;
    }
    uint64_t data_end = 0;
    return checked_add_u64(out_data_voff, e.comp_size, data_end) && data_end <= z.total_virtual_size;
}

bool parse_cd_entries_buffer(
    const uint8_t* cd_data, size_t cd_len, uint64_t expected_entries,
    size_t disk_count, std::vector<ZipEntry>& out_entries, bool& out_has_encrypted
) {
    constexpr uint64_t MAX_ZIP_ENTRIES = 2000000ULL;
    out_entries.clear();
    out_has_encrypted = false;

    auto rest_all_zero = [&](size_t from) -> bool {
        for (size_t k = from; k < cd_len; ++k) {
            if (cd_data[k] != 0) return false;
        }
        return true;
    };

    size_t pos = 0;
    while (pos < cd_len) {
        bool count_satisfied = (expected_entries == 0 || out_entries.size() >= expected_entries);
        if (cd_len - pos < 46) {
            if (!out_entries.empty() &&
                ((count_satisfied && rest_all_zero(pos)) ||
                 (expected_entries > 0 && out_entries.size() >= expected_entries))) {
                break;
            }
            return false;
        }
        if (std::memcmp(cd_data + pos, "\x50\x4B\x01\x02", 4) != 0) {
            if (!out_entries.empty()) {
                if (expected_entries > 0 && out_entries.size() >= expected_entries) break;
                if (count_satisfied && (std::memcmp(cd_data + pos, "\x50\x4B\x05\x05", 4) == 0 || rest_all_zero(pos))) {
                    break;
                }
            }
            return false;
        }
        if (out_entries.size() >= MAX_ZIP_ENTRIES) return false;

        ZipEntry e;
        uint16_t ver_made = rd16(cd_data + pos + 4);
        uint8_t host_os = static_cast<uint8_t>(ver_made >> 8);
        e.flags = rd16(cd_data + pos + 8);
        e.method = rd16(cd_data + pos + 10);
        e.dos_time = rd16(cd_data + pos + 12);
        e.dos_date = rd16(cd_data + pos + 14);
        e.crc32 = rd32(cd_data + pos + 16);
        e.comp_size = rd32(cd_data + pos + 20);
        e.uncomp_size = rd32(cd_data + pos + 24);
        uint16_t fn_len = rd16(cd_data + pos + 28);
        uint16_t ex_len = rd16(cd_data + pos + 30);
        uint16_t cm_len = rd16(cd_data + pos + 32);
        e.disk_start = rd16(cd_data + pos + 34);
        uint32_t ext_attr = rd32(cd_data + pos + 38);
        e.lfh_offset = rd32(cd_data + pos + 42);

        size_t entry_total = 46ULL + fn_len + ex_len + cm_len;
        if (entry_total > cd_len - pos) return false;

        std::string_view raw_name(reinterpret_cast<const char*>(cd_data + pos + 46), fn_len);
        std::wstring utf8_override;

        bool need_z64_uncomp = (e.uncomp_size == 0xFFFFFFFFULL);
        bool need_z64_comp = (e.comp_size == 0xFFFFFFFFULL);
        bool need_z64_lfh = (e.lfh_offset == 0xFFFFFFFFULL);
        bool need_z64_disk = (e.disk_start == 0xFFFFU);
        bool got_z64_uncomp = !need_z64_uncomp;
        bool got_z64_comp = !need_z64_comp;
        bool got_z64_lfh = !need_z64_lfh;
        bool got_z64_disk = !need_z64_disk;

        const uint8_t* ex = cd_data + pos + 46 + fn_len;
        size_t ep = 0;
        while (ep + 4 <= ex_len) {
            uint16_t eid = rd16(ex + ep);
            uint16_t esz = rd16(ex + ep + 2);
            if (esz > ex_len - (ep + 4)) break;
            const uint8_t* ed = ex + ep + 4;
            if (eid == 0x0001U) {
                size_t zp = 0;
                if (need_z64_uncomp && zp + 8 <= esz) { e.uncomp_size = rd64(ed + zp); zp += 8; got_z64_uncomp = true; }
                if (need_z64_comp && zp + 8 <= esz) { e.comp_size = rd64(ed + zp); zp += 8; got_z64_comp = true; }
                if (need_z64_lfh && zp + 8 <= esz) { e.lfh_offset = rd64(ed + zp); zp += 8; got_z64_lfh = true; }
                if (need_z64_disk && zp + 4 <= esz) { e.disk_start = rd32(ed + zp); zp += 4; got_z64_disk = true; }
            } else if (eid == 0x9901U && e.method == 99 && esz >= 7 && ed[2] == 'A' && ed[3] == 'E') {
                uint16_t av = rd16(ed);
                if (av == 1 || av == 2) {
                    e.is_aes = true;
                    e.aes_ver = static_cast<uint8_t>(av);
                    e.aes_strength = ed[4];
                    e.method = rd16(ed + 5);
                }
            } else if (eid == 0x7075U && esz > 5 && ed[0] == 1) {
                uint32_t name_crc = rd32(ed + 1);
                if (libdeflate_crc32(0, raw_name.data(), raw_name.size()) == name_crc) {
                    std::string_view up(reinterpret_cast<const char*>(ed + 5), esz - 5);
                    utf8_override = utf8_or_acp_to_wide(up, true);
                }
            } else if (eid == 0x000AU && esz >= 32) {
                size_t np = 4;
                while (np + 4 <= esz) {
                    uint16_t tag = rd16(ed + np);
                    uint16_t tsz = rd16(ed + np + 2);
                    if (tsz > esz - (np + 4)) break;
                    if (tag == 0x0001U && tsz >= 8) {
                        e.has_ntfs_mtime = true;
                        e.ntfs_mtime = rd64(ed + np + 4);
                        break;
                    }
                    np += 4 + tsz;
                }
            }
            ep += 4 + esz;
        }

        // Single-disk archives (or obfuscated/merged single files) should not fail solely on disk_start=0xFFFF
        if (disk_count == 1) {
            e.disk_start = 0;
            got_z64_disk = true;
        }
        if (!got_z64_uncomp || !got_z64_comp || !got_z64_lfh || !got_z64_disk) return false;

        e.name = !utf8_override.empty() ? std::move(utf8_override)
                                        : utf8_or_acp_to_wide(raw_name, (e.flags & 0x0800U) != 0);

        bool unix_dir = false;
        if (host_os == 3 || host_os == 19) {  // Unix / macOS
            uint32_t ftype = (ext_attr >> 16) & 0xF000U;
            if (ftype == 0x4000U) {
                unix_dir = true;
            } else if (ftype == 0xA000U || ftype == 0x1000U || ftype == 0x2000U || ftype == 0x6000U || ftype == 0xC000U) {
                e.is_special = true;  // Symlink / FIFO / device / socket -> skip safely
            }
        }
        e.is_dir = (!raw_name.empty() && (raw_name.back() == '/' || raw_name.back() == '\\')) ||
                   unix_dir || ((ext_attr & 0x10U) != 0 && e.uncomp_size == 0);
        e.is_encrypted = ((e.flags & 0x0001U) != 0) && !e.is_dir && !e.is_special;
        e.is_strong_enc = ((e.flags & (0x0040U | 0x2000U)) != 0) && !e.is_dir;
        if (e.is_encrypted) out_has_encrypted = true;

        out_entries.push_back(std::move(e));
        pos += entry_total;
    }

    return true;
}

// Verify & calibrate signed base_shift on single-disk archives (handles half-adjusted offsets,
// replaced/shortened cover media, and prevents Pass 2 hijacking by embedded STORE .docx/.zip!)
bool calibrate_single_disk_shift(
    ParsedZip& z, const ZipVolumeHandles& vh, uint64_t payload_offset, bool strict_anchor_guard
) {
    if (z.disks.size() != 1 || z.entries.empty()) return true;

    // Pick first & last regular file entries (falling back to entries[0] if archive only has dirs)
    size_t first_idx = std::string::npos;
    size_t last_idx = std::string::npos;
    uint64_t min_lfh_off = UINT64_MAX;
    for (size_t i = 0; i < z.entries.size(); ++i) {
        const auto& e = z.entries[i];
        if (e.lfh_offset < min_lfh_off) min_lfh_off = e.lfh_offset;
        if (!e.is_dir && !e.is_special) {
            if (first_idx == std::string::npos) first_idx = i;
            last_idx = i;
        }
    }
    if (first_idx == std::string::npos) {
        first_idx = 0;
        last_idx = 0;
    }

    // Check if payload_offset itself already begins with a real ZIP LFH (PK\x03\x04 or PK00PK\x03\x04)
    bool anchor_has_lfh = false;
    bool anchor_has_pk00 = false;
    if (strict_anchor_guard && payload_offset + 8ULL <= z.total_virtual_size) {
        uint8_t ahdr[8]{};
        if (vh.read_virtual(z.disks, payload_offset, ahdr, 8)) {
            if (std::memcmp(ahdr, "\x50\x4B\x03\x04", 4) == 0) {
                anchor_has_lfh = true;
            } else if (std::memcmp(ahdr, "PK00\x50\x4B\x03\x04", 8) == 0) {
                anchor_has_lfh = true;
                anchor_has_pk00 = true;
            }
        }
    }

    int64_t orig_shift = z.base_shift;
    auto verify_shift = [&](int64_t cand_shift) -> bool {
        if (anchor_has_lfh) {
            uint64_t phys_min = 0;
            if (!apply_shift_u64(min_lfh_off, cand_shift, phys_min)) return false;
            bool matches_anchor = (phys_min == payload_offset) ||
                                  (anchor_has_pk00 && phys_min == payload_offset + 4ULL);
            if (!matches_anchor) return false;
        }
        z.base_shift = cand_shift;
        uint64_t dv = 0;
        if (!locate_entry_data_voff(z, vh, z.entries[first_idx], dv)) return false;
        if (last_idx != first_idx && !locate_entry_data_voff(z, vh, z.entries[last_idx], dv)) return false;
        return true;
    };

    int64_t cands[6]{};
    size_t nc = 0;
    auto push_cand = [&](int64_t s) {
        for (size_t k = 0; k < nc; ++k) {
            if (cands[k] == s) return;
        }
        if (nc < 6) cands[nc++] = s;
    };
    push_cand(orig_shift);
    if (payload_offset <= static_cast<uint64_t>(INT64_MAX)) {
        push_cand(static_cast<int64_t>(payload_offset));
    }
    push_cand(0);
    int64_t anchor_delta = 0;
    if (diff_u64_to_i64(payload_offset, min_lfh_off, anchor_delta)) {
        push_cand(anchor_delta);
    }
    if (anchor_has_pk00 && diff_u64_to_i64(payload_offset + 4ULL, min_lfh_off, anchor_delta)) {
        push_cand(anchor_delta);
    }

    for (size_t k = 0; k < nc; ++k) {
        if (verify_shift(cands[k])) return true;
    }

    z.base_shift = orig_shift;
    return false;
}

bool try_parse_from_eocd(
    const NativeRequest& req, const ZipVolumeHandles& vh, ParsedZip& out,
    uint64_t eocd_abs, const uint8_t eocd[22], bool strict_lfh_verify, std::wstring& diag
) {
    uint32_t eocd_disk = rd16(eocd + 4);
    uint32_t cd_disk = rd16(eocd + 6);
    uint64_t cd_entries = rd16(eocd + 10);
    uint64_t cd_size = rd32(eocd + 12);
    uint64_t cd_offset = rd32(eocd + 16);
    uint64_t anchor_abs = eocd_abs;
    uint32_t z64_total_disks = 0;

    bool must_have_z64 = (cd_size == 0xFFFFFFFFULL || cd_offset == 0xFFFFFFFFULL ||
                          (out.disks.size() > 1 && (eocd_disk == 0xFFFFU || cd_disk == 0xFFFFU)));

    // Always inspect ZIP64 EOCD Locator if present immediately before EOCD (even when 32-bit fields didn't saturate!)
    bool z64_found = false;
    if (eocd_abs >= 20ULL) {
        uint8_t loc[20]{};
        if (vh.read_virtual(out.disks, eocd_abs - 20ULL, loc, 20) &&
            std::memcmp(loc, "\x50\x4B\x06\x07", 4) == 0) {
            uint32_t z64_disk = rd32(loc + 4);
            uint64_t z64_rel = rd64(loc + 8);
            z64_total_disks = rd32(loc + 16);
            uint8_t z64[56]{};
            bool z64_ok = false;
            uint64_t z64_voff = 0;
            uint64_t loc_abs = eocd_abs - 20ULL;

            auto try_z64_at = [&](uint64_t cand) -> bool {
                uint64_t zend = 0;
                if (!checked_add_u64(cand, 56ULL, zend) || zend > loc_abs) return false;
                if (vh.read_virtual(out.disks, cand, z64, 56) &&
                    std::memcmp(z64, "\x50\x4B\x06\x06", 4) == 0 &&
                    rd64(z64 + 4) >= 44ULL) {
                    z64_voff = cand;
                    return true;
                }
                return false;
            };

            if (out.disks.size() == 1 && req.payload_offset > 0) {
                uint64_t shifted = 0;
                if (checked_add_u64(req.payload_offset, z64_rel, shifted)) {
                    z64_ok = try_z64_at(shifted);
                }
            }
            if (!z64_ok && z64_disk < out.disks.size()) {
                uint64_t max_lim = (z64_disk == 0 && z64_total_disks <= 1 && out.disks.size() > 1)
                    ? out.total_virtual_size
                    : out.disks[z64_disk].size;
                uint64_t d_end = 0;
                if (checked_add_u64(z64_rel, 56ULL, d_end) && d_end <= max_lim) {
                    z64_ok = try_z64_at(out.disks[z64_disk].base_virtual + z64_rel);
                }
            }
            if (!z64_ok && loc_abs >= 56ULL) {
                z64_ok = try_z64_at(loc_abs - 56ULL);
            }
            // Fallback: scan up to 4 KiB backwards before Locator for variable-length ZIP64 EOCD (extensible data sector)
            if (!z64_ok && loc_abs >= 56ULL) {
                uint64_t scan_len = std::min<uint64_t>(loc_abs, 4096ULL);
                uint64_t scan_start = loc_abs - scan_len;
                std::vector<uint8_t> zbuf(static_cast<size_t>(scan_len));
                if (vh.read_virtual(out.disks, scan_start, zbuf.data(), zbuf.size())) {
                    for (size_t i = zbuf.size() - 56; ; --i) {
                        if (zbuf[i] == 0x50 && zbuf[i + 1] == 0x4B && zbuf[i + 2] == 0x06 && zbuf[i + 3] == 0x06) {
                            uint64_t rec_sz = rd64(zbuf.data() + i + 4);
                            uint64_t expected_end = 0;
                            if (rec_sz >= 44ULL && checked_add_u64(scan_start + i + 12ULL, rec_sz, expected_end) &&
                                expected_end == loc_abs) {
                                std::memcpy(z64, zbuf.data() + i, 56);
                                z64_voff = scan_start + i;
                                z64_ok = true;
                                break;
                            }
                        }
                        if (i == 0) break;
                    }
                }
            }

            if (z64_ok) {
                eocd_disk = rd32(z64 + 16);
                cd_disk = rd32(z64 + 20);
                cd_entries = rd64(z64 + 32);
                cd_size = rd64(z64 + 40);
                cd_offset = rd64(z64 + 48);
                anchor_abs = z64_voff;
                z64_found = true;
            } else if (must_have_z64) {
                diag = L"ZIP64 EOCD record not found";
                return false;
            }
        }
    }
    if (!z64_found && must_have_z64) {
        diag = L"Missing required ZIP64 EOCD Locator";
        return false;
    }

    // For multi-volume archives, verify PKWARE split count vs raw byte-split; for single-file archives,
    // allow obfuscated/merged non-zero eocd_disk as long as CD & LFH resolve inside the file.
    if (out.disks.size() > 1) {
        if (eocd_disk > 0) {
            if (eocd_disk + 1ULL != out.disks.size()) {
                diag = L"Split ZIP disk count mismatch";
                return false;
            }
            if (z64_total_disks != 0 && z64_total_disks != out.disks.size()) {
                diag = L"Split ZIP64 disk count mismatch";
                return false;
            }
        } else if (z64_total_disks > 1 && z64_total_disks != out.disks.size()) {
            diag = L"ZIP64 total disk mismatch";
            return false;
        }
    }

    if (cd_size == 0) {
        if (strict_lfh_verify) return false;
        if (cd_entries == 0) {
            out.entries.clear();
            out.has_encrypted = false;
            return true;
        }
        diag = L"Zero-size ZIP central directory with non-zero entries";
        return false;
    }

    constexpr uint64_t MAX_CD_BYTES = 256ULL * 1024 * 1024;
    constexpr uint64_t MAX_ZIP_ENTRIES = 2000000ULL;
    if (cd_size > MAX_CD_BYTES || cd_entries > MAX_ZIP_ENTRIES) {
        diag = L"ZIP central directory size or entry count exceeds safety limit";
        return false;
    }

    bool exact_count_known = (cd_entries > 0 && (cd_entries < 65535ULL || z64_found));

    if (out.disks.size() == 1) {
        if (cd_size > anchor_abs) {
            diag = L"ZIP central directory size exceeds bytes before EOCD";
            return false;
        }
        struct CdCand {
            uint64_t voff = 0;
            uint64_t len = 0;
            int64_t shift = 0;
            bool exact_len = true;
        };
        std::vector<CdCand> cands;
        auto push_cd = [&](uint64_t voff, uint64_t len, int64_t shift, bool exact_len) {
            if (len == 0 || len > MAX_CD_BYTES) return;
            uint64_t endp = 0;
            if (!checked_add_u64(voff, len, endp) || endp > anchor_abs) return;
            for (const auto& c : cands) {
                if (c.voff == voff && c.len == len) return;
            }
            uint8_t sig[4]{};
            if (vh.read_virtual(out.disks, voff, sig, 4) && std::memcmp(sig, "\x50\x4B\x01\x02", 4) == 0) {
                cands.push_back({voff, len, shift, exact_len});
            }
        };

        auto shift_for = [&](uint64_t voff) -> int64_t {
            int64_t d = 0;
            if (diff_u64_to_i64(voff, cd_offset, d)) return d;
            return (req.payload_offset <= static_cast<uint64_t>(INT64_MAX)) ? static_cast<int64_t>(req.payload_offset) : 0;
        };

        // 1. Exact Archive Digital Signature (PK\x05\x05 + 2B len + data) immediately before anchor_abs
        if (anchor_abs >= 6ULL) {
            uint64_t sig_win = std::min<uint64_t>(anchor_abs, 4096ULL);
            uint64_t sig_start = anchor_abs - sig_win;
            std::vector<uint8_t> sbuf(static_cast<size_t>(sig_win));
            if (vh.read_virtual(out.disks, sig_start, sbuf.data(), sbuf.size())) {
                for (size_t i = sbuf.size() - 6; ; --i) {
                    if (sbuf[i] == 0x50 && sbuf[i + 1] == 0x4B && sbuf[i + 2] == 0x05 && sbuf[i + 3] == 0x05) {
                        uint16_t dsig_len = rd16(sbuf.data() + i + 4);
                        if (sig_start + i + 6ULL + dsig_len == anchor_abs) {
                            uint64_t cd_end = sig_start + i;
                            if (cd_size <= cd_end) {
                                uint64_t cv = cd_end - cd_size;
                                push_cd(cv, cd_size, shift_for(cv), true);
                            }
                            break;
                        }
                    }
                    if (i == 0) break;
                }
            }
        }

        // 2. Standard shifted_cd (payload_offset + cd_offset), allowing small <=4 KiB cd_size overshoot
        if (req.payload_offset > 0) {
            uint64_t shifted_cd = 0;
            if (checked_add_u64(req.payload_offset, cd_offset, shifted_cd) && shifted_cd < anchor_abs) {
                uint64_t avail = anchor_abs - shifted_cd;
                int64_t pshift = (req.payload_offset <= static_cast<uint64_t>(INT64_MAX))
                    ? static_cast<int64_t>(req.payload_offset) : 0;
                if (cd_size <= avail) {
                    push_cd(shifted_cd, cd_size, pshift, true);
                } else if (cd_size - avail <= 4096ULL) {
                    push_cd(shifted_cd, avail, pshift, false);
                }
            }
        }

        // 3. Direct cd_offset (0 shift), allowing small <=4 KiB cd_size overshoot
        if (cd_offset < anchor_abs) {
            uint64_t avail = anchor_abs - cd_offset;
            if (cd_size <= avail) {
                push_cd(cd_offset, cd_size, 0, true);
            } else if (cd_size - avail <= 4096ULL) {
                push_cd(cd_offset, avail, 0, false);
            }
        }

        // 4. Exact anchor_abs - cd_size (handles arbitrary cover size / negative shift!)
        {
            uint64_t cv = anchor_abs - cd_size;
            push_cd(cv, cd_size, shift_for(cv), true);
        }

        // 5. 4 KiB backward scan before anchor_abs - cd_size: collect ALL PK\x01\x02 from earliest forward
        // so we never stop at Entry 1 and silently drop Entry 0!
        {
            uint64_t expected_start = anchor_abs - cd_size;
            uint64_t back_win = std::min<uint64_t>(expected_start, 4096ULL);
            if (back_win > 0) {
                uint64_t scan_start = expected_start - back_win;
                std::vector<uint8_t> probe_buf(static_cast<size_t>(back_win + 4ULL));
                if (vh.read_virtual(out.disks, scan_start, probe_buf.data(), probe_buf.size())) {
                    for (size_t i = 0; i < static_cast<size_t>(back_win); ++i) {
                        if (probe_buf[i] == 0x50 && probe_buf[i + 1] == 0x4B &&
                            probe_buf[i + 2] == 0x01 && probe_buf[i + 3] == 0x02) {
                            uint64_t cv = scan_start + i;
                            push_cd(cv, cd_size, shift_for(cv), true);
                            if (cands.size() >= 32) break;
                        }
                    }
                }
            }
        }

        if (cands.empty()) {
            diag = L"ZIP Central Directory PK\\x01\\x02 not found (cd_off=" + std::to_wstring(cd_offset) +
                   L", cd_sz=" + std::to_wstring(cd_size) + L", anchor=" + std::to_wstring(anchor_abs) + L")";
            return false;
        }

        // Try every deduplicated candidate with full CD parse + entry count verification + LFH calibration
        bool saw_uncalibrated_direct = false;
        ParsedZip uncalibrated_fallback;
        for (const auto& c : cands) {
            std::vector<uint8_t> cd(static_cast<size_t>(c.len));
            if (!vh.read_virtual(out.disks, c.voff, cd.data(), cd.size())) continue;

            std::vector<ZipEntry> parsed_entries;
            bool has_enc = false;
            if (!parse_cd_entries_buffer(cd.data(), cd.size(), exact_count_known ? cd_entries : 0ULL,
                                         out.disks.size(), parsed_entries, has_enc)) {
                continue;
            }
            if (exact_count_known && parsed_entries.size() != cd_entries) continue;
            if (strict_lfh_verify && parsed_entries.empty()) continue;

            out.base_shift = c.shift;
            out.entries = std::move(parsed_entries);
            out.has_encrypted = has_enc;

            if (out.entries.empty()) return true;
            if (calibrate_single_disk_shift(out, vh, req.payload_offset, strict_lfh_verify)) {
                return true;
            }
            if (c.exact_len && !strict_lfh_verify && eocd_disk == 0 && req.payload_offset == 0 && !saw_uncalibrated_direct) {
                bool any_named = false;
                for (const auto& e : out.entries) {
                    if (!e.name.empty()) { any_named = true; break; }
                }
                if (any_named) {
                    uncalibrated_fallback.base_shift = out.base_shift;
                    uncalibrated_fallback.entries = std::move(out.entries);
                    uncalibrated_fallback.has_encrypted = out.has_encrypted;
                    saw_uncalibrated_direct = true;
                } else {
                    out.entries.clear();
                }
            } else {
                out.entries.clear();
            }
        }

        // Preserve non-fallback ArchiveError reporting for corrupt direct standard ZIPs (payload_offset == 0)
        if (saw_uncalibrated_direct) {
            out.base_shift = uncalibrated_fallback.base_shift;
            out.entries = std::move(uncalibrated_fallback.entries);
            out.has_encrypted = uncalibrated_fallback.has_encrypted;
            return true;
        }

        diag = L"ZIP Central Directory candidate verification/calibration failed";
        out.entries.clear();
        return false;
    }

    // Multi-volume ZIP branch
    if (cd_disk >= out.disks.size()) {
        diag = L"ZIP Central Directory disk index out of range";
        return false;
    }
    uint64_t cd_voff = 0;
    uint64_t cd_end = 0;
    if (!checked_add_u64(out.disks[cd_disk].base_virtual, cd_offset, cd_voff) ||
        !checked_add_u64(cd_voff, cd_size, cd_end) ||
        cd_end > out.total_virtual_size) {
        diag = L"Split ZIP Central Directory range out of bounds";
        return false;
    }
    uint8_t sig[4]{};
    if (!vh.read_virtual(out.disks, cd_voff, sig, 4) ||
        std::memcmp(sig, "\x50\x4B\x01\x02", 4) != 0) {
        diag = L"Split ZIP Central Directory signature mismatch";
        return false;
    }

    std::vector<uint8_t> cd(static_cast<size_t>(cd_size));
    if (!vh.read_virtual(out.disks, cd_voff, cd.data(), cd.size())) {
        diag = L"Failed to read ZIP Central Directory bytes";
        return false;
    }

    std::vector<ZipEntry> parsed_entries;
    bool has_enc = false;
    if (!parse_cd_entries_buffer(cd.data(), cd.size(), exact_count_known ? cd_entries : 0ULL,
                                 out.disks.size(), parsed_entries, has_enc)) {
        diag = L"Corrupt ZIP Central Directory entry structure";
        return false;
    }
    if (exact_count_known && parsed_entries.size() != cd_entries) {
        diag = L"Split ZIP Central Directory entry count mismatch";
        return false;
    }

    out.base_shift = 0;
    out.entries = std::move(parsed_entries);
    out.has_encrypted = has_enc;

    if (strict_lfh_verify) {
        if (out.entries.empty()) return false;
        size_t probe_idx = 0;
        for (size_t i = 0; i < out.entries.size(); ++i) {
            if (!out.entries[i].is_dir && !out.entries[i].is_special) {
                probe_idx = i;
                break;
            }
        }
        uint64_t dv = 0;
        if (!locate_entry_data_voff(out, vh, out.entries[probe_idx], dv)) {
            diag = L"Split ZIP entry LFH verification failed";
            out.entries.clear();
            return false;
        }
    }

    return true;
}

// Pass 3 recovery for single-disk ZIP embedded before huge trailing data (>16 MiB MP4 moov!):
// walks LFH chain from payload_offset straight to PK\x01\x02 Central Directory.
// Never accepts LFH-only partial chains without a complete Central Directory (prevents silent truncation!).
bool parse_zip_via_lfh_walk(
    const NativeRequest& req, const ZipVolumeHandles& vh, ParsedZip& out, std::wstring& diag
) {
    if (out.disks.size() != 1) return false;
    uint64_t start_off = req.payload_offset;
    uint64_t total_sz = out.total_virtual_size;
    if (start_off >= total_sz || total_sz - start_off < 30ULL) return false;

    uint8_t sig8[8]{};
    if (total_sz - start_off >= 8ULL && vh.read_virtual(out.disks, start_off, sig8, 8) &&
        std::memcmp(sig8, "PK00\x50\x4B\x03\x04", 8) == 0) {
        start_off += 4ULL;
    } else if (!vh.read_virtual(out.disks, start_off, sig8, 4) ||
               std::memcmp(sig8, "\x50\x4B\x03\x04", 4) != 0) {
        return false;
    }

    constexpr size_t MAX_WALK_ENTRIES = 200000;
    uint64_t pos = start_off;
    size_t walked_lfh_count = 0;
    bool reached_cd = false;

    for (size_t step = 0; step < MAX_WALK_ENTRIES && pos + 4ULL <= total_sz; ++step) {
        uint8_t peek[4]{};
        if (!vh.read_virtual(out.disks, pos, peek, 4)) break;
        if (std::memcmp(peek, "\x50\x4B\x01\x02", 4) == 0) {
            reached_cd = true;
            break;
        }
        if (std::memcmp(peek, "\x50\x4B\x03\x04", 4) != 0) {
            break;
        }
        if (total_sz - pos < 30ULL) break;
        uint8_t lfh[30]{};
        if (!vh.read_virtual(out.disks, pos, lfh, 30)) break;

        uint16_t flags = rd16(lfh + 6);
        uint32_t lfh_crc = rd32(lfh + 14);
        uint64_t comp_size = rd32(lfh + 18);
        uint64_t uncomp_size = rd32(lfh + 22);
        uint16_t fn_len = rd16(lfh + 26);
        uint16_t ex_len = rd16(lfh + 28);

        uint64_t var_len = static_cast<uint64_t>(fn_len) + static_cast<uint64_t>(ex_len);
        uint64_t data_pos = 0;
        if (!checked_add_u64(pos + 30ULL, var_len, data_pos) || data_pos > total_sz) break;

        bool need_z64_uncomp = (uncomp_size == 0xFFFFFFFFULL);
        bool need_z64_comp = (comp_size == 0xFFFFFFFFULL);
        bool got_z64_uncomp = !need_z64_uncomp;
        bool got_z64_comp = !need_z64_comp;

        if (ex_len > 0 && (need_z64_uncomp || need_z64_comp)) {
            std::vector<uint8_t> ex_buf(ex_len);
            if (!vh.read_virtual(out.disks, pos + 30ULL + fn_len, ex_buf.data(), ex_buf.size())) break;
            size_t ep = 0;
            while (ep + 4 <= ex_len) {
                uint16_t eid = rd16(ex_buf.data() + ep);
                uint16_t esz = rd16(ex_buf.data() + ep + 2);
                if (esz > ex_len - (ep + 4)) break;
                const uint8_t* ed = ex_buf.data() + ep + 4;
                if (eid == 0x0001U) {
                    // APPNOTE 4.5.3: LFH ZIP64 extra field contains BOTH 8B uncomp (0) and 8B comp (8) when >= 16 bytes
                    if (esz >= 16) {
                        if (need_z64_uncomp) { uncomp_size = rd64(ed); got_z64_uncomp = true; }
                        if (need_z64_comp) { comp_size = rd64(ed + 8); got_z64_comp = true; }
                    } else {
                        size_t zp = 0;
                        if (need_z64_uncomp && zp + 8 <= esz) { uncomp_size = rd64(ed + zp); zp += 8; got_z64_uncomp = true; }
                        if (need_z64_comp && zp + 8 <= esz) { comp_size = rd64(ed + zp); zp += 8; got_z64_comp = true; }
                    }
                    break;
                }
                ep += 4 + esz;
            }
        }
        if (!got_z64_uncomp || !got_z64_comp) return false;

        // Cannot safely jump past an unknown-size streaming data-descriptor entry without CD
        if ((flags & 0x0008U) != 0 && comp_size == 0 && uncomp_size == 0) {
            return false;
        }
        uint64_t next_pos = 0;
        if (!checked_add_u64(data_pos, comp_size, next_pos) || next_pos > total_sz) break;

        // Skip optional Data Descriptor (both signatured PK\x07\x08 and headerless 12B/20B)
        if ((flags & 0x0008U) != 0) {
            bool is_z64_dd = (need_z64_comp || need_z64_uncomp);
            uint64_t dd_sig_sz = is_z64_dd ? 24ULL : 16ULL;
            uint64_t dd_nosig_sz = is_z64_dd ? 20ULL : 12ULL;
            uint8_t dd[28]{};
            if (total_sz - next_pos >= dd_sig_sz && vh.read_virtual(out.disks, next_pos, dd, 4) &&
                std::memcmp(dd, "\x50\x4B\x07\x08", 4) == 0) {
                next_pos += dd_sig_sz;
            } else if (total_sz - next_pos >= dd_nosig_sz + 4ULL &&
                       vh.read_virtual(out.disks, next_pos, dd, static_cast<size_t>(dd_nosig_sz + 4ULL))) {
                const uint8_t* after = dd + dd_nosig_sz;
                bool next_is_pk = (std::memcmp(after, "\x50\x4B\x03\x04", 4) == 0 ||
                                   std::memcmp(after, "\x50\x4B\x01\x02", 4) == 0);
                uint32_t dd_crc = rd32(dd);
                uint64_t dd_comp = is_z64_dd ? rd64(dd + 4) : rd32(dd + 4);
                if (next_is_pk && dd_comp == comp_size && (lfh_crc == 0 || dd_crc == lfh_crc)) {
                    next_pos += dd_nosig_sz;
                }
            }
        }

        ++walked_lfh_count;
        pos = next_pos;
    }

    if (!reached_cd || walked_lfh_count == 0) {
        diag = L"ZIP LFH walk could not locate complete Central Directory";
        return false;
    }

    // Buffered sequential CD read (256 KiB chunks); strictly reject truncated CD or oversized CD
    constexpr uint64_t MAX_CD_READ = 64ULL * 1024 * 1024;
    constexpr size_t IO_CHUNK = 262144;
    uint64_t cd_pos = pos;
    std::vector<uint8_t> cd_raw;
    std::vector<uint8_t> io_buf;
    uint64_t io_base = 0;
    size_t io_len = 0;

    auto ensure_cd_bytes = [&](uint64_t off, size_t need) -> const uint8_t* {
        if (off > total_sz || need > total_sz - off) return nullptr;
        if (off >= io_base && (off - io_base) + need <= io_len) {
            return io_buf.data() + static_cast<size_t>(off - io_base);
        }
        size_t fetch = static_cast<size_t>(std::min<uint64_t>(std::max<size_t>(IO_CHUNK, need), total_sz - off));
        io_buf.resize(fetch);
        if (!vh.read_virtual(out.disks, off, io_buf.data(), fetch)) {
            io_len = 0;
            return nullptr;
        }
        io_base = off;
        io_len = fetch;
        return io_buf.data();
    };

    bool hit_cd_end = false;
    while (cd_pos + 4ULL <= total_sz) {
        const uint8_t* p4 = ensure_cd_bytes(cd_pos, 4);
        if (!p4) return false;
        if (std::memcmp(p4, "\x50\x4B\x01\x02", 4) != 0) {
            // Require a genuine ZIP post-CD marker (EOCD / Digital Sig / ZIP64 EOCD / Locator)
            if (std::memcmp(p4, "\x50\x4B\x05\x06", 4) == 0 ||
                std::memcmp(p4, "\x50\x4B\x05\x05", 4) == 0 ||
                std::memcmp(p4, "\x50\x4B\x06\x06", 4) == 0 ||
                std::memcmp(p4, "\x50\x4B\x06\x07", 4) == 0) {
                hit_cd_end = true;
            }
            break;
        }
        const uint8_t* hdr = ensure_cd_bytes(cd_pos, 46);
        if (!hdr) return false;
        uint16_t fn_len = rd16(hdr + 28);
        uint16_t ex_len = rd16(hdr + 30);
        uint16_t cm_len = rd16(hdr + 32);
        size_t total_entry = 46ULL + fn_len + ex_len + cm_len;
        if (total_entry > total_sz - cd_pos || cd_raw.size() + total_entry > MAX_CD_READ) {
            diag = L"ZIP Central Directory truncated or exceeds limit during LFH walk";
            return false;
        }
        const uint8_t* full = ensure_cd_bytes(cd_pos, total_entry);
        if (!full) return false;
        size_t old_sz = cd_raw.size();
        cd_raw.resize(old_sz + total_entry);
        std::memcpy(cd_raw.data() + old_sz, full, total_entry);
        cd_pos += total_entry;
    }

    if (!hit_cd_end || cd_raw.empty()) {
        diag = L"ZIP Central Directory truncated before EOCD marker";
        return false;
    }

    std::vector<ZipEntry> parsed_cd;
    bool has_enc = false;
    if (!parse_cd_entries_buffer(cd_raw.data(), cd_raw.size(), 0, out.disks.size(), parsed_cd, has_enc) ||
        parsed_cd.size() < walked_lfh_count) {
        diag = L"ZIP Central Directory entry count mismatch after LFH walk";
        return false;
    }

    out.base_shift = (start_off <= static_cast<uint64_t>(INT64_MAX)) ? static_cast<int64_t>(start_off) : 0;
    out.entries = std::move(parsed_cd);
    out.has_encrypted = has_enc;
    if (!calibrate_single_disk_shift(out, vh, req.payload_offset, /*strict_anchor_guard=*/true)) {
        out.entries.clear();
        diag = L"ZIP LFH walk shift calibration failed";
        return false;
    }
    return true;
}

bool parse_zip_archive(const NativeRequest& req, ParsedZip& out, std::wstring* out_diag = nullptr) {
    out = {};
    std::wstring diag;
    std::vector<std::wstring> paths;
    if (!req.volume_paths.empty()) {
        paths = req.volume_paths;
    } else {
        paths.push_back(req.primary_path);
    }

    uint64_t running_base = 0;
    for (const auto& p : paths) {
        WIN32_FILE_ATTRIBUTE_DATA fad{};
        if (!GetFileAttributesExW(to_long_path(p).c_str(), GetFileExInfoStandard, &fad) ||
            (fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            if (out_diag) *out_diag = L"Cannot stat ZIP volume";
            return false;
        }
        uint64_t sz = (static_cast<uint64_t>(fad.nFileSizeHigh) << 32) | fad.nFileSizeLow;
        uint64_t next_base = 0;
        if (!checked_add_u64(running_base, sz, next_base)) {
            if (out_diag) *out_diag = L"ZIP total volume size overflow";
            return false;
        }
        out.disks.push_back({p, sz, running_base});
        running_base = next_base;
    }
    out.total_virtual_size = running_base;
    if (out.disks.empty() || out.disks.back().size < 22) {
        if (out_diag) *out_diag = L"ZIP archive too small (<22 bytes)";
        return false;
    }

    ZipVolumeHandles vh;
    if (!vh.open_all(out.disks)) {
        if (out_diag) *out_diag = L"Failed to open ZIP volume";
        return false;
    }

    const ZipDisk& last_disk = out.disks.back();

    // Pass 1: Standard EOCD exact-EOF match in last 65,557 bytes (fast path for 99% of standard ZIPs)
    {
        uint64_t tlen = std::min<uint64_t>(last_disk.size, 65557ULL);
        uint64_t toff = last_disk.size - tlen;
        std::vector<uint8_t> tail(static_cast<size_t>(tlen));
        DWORD tgot = 0;
        if (read_handle_at(vh.handles.back(), toff, tail.data(), static_cast<DWORD>(tlen), tgot) && tgot >= 22) {
            for (size_t i = tgot - 22; ; --i) {
                if (tail[i] == 0x50 && tail[i + 1] == 0x4B && tail[i + 2] == 0x05 && tail[i + 3] == 0x06) {
                    uint16_t clen = rd16(tail.data() + i + 20);
                    if (i + 22 + clen == tgot) {
                        uint64_t eocd_abs = last_disk.base_virtual + toff + static_cast<uint64_t>(i);
                        if (try_parse_from_eocd(req, vh, out, eocd_abs, tail.data() + i, /*strict_lfh_verify=*/false, diag)) {
                            return true;
                        }
                    }
                }
                if (i == 0) break;
            }
        }
    }

    // Pass 2: Tolerant backward sliding-window scan up to 16 MiB (only 1 MiB RAM; handles trailing
    // anti-censor bytes, padding, wrong comment len, or huge MP4 moov atom placed AFTER the ZIP!).
    // Every candidate EOCD is strictly verified against real Central Directory + LFH.
    {
        uint64_t floor_off = (out.disks.size() == 1 && req.payload_offset < last_disk.size) ? req.payload_offset : 0ULL;
        uint64_t avail = last_disk.size - floor_off;
        uint64_t max_scan = std::min<uint64_t>(avail, 16ULL * 1024 * 1024);
        uint64_t scan_floor = last_disk.size - max_scan;
        constexpr uint64_t CHUNK_SZ = 1024ULL * 1024ULL;
        constexpr uint64_t OVERLAP = 21ULL;
        std::vector<uint8_t> chunk_buf;
        int attempts = 0;
        uint64_t win_end = last_disk.size;

        while (win_end > scan_floor && attempts < 24) {
            uint64_t win_start = (win_end - scan_floor > CHUNK_SZ) ? (win_end - CHUNK_SZ) : scan_floor;
            uint64_t read_end = std::min<uint64_t>(last_disk.size, win_end + OVERLAP);
            size_t rlen = static_cast<size_t>(read_end - win_start);
            if (rlen < 22) break;
            chunk_buf.resize(rlen);
            DWORD tgot = 0;
            if (!read_handle_at(vh.handles.back(), win_start, chunk_buf.data(), static_cast<DWORD>(rlen), tgot) || tgot < 22) {
                break;
            }
            for (size_t i = tgot - 22; ; --i) {
                if (chunk_buf[i] == 0x50 && chunk_buf[i + 1] == 0x4B &&
                    chunk_buf[i + 2] == 0x05 && chunk_buf[i + 3] == 0x06) {
                    uint64_t eocd_abs = last_disk.base_virtual + win_start + static_cast<uint64_t>(i);
                    if (try_parse_from_eocd(req, vh, out, eocd_abs, chunk_buf.data() + i, /*strict_lfh_verify=*/true, diag)) {
                        return true;
                    }
                    if (++attempts >= 24) break;
                }
                if (i == 0) break;
            }
            if (win_start == scan_floor) break;
            win_end = win_start;
        }
    }

    // Pass 3: Single-file LFH chain walk from payload_offset -> straight to PK\x01\x02 CD
    // (handles >4 MiB trailing MP4 moov / appended media after ZIP, or truncated/missing EOCD!)
    if (parse_zip_via_lfh_walk(req, vh, out, diag)) {
        return true;
    }

    if (out_diag) {
        *out_diag = diag.empty() ? L"EOCD signature not found in ZIP tail" : diag;
    }
    return false;
}

struct ZipCryptoState {
    uint32_t k0 = 0x12345678U;
    uint32_t k1 = 0x23456789U;
    uint32_t k2 = 0x34567890U;

    void update(uint8_t c, const uint32_t* tbl) {
        k0 = tbl[(k0 ^ c) & 0xFFU] ^ (k0 >> 8);
        k1 = (k1 + (k0 & 0xFFU)) * 134775813U + 1U;
        k2 = tbl[(k2 ^ (k1 >> 24)) & 0xFFU] ^ (k2 >> 8);
    }

    void init_password(std::string_view pwd, const uint32_t* tbl) {
        k0 = 0x12345678U;
        k1 = 0x23456789U;
        k2 = 0x34567890U;
        for (char c : pwd) update(static_cast<uint8_t>(c), tbl);
    }

    uint8_t decrypt_byte(uint8_t b, const uint32_t* tbl) {
        uint16_t t = static_cast<uint16_t>(k2 | 2U);
        uint8_t k = static_cast<uint8_t>((t * (t ^ 1U)) >> 8);
        uint8_t p = b ^ k;
        update(p, tbl);
        return p;
    }
};

#pragma warning(push)
#pragma warning(disable : 4324)
struct WzAesKey {
    alignas(16) UInt32 iv_aes[AES_NUM_IVMRK_WORDS]{};
    alignas(16) uint8_t keystream_buf[16]{};
    NCrypto::NSha1::CHmac hmac;
    unsigned key_len = 0;
    unsigned salt_len = 0;
    uint8_t pvv[2]{};
    size_t ks_pos = 16;

    bool init(uint8_t strength, std::string_view pwd, const uint8_t* salt, const uint8_t* pvv_arc) {
        if (strength == 1) { key_len = 16; salt_len = 8; }
        else if (strength == 2) { key_len = 24; salt_len = 12; }
        else if (strength == 3) { key_len = 32; salt_len = 16; }
        else return false;

        uint8_t dk[2 * 32 + 4]{};
        size_t dk_len = 2 * key_len + 2;
        NCrypto::NSha1::Pbkdf2Hmac(
            reinterpret_cast<const Byte*>(pwd.data()), pwd.size(),
            salt, salt_len, 1000, dk, dk_len
        );
        pvv[0] = dk[2 * key_len];
        pvv[1] = dk[2 * key_len + 1];
        if (pvv[0] != pvv_arc[0] || pvv[1] != pvv_arc[1]) return false;

        std::memset(iv_aes, 0, sizeof(iv_aes));
        Aes_SetKey_Enc(iv_aes + 4, dk, key_len);
        hmac.SetKey(dk + key_len, key_len);
        ks_pos = 16;
        return true;
    }

    void decrypt_only(uint8_t* data, size_t len) {
        if (len == 0) return;
        size_t i = 0;
        while (i < len && ks_pos < 16) {
            data[i++] ^= keystream_buf[ks_pos++];
        }
        size_t rem = len - i;
        if (rem >= 16) {
            size_t blocks = rem >> 4;
            if ((reinterpret_cast<uintptr_t>(data + i) & 15U) == 0) {
                g_AesCtr_Code(iv_aes, data + i, blocks);
                i += blocks << 4;
            } else {
                // g_AesCtr_Code requires 16-byte aligned data buffer (SSE2/AES-NI movdqa)
                alignas(16) uint8_t aligned_buf[4096];
                while (blocks > 0) {
                    size_t chunk_blocks = std::min<size_t>(blocks, sizeof(aligned_buf) >> 4);
                    size_t chunk_bytes = chunk_blocks << 4;
                    std::memcpy(aligned_buf, data + i, chunk_bytes);
                    g_AesCtr_Code(iv_aes, aligned_buf, chunk_blocks);
                    std::memcpy(data + i, aligned_buf, chunk_bytes);
                    i += chunk_bytes;
                    blocks -= chunk_blocks;
                }
            }
        }
        if (i < len) {
            std::memset(keystream_buf, 0, 16);
            g_AesCtr_Code(iv_aes, keystream_buf, 1);
            ks_pos = 0;
            while (i < len) {
                data[i++] ^= keystream_buf[ks_pos++];
            }
        }
    }

    void decrypt_and_auth(uint8_t* data, size_t len) {
        if (len == 0) return;
        hmac.Update(data, len);
        decrypt_only(data, len);
    }

    bool verify_mac(const uint8_t* mac_arc) {
        uint8_t mac[20]{};
        hmac.Final(mac);
        return std::memcmp(mac, mac_arc, 10) == 0;
    }

    // Encrypt-then-MAC pre-verification across full virtual ciphertext range before streaming decode
    NativeStatus preverify_stream_mac(
        const ParsedZip& z, const ZipVolumeHandles& vh, uint64_t start_voff, uint64_t payload_len,
        const uint8_t* mac_arc, const std::atomic<bool>& cancel
    ) {
        std::vector<uint8_t> buf(262144);
        uint64_t done = 0;
        while (done < payload_len) {
            if (cancel.load(std::memory_order_relaxed)) return NativeStatus::Cancelled;
            size_t take = static_cast<size_t>(std::min<uint64_t>(buf.size(), payload_len - done));
            if (!vh.read_virtual(z.disks, start_voff + done, buf.data(), take)) return NativeStatus::IoError;
            hmac.Update(buf.data(), take);
            done += take;
        }
        return verify_mac(mac_arc) ? NativeStatus::Ok : NativeStatus::WrongPassword;
    }
};
#pragma warning(pop)

// Lightweight sequential input/output COM streams for 7-Zip's BZip2 / streaming Deflate decoders
class BufferSeqInStream final : public ISequentialInStream, public CMyUnknownImp {
    Z7_COM_UNKNOWN_IMP_1(ISequentialInStream)
    Z7_IFACE_COM7_IMP(ISequentialInStream)
public:
    BufferSeqInStream(const uint8_t* data, size_t len) : data_(data), len_(len) {}
private:
    const uint8_t* data_ = nullptr;
    size_t len_ = 0;
    size_t pos_ = 0;
};

Z7_COM7F_IMF(BufferSeqInStream::Read(void* data, UInt32 size, UInt32* processedSize)) {
    size_t rem = len_ - pos_;
    size_t take = std::min<size_t>(rem, size);
    if (take > 0) {
        std::memcpy(data, data_ + pos_, take);
        pos_ += take;
    }
    if (processedSize) *processedSize = static_cast<UInt32>(take);
    return S_OK;
}

class FileSinkOutStream final : public ISequentialOutStream, public CMyUnknownImp {
    Z7_COM_UNKNOWN_IMP_1(ISequentialOutStream)
    Z7_IFACE_COM7_IMP(ISequentialOutStream)
public:
    FileSinkOutStream(HANDLE hFile, bool compute_crc, const std::atomic<bool>& cancel)
        : h_(hFile), compute_crc_(compute_crc), cancel_(cancel) {}
    uint32_t crc() const { return crc_; }
    uint64_t written() const { return total_; }
    bool io_error() const { return io_err_; }
private:
    HANDLE h_ = INVALID_HANDLE_VALUE;
    bool compute_crc_ = true;
    const std::atomic<bool>& cancel_;
    uint32_t crc_ = 0;
    uint64_t total_ = 0;
    bool io_err_ = false;
};

Z7_COM7F_IMF(FileSinkOutStream::Write(const void* data, UInt32 size, UInt32* processedSize)) {
    if (cancel_.load(std::memory_order_relaxed)) {
        if (processedSize) *processedSize = 0;
        return E_ABORT;
    }
    if (size > 0) {
        if (compute_crc_) crc_ = libdeflate_crc32(crc_, data, size);
        if (h_ != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            if (!WriteFile(h_, data, size, &wr, nullptr) || wr != size) {
                io_err_ = true;
                if (processedSize) *processedSize = wr;
                return E_FAIL;
            }
        }
        total_ += size;
    }
    if (processedSize) *processedSize = size;
    return S_OK;
}

// Streaming encrypted reader for > 64 MB ZIP entries (avoids huge RAM allocation)
class ZipEntrySeqInStream final : public ISequentialInStream, public CMyUnknownImp {
    Z7_COM_UNKNOWN_IMP_1(ISequentialInStream)
    Z7_IFACE_COM7_IMP(ISequentialInStream)
public:
    ZipEntrySeqInStream(
        const ParsedZip& z, const ZipVolumeHandles& vh, uint64_t start_voff, uint64_t payload_len,
        bool is_zipcrypto, ZipCryptoState zc, bool is_aes, WzAesKey* aes, const std::atomic<bool>& cancel
    ) : z_(z), vh_(vh), start_voff_(start_voff), total_(payload_len),
        is_zc_(is_zipcrypto), zc_(zc), is_aes_(is_aes), aes_(aes), cancel_(cancel) {}
private:
    const ParsedZip& z_;
    const ZipVolumeHandles& vh_;
    uint64_t start_voff_ = 0;
    uint64_t total_ = 0;
    uint64_t pos_ = 0;
    bool is_zc_ = false;
    ZipCryptoState zc_;
    bool is_aes_ = false;
    WzAesKey* aes_ = nullptr;
    const std::atomic<bool>& cancel_;
};

Z7_COM7F_IMF(ZipEntrySeqInStream::Read(void* data, UInt32 size, UInt32* processedSize)) {
    if (cancel_.load(std::memory_order_relaxed)) {
        if (processedSize) *processedSize = 0;
        return E_ABORT;
    }
    uint64_t rem = total_ - pos_;
    size_t take = static_cast<size_t>(std::min<uint64_t>(rem, size));
    if (take == 0) {
        if (processedSize) *processedSize = 0;
        return S_OK;
    }
    uint8_t* dst = static_cast<uint8_t*>(data);
    if (!vh_.read_virtual(z_.disks, start_voff_ + pos_, dst, take)) {
        if (processedSize) *processedSize = 0;
        return E_FAIL;
    }
    if (is_zc_) {
        const uint32_t* tbl = zip_crc_table().data();
        for (size_t i = 0; i < take; ++i) dst[i] = zc_.decrypt_byte(dst[i], tbl);
    } else if (is_aes_ && aes_) {
        // MAC was already pre-verified over the full ciphertext range before decoding began
        aes_->decrypt_only(dst, take);
    }
    pos_ += take;
    if (processedSize) *processedSize = static_cast<UInt32>(take);
    return S_OK;
}

bool write_all_chunks(HANDLE hOut, const uint8_t* ptr, size_t len) {
    size_t pos = 0;
    while (pos < len) {
        DWORD chunk = static_cast<DWORD>(std::min<size_t>(len - pos, 16ULL * 1024 * 1024));
        DWORD wr = 0;
        if (!WriteFile(hOut, ptr + pos, chunk, &wr, nullptr) || wr != chunk) return false;
        pos += wr;
    }
    return true;
}

bool decode_lzma_buffer(
    const uint8_t* comp, size_t comp_len, uint64_t uncomp_size,
    HANDLE hOut, bool compute_crc, uint32_t& out_crc, uint64_t& out_written,
    const std::atomic<bool>& cancel, bool* out_io_err = nullptr
) {
    out_crc = 0;
    out_written = 0;
    if (out_io_err) *out_io_err = false;
    if (comp_len < 4) return false;
    uint16_t prop_sz = rd16(comp + 2);
    if (prop_sz != 5 || comp_len < 9) return false;

    CLzmaDec state;
    LzmaDec_Construct(&state);
    if (LzmaDec_Allocate(&state, comp + 4, prop_sz, &kCappedAlloc) != SZ_OK) return false;
    struct LzmaFreeGuard {
        CLzmaDec* s;
        ~LzmaFreeGuard() { LzmaDec_Free(s, &kCappedAlloc); }
    } guard{&state};
    LzmaDec_Init(&state);

    size_t in_pos = 4 + prop_sz;
    std::vector<uint8_t> out_buf(65536);
    bool ok = true;
    bool finished = false;
    do {
        if (cancel.load(std::memory_order_relaxed)) { ok = false; break; }
        SizeT in_rem = comp_len - in_pos;
        SizeT out_rem = static_cast<SizeT>(std::min<uint64_t>(out_buf.size(), uncomp_size - out_written));
        ELzmaStatus status = LZMA_STATUS_NOT_SPECIFIED;
        SRes res = LzmaDec_DecodeToBuf(
            &state, out_buf.data(), &out_rem, comp + in_pos, &in_rem,
            (out_written + out_rem >= uncomp_size) ? LZMA_FINISH_END : LZMA_FINISH_ANY, &status
        );
        in_pos += in_rem;
        if (out_rem > 0) {
            if (compute_crc) out_crc = libdeflate_crc32(out_crc, out_buf.data(), out_rem);
            if (hOut != INVALID_HANDLE_VALUE && !write_all_chunks(hOut, out_buf.data(), out_rem)) {
                if (out_io_err) *out_io_err = true;
                ok = false;
                break;
            }
            out_written += out_rem;
        }
        if (res != SZ_OK) { ok = false; break; }
        if (status == LZMA_STATUS_FINISHED_WITH_MARK) {
            finished = true;
            break;
        }
        if (out_written == uncomp_size && status == LZMA_STATUS_MAYBE_FINISHED_WITHOUT_MARK) {
            finished = true;
            break;
        }
        if (in_rem == 0 && out_rem == 0) { ok = false; break; }
    } while (out_written < uncomp_size);
    return ok && finished && out_written == uncomp_size;
}

bool decode_zstd_buffer(
    const uint8_t* comp, size_t comp_len, uint64_t uncomp_size,
    HANDLE hOut, bool compute_crc, uint32_t& out_crc, uint64_t& out_written,
    const std::atomic<bool>& cancel, bool* out_io_err = nullptr
) {
    out_crc = 0;
    out_written = 0;
    if (out_io_err) *out_io_err = false;
    CZstdDecHandle dec = ZstdDec_Create(&kCappedAlloc, &kCappedAlloc);
    if (!dec) return false;
    struct ZstdFreeGuard {
        CZstdDecHandle d;
        ~ZstdFreeGuard() { ZstdDec_Destroy(d); }
    } guard{dec};

    ZstdDec_Init(dec);
    CZstdDecState st{};
    ZstdDecState_Clear(&st);
    st.inBuf = comp;
    st.inPos = 0;
    st.inLim = comp_len;
    bool ok = true;
    SRes last_res = SZ_OK;
    while (true) {
        if (cancel.load(std::memory_order_relaxed)) { ok = false; break; }
        last_res = ZstdDec_Decode(dec, &st);
        if (st.needWrite_Size > 0) {
            const uint8_t* ptr = st.win + st.wrPos;
            size_t n = st.needWrite_Size;
            if (compute_crc) out_crc = libdeflate_crc32(out_crc, ptr, n);
            if (hOut != INVALID_HANDLE_VALUE && !write_all_chunks(hOut, ptr, n)) {
                if (out_io_err) *out_io_err = true;
                ok = false;
                break;
            }
            out_written += n;
            st.wrPos += n;
            st.needWrite_Size = 0;
        }
        if (last_res != SZ_OK) { ok = false; break; }
        if (st.status == ZSTD_STATUS_FINISHED_FRAME && st.inPos >= st.inLim) break;
        if (st.status == ZSTD_STATUS_NEEDS_MORE_INPUT && st.inPos >= st.inLim) break;
    }
    if (!ok) return false;
    CZstdDecResInfo rinfo{};
    ZstdDec_GetResInfo(dec, &st, last_res, &rinfo);
    if (rinfo.decode_SRes != SZ_OK || rinfo.is_NonFinishedFrame != 0 || rinfo.extraSize != 0 ||
        ZstdDecInfo_GET_NUM_FRAMES(&st.info) == 0) {
        return false;
    }
    return out_written == uncomp_size;
}

void set_zip_mtime(HANDLE hFile, const ZipEntry& e) {
    if (hFile == INVALID_HANDLE_VALUE) return;
    FILETIME ft{};
    if (e.has_ntfs_mtime && e.ntfs_mtime != 0) {
        ft.dwLowDateTime = static_cast<DWORD>(e.ntfs_mtime & 0xFFFFFFFFULL);
        ft.dwHighDateTime = static_cast<DWORD>(e.ntfs_mtime >> 32);
        SetFileTime(hFile, nullptr, nullptr, &ft);
        return;
    }
    if (e.dos_date != 0 || e.dos_time != 0) {
        FILETIME local_ft{};
        if (DosDateTimeToFileTime(e.dos_date, e.dos_time, &local_ft) &&
            LocalFileTimeToFileTime(&local_ft, &ft)) {
            SetFileTime(hFile, nullptr, nullptr, &ft);
        }
    }
}

constexpr uint64_t FAST_MEM_LIMIT = 64ULL * 1024 * 1024;

bool check_zip_supported(const ParsedZip& z, std::wstring& out_reason) {
    for (const auto& e : z.entries) {
        if (e.is_dir || e.is_special) continue;
        if (e.is_strong_enc) {
            out_reason = L"Unsupported PKWARE strong encryption";
            return false;
        }
        if (e.method != 0 && e.method != 8 && e.method != 12 && e.method != 14 && e.method != 93) {
            out_reason = L"Unsupported ZIP compression method: " + std::to_wstring(e.method);
            return false;
        }
        if ((e.method == 14 || e.method == 93) && e.comp_size > FAST_MEM_LIMIT) {
            out_reason = L"ZIP LZMA/ZSTD entry exceeds in-memory limit";
            return false;
        }
        if (e.is_aes && e.aes_strength != 1 && e.aes_strength != 2 && e.aes_strength != 3) {
            out_reason = L"Unsupported WinZip AES strength";
            return false;
        }
    }
    return true;
}

std::wstring lower_path_key(const std::wstring& p) {
    std::wstring out = p;
    for (wchar_t& ch : out) {
        if (ch == L'/') ch = L'\\';
    }
    if (!out.empty()) {
        CharLowerBuffW(out.data(), static_cast<DWORD>(out.size()));
    }
    return out;
}

NativeStatus extract_or_test_zip_entry(
    const ParsedZip& z,
    const ZipVolumeHandles& vh,
    const ZipEntry& e,
    HANDLE hOut,  // INVALID_HANDLE_VALUE for test-only mode
    std::string_view pwd_bytes,
    libdeflate_decompressor* decomp,
    const std::atomic<bool>& cancel
) {
    if (cancel.load(std::memory_order_relaxed)) return NativeStatus::Cancelled;
    if (e.is_strong_enc || (e.method != 0 && e.method != 8 && e.method != 12 && e.method != 14 && e.method != 93)) {
        return NativeStatus::UnsupportedMethod;
    }
    if (e.is_encrypted && pwd_bytes.empty()) {
        return NativeStatus::NeedPassword;
    }

    uint64_t data_voff = 0;
    if (!locate_entry_data_voff(z, vh, e, data_voff)) {
        return NativeStatus::ArchiveError;
    }

    uint64_t payload_voff = data_voff;
    uint64_t payload_len = e.comp_size;
    bool check_crc = !(e.is_aes && e.aes_ver == 2);

    ZipCryptoState zc;
    WzAesKey aes_key;
    uint8_t aes_mac_arc[10]{};
    bool use_zc = false;
    bool use_aes = false;

    if (e.is_encrypted) {
        if (e.is_aes) {
            unsigned salt_len = (e.aes_strength == 1) ? 8U : ((e.aes_strength == 2) ? 12U : ((e.aes_strength == 3) ? 16U : 0U));
            if (salt_len == 0 || e.comp_size < salt_len + 12ULL) return NativeStatus::ArchiveError;
            uint8_t hdr[18]{};
            if (!vh.read_virtual(z.disks, data_voff, hdr, salt_len + 2)) return NativeStatus::IoError;
            if (!aes_key.init(e.aes_strength, pwd_bytes, hdr, hdr + salt_len)) {
                return NativeStatus::WrongPassword;
            }
            if (!vh.read_virtual(z.disks, data_voff + e.comp_size - 10ULL, aes_mac_arc, 10)) {
                return NativeStatus::IoError;
            }
            payload_voff = data_voff + salt_len + 2ULL;
            payload_len = e.comp_size - salt_len - 12ULL;
            use_aes = true;
        } else {
            if (e.comp_size < 12ULL) return NativeStatus::ArchiveError;
            uint8_t ehdr[12]{};
            if (!vh.read_virtual(z.disks, data_voff, ehdr, 12)) return NativeStatus::IoError;
            const uint32_t* tbl = zip_crc_table().data();
            zc.init_password(pwd_bytes, tbl);
            uint8_t dec_hdr[12]{};
            for (int i = 0; i < 12; ++i) dec_hdr[i] = zc.decrypt_byte(ehdr[i], tbl);
            uint8_t crc_hi = static_cast<uint8_t>((e.crc32 >> 24) & 0xFFU);
            uint8_t time_hi = static_cast<uint8_t>((e.dos_time >> 8) & 0xFFU);
            bool match_hdr = (dec_hdr[11] == crc_hi) || ((e.flags & 0x0008U) != 0 && dec_hdr[11] == time_hi);
            if (!match_hdr) return NativeStatus::WrongPassword;
            payload_voff = data_voff + 12ULL;
            payload_len = e.comp_size - 12ULL;
            use_zc = true;
        }
    }

    // Fast path for Store/Deflate/LZMA/Zstd <= 64 MB (single-pass libdeflate AVX2/SSE2!)
    if (e.method == 0) {
        if (payload_len != e.uncomp_size) {
            return e.is_encrypted ? NativeStatus::WrongPassword : NativeStatus::ArchiveError;
        }
        if (use_aes) {
            NativeStatus mac_st = aes_key.preverify_stream_mac(z, vh, payload_voff, payload_len, aes_mac_arc, cancel);
            if (mac_st != NativeStatus::Ok) return mac_st;
        }
        constexpr uint64_t CHUNK = 262144ULL;
        size_t buf_sz = static_cast<size_t>(std::min<uint64_t>(CHUNK, std::max<uint64_t>(1ULL, payload_len)));
        std::vector<uint8_t> buf(buf_sz);
        uint64_t done = 0;
        uint32_t crc = 0;
        const uint32_t* tbl = zip_crc_table().data();
        while (done < payload_len) {
            if (cancel.load(std::memory_order_relaxed)) return NativeStatus::Cancelled;
            size_t take = static_cast<size_t>(std::min<uint64_t>(buf.size(), payload_len - done));
            if (!vh.read_virtual(z.disks, payload_voff + done, buf.data(), take)) return NativeStatus::IoError;
            if (use_zc) {
                for (size_t i = 0; i < take; ++i) buf[i] = zc.decrypt_byte(buf[i], tbl);
            } else if (use_aes) {
                aes_key.decrypt_only(buf.data(), take);
            }
            if (check_crc) crc = libdeflate_crc32(crc, buf.data(), take);
            if (hOut != INVALID_HANDLE_VALUE && !write_all_chunks(hOut, buf.data(), take)) {
                return NativeStatus::IoError;
            }
            done += take;
        }
        if (check_crc && crc != e.crc32) {
            return (e.is_encrypted && !use_aes) ? NativeStatus::WrongPassword : NativeStatus::ArchiveError;
        }
        return NativeStatus::Ok;
    }

    if (e.method == 8 && e.uncomp_size <= FAST_MEM_LIMIT && payload_len <= FAST_MEM_LIMIT) {
        std::vector<uint8_t> comp(static_cast<size_t>(payload_len));
        if (payload_len > 0 && !vh.read_virtual(z.disks, payload_voff, comp.data(), comp.size())) {
            return NativeStatus::IoError;
        }
        if (use_zc) {
            const uint32_t* tbl = zip_crc_table().data();
            for (size_t i = 0; i < comp.size(); ++i) comp[i] = zc.decrypt_byte(comp[i], tbl);
        } else if (use_aes) {
            aes_key.decrypt_and_auth(comp.data(), comp.size());
            if (!aes_key.verify_mac(aes_mac_arc)) return NativeStatus::WrongPassword;
        }
        std::vector<uint8_t> out(static_cast<size_t>(e.uncomp_size));
        size_t actual_out = 0;
        libdeflate_result lr = libdeflate_deflate_decompress(
            decomp, comp.data(), comp.size(), out.data(), out.size(), &actual_out
        );
        if (lr != LIBDEFLATE_SUCCESS || actual_out != e.uncomp_size) {
            return (e.is_encrypted && !use_aes) ? NativeStatus::WrongPassword : NativeStatus::ArchiveError;
        }
        if (check_crc && libdeflate_crc32(0, out.data(), out.size()) != e.crc32) {
            return (e.is_encrypted && !use_aes) ? NativeStatus::WrongPassword : NativeStatus::ArchiveError;
        }
        if (hOut != INVALID_HANDLE_VALUE && !out.empty() && !write_all_chunks(hOut, out.data(), out.size())) {
            return NativeStatus::IoError;
        }
        return NativeStatus::Ok;
    }

    if (e.method == 8 || e.method == 12) {
        // Pre-verify full WinZip AES HMAC-SHA1-80 before streaming decode (Encrypt-then-MAC)
        if (use_aes) {
            NativeStatus mac_st = aes_key.preverify_stream_mac(z, vh, payload_voff, payload_len, aes_mac_arc, cancel);
            if (mac_st != NativeStatus::Ok) return mac_st;
        }
        // Streaming Deflate (> 64 MB) or BZip2 (Method 12) via 7-Zip decoders
        CMyComPtr<ISequentialInStream> in_st(new ZipEntrySeqInStream(
            z, vh, payload_voff, payload_len, use_zc, zc, use_aes, use_aes ? &aes_key : nullptr, cancel
        ));
        FileSinkOutStream* raw_sink = new FileSinkOutStream(hOut, check_crc, cancel);
        CMyComPtr<ISequentialOutStream> out_st(raw_sink);

        UInt64 out_sz = e.uncomp_size;
        HRESULT hr = E_FAIL;
        if (e.method == 8) {
            auto* raw_def = new NCompress::NDeflate::NDecoder::CCOMCoder();
            raw_def->Set_NeedFinishInput(true);
            CMyComPtr<ICompressCoder> coder(raw_def);
            hr = coder->Code(in_st, out_st, nullptr, &out_sz, nullptr);
        } else {
            auto* raw_bz = new NCompress::NBZip2::CDecoder();
            raw_bz->FinishMode = true;
            CMyComPtr<ICompressCoder> coder(raw_bz);
            hr = coder->Code(in_st, out_st, nullptr, &out_sz, nullptr);
        }
        if (cancel.load(std::memory_order_relaxed)) return NativeStatus::Cancelled;
        if (raw_sink->io_error()) return NativeStatus::IoError;
        if (hr != S_OK || raw_sink->written() != e.uncomp_size) {
            return (e.is_encrypted && !use_aes) ? NativeStatus::WrongPassword : NativeStatus::ArchiveError;
        }
        if (check_crc && raw_sink->crc() != e.crc32) {
            return (e.is_encrypted && !use_aes) ? NativeStatus::WrongPassword : NativeStatus::ArchiveError;
        }
        return NativeStatus::Ok;
    }

    if ((e.method == 14 || e.method == 93) && payload_len <= FAST_MEM_LIMIT) {
        std::vector<uint8_t> comp(static_cast<size_t>(payload_len));
        if (payload_len > 0 && !vh.read_virtual(z.disks, payload_voff, comp.data(), comp.size())) {
            return NativeStatus::IoError;
        }
        if (use_zc) {
            const uint32_t* tbl = zip_crc_table().data();
            for (size_t i = 0; i < comp.size(); ++i) comp[i] = zc.decrypt_byte(comp[i], tbl);
        } else if (use_aes) {
            aes_key.decrypt_and_auth(comp.data(), comp.size());
            if (!aes_key.verify_mac(aes_mac_arc)) return NativeStatus::WrongPassword;
        }
        uint32_t crc = 0;
        uint64_t written = 0;
        bool io_err = false;
        bool ok = (e.method == 14)
            ? decode_lzma_buffer(comp.data(), comp.size(), e.uncomp_size, hOut, check_crc, crc, written, cancel, &io_err)
            : decode_zstd_buffer(comp.data(), comp.size(), e.uncomp_size, hOut, check_crc, crc, written, cancel, &io_err);
        if (cancel.load(std::memory_order_relaxed)) return NativeStatus::Cancelled;
        if (io_err) return NativeStatus::IoError;
        if (!ok) return (e.is_encrypted && !use_aes) ? NativeStatus::WrongPassword : NativeStatus::ArchiveError;
        if (check_crc && crc != e.crc32) {
            return (e.is_encrypted && !use_aes) ? NativeStatus::WrongPassword : NativeStatus::ArchiveError;
        }
        return NativeStatus::Ok;
    }

    return NativeStatus::UnsupportedMethod;
}

// Detect and unlock ZIP pseudo-encryption (commonly used by cloud-drive disguisers where bit 0 is
// flipped in CD only, or in both CD & LFH, while the payload is actually unencrypted).
// Strictly requires cryptographic CRC32 confirmation (or impossible 0-byte ZipCrypto / LFH bit 0 == 0)
// so genuine encrypted archives (including 0-byte ZipCrypto with 12B header) are never misclassified.
void resolve_pseudo_encryption(ParsedZip& z, const ZipVolumeHandles& vh, const std::atomic<bool>& cancel) {
    if (!z.has_encrypted) return;
    DeflateDecompGuard decomp;
    if (!decomp.ptr) return;

    auto read_lfh_flags = [&](const ZipEntry& e, uint16_t& out_flags) -> bool {
        if (e.disk_start >= z.disks.size()) return false;
        uint64_t lfh_voff = 0;
        if (!checked_add_u64(z.disks[e.disk_start].base_virtual, e.lfh_offset, lfh_voff)) return false;
        if (z.disks.size() == 1 && !apply_shift_u64(lfh_voff, z.base_shift, lfh_voff)) return false;
        uint64_t lfh_end = 0;
        if (!checked_add_u64(lfh_voff, 30ULL, lfh_end) || lfh_end > z.total_virtual_size) return false;
        uint8_t lfh[30]{};
        if (!vh.read_virtual(z.disks, lfh_voff, lfh, 30) || std::memcmp(lfh, "\x50\x4B\x03\x04", 4) != 0) {
            return false;
        }
        out_flags = rd16(lfh + 6);
        return true;
    };

    bool probed_double_flag = false;
    bool archive_double_flag_pseudo = false;
    bool any_still_encrypted = false;

    for (auto& e : z.entries) {
        if (!e.is_encrypted) continue;
        if (e.is_aes || e.is_strong_enc) {
            any_still_encrypted = true;
            continue;
        }
        // Genuine ZipCrypto ALWAYS prepends a 12-byte encryption header; 0-byte comp_size cannot be encrypted.
        if (e.comp_size == 0 && e.uncomp_size == 0) {
            e.is_encrypted = false;
            continue;
        }
        uint16_t lfh_flags = 0x0001U;
        bool has_lfh = read_lfh_flags(e, lfh_flags);
        if (has_lfh && (lfh_flags & 0x0001U) == 0) {
            // Classic single-flag pseudo-encryption (CD bit 0 = 1, LFH bit 0 = 0): verify small probe if possible
            if (e.comp_size <= 4ULL * 1024 * 1024 && e.uncomp_size <= 16ULL * 1024 * 1024) {
                ZipEntry probe = e;
                probe.is_encrypted = false;
                if (extract_or_test_zip_entry(z, vh, probe, INVALID_HANDLE_VALUE, {}, decomp.ptr, cancel) == NativeStatus::Ok) {
                    e.is_encrypted = false;
                    continue;
                }
                any_still_encrypted = true;
                continue;
            }
            // Large entry (>4 MiB) with LFH bit 0 == 0: clear flag and let extraction verify full CRC32
            e.is_encrypted = false;
            continue;
        }
        // Store with comp_size == uncomp_size cannot have a 12-byte ZipCrypto header
        if (e.method == 0 && e.comp_size == e.uncomp_size && e.comp_size <= 4ULL * 1024 * 1024) {
            ZipEntry probe = e;
            probe.is_encrypted = false;
            if (extract_or_test_zip_entry(z, vh, probe, INVALID_HANDLE_VALUE, {}, decomp.ptr, cancel) == NativeStatus::Ok) {
                e.is_encrypted = false;
                continue;
            }
        }
        // Double-flag pseudo-encryption check (both CD & LFH bit 0 set, but data is unencrypted)
        if (!probed_double_flag && e.uncomp_size > 0 &&
            e.comp_size <= 4ULL * 1024 * 1024 && e.uncomp_size <= 16ULL * 1024 * 1024) {
            probed_double_flag = true;
            ZipEntry probe = e;
            probe.is_encrypted = false;
            if (extract_or_test_zip_entry(z, vh, probe, INVALID_HANDLE_VALUE, {}, decomp.ptr, cancel) == NativeStatus::Ok) {
                archive_double_flag_pseudo = true;
                e.is_encrypted = false;
                continue;
            }
        } else if (archive_double_flag_pseudo) {
            // Once a double-flag entry passed exact 32-bit CRC32 unencrypted, verify/clear sibling entries
            if (e.comp_size <= 4ULL * 1024 * 1024 && e.uncomp_size <= 16ULL * 1024 * 1024) {
                ZipEntry probe = e;
                probe.is_encrypted = false;
                if (extract_or_test_zip_entry(z, vh, probe, INVALID_HANDLE_VALUE, {}, decomp.ptr, cancel) == NativeStatus::Ok) {
                    e.is_encrypted = false;
                    continue;
                }
                any_still_encrypted = true;
                continue;
            }
            e.is_encrypted = false;
            continue;
        }
        any_still_encrypted = true;
    }

    z.has_encrypted = any_still_encrypted;
}

// Fast RAM-resident password probe for ZIP (zero disk I/O per candidate!)
// Supports multiple probe items to eliminate 0-byte ZipCrypto 1/128 false positives.
struct ZipProbeItem {
    ZipEntry entry;
    std::vector<uint8_t> raw_payload;
};

struct ZipMemProbe {
    std::vector<ZipProbeItem> items;
    bool ready = false;
};

bool prepare_zip_mem_probe(const ParsedZip& z, const ZipVolumeHandles& vh, ZipMemProbe& probe) {
    probe = {};
    std::vector<size_t> non_empty_cands;
    std::vector<size_t> empty_cands;
    for (size_t i = 0; i < z.entries.size(); ++i) {
        const auto& e = z.entries[i];
        if (!e.is_encrypted || e.is_dir || e.is_special || e.is_strong_enc) continue;
        if (e.method != 0 && e.method != 8 && e.method != 12 && e.method != 14 && e.method != 93) continue;
        if (e.comp_size <= 4ULL * 1024 * 1024 && e.uncomp_size <= 16ULL * 1024 * 1024) {
            if (e.is_aes || e.uncomp_size > 0) {
                non_empty_cands.push_back(i);
            } else {
                empty_cands.push_back(i);
            }
        }
    }

    auto by_size = [&](size_t a, size_t b) {
        // Prefer AES (80-bit MAC) or non-zero compressed entries, smallest comp_size first
        const auto& ea = z.entries[a];
        const auto& eb = z.entries[b];
        bool a_comp = (ea.method != 0);
        bool b_comp = (eb.method != 0);
        if (ea.is_aes != eb.is_aes) return ea.is_aes > eb.is_aes;
        if (a_comp != b_comp) return a_comp > b_comp;
        return ea.comp_size < eb.comp_size;
    };
    std::sort(non_empty_cands.begin(), non_empty_cands.end(), by_size);
    std::sort(empty_cands.begin(), empty_cands.end(), by_size);

    // Pick up to 2 non-empty entries (or 1 AES entry which has cryptographic 80-bit MAC),
    // falling back to up to 3 empty entries only if all encrypted files are 0-byte.
    std::vector<size_t> chosen;
    for (size_t idx : non_empty_cands) {
        chosen.push_back(idx);
        if (z.entries[idx].is_aes) break;
        if (chosen.size() >= 2) break;
    }
    if (chosen.empty()) {
        for (size_t idx : empty_cands) {
            chosen.push_back(idx);
            if (chosen.size() >= 3) break;
        }
    }
    if (chosen.empty()) return false;

    for (size_t idx : chosen) {
        const auto& e = z.entries[idx];
        uint64_t data_voff = 0;
        if (!locate_entry_data_voff(z, vh, e, data_voff)) continue;
        ZipProbeItem item;
        item.entry = e;
        item.raw_payload.resize(static_cast<size_t>(e.comp_size));
        if (e.comp_size > 0 && !vh.read_virtual(z.disks, data_voff, item.raw_payload.data(), item.raw_payload.size())) {
            continue;
        }
        probe.items.push_back(std::move(item));
    }
    probe.ready = !probe.items.empty();
    return probe.ready;
}

bool test_zip_probe_item_pwd_bytes(
    const ZipProbeItem& item, std::string_view pwd_bytes, libdeflate_decompressor* decomp,
    const std::atomic<bool>& cancel
) {
    const auto& e = item.entry;
    const uint8_t* raw = item.raw_payload.data();
    size_t raw_len = item.raw_payload.size();
    bool check_crc = !(e.is_aes && e.aes_ver == 2);

    std::vector<uint8_t> dec;
    if (e.is_aes) {
        unsigned salt_len = (e.aes_strength == 1) ? 8U : ((e.aes_strength == 2) ? 12U : ((e.aes_strength == 3) ? 16U : 0U));
        if (salt_len == 0 || raw_len < salt_len + 12) return false;
        WzAesKey key;
        if (!key.init(e.aes_strength, pwd_bytes, raw, raw + salt_len)) return false;
        size_t ct_len = raw_len - salt_len - 12;
        if (ct_len > 0) key.hmac.Update(raw + salt_len + 2, ct_len);
        return key.verify_mac(raw + raw_len - 10);
    } else {
        if (raw_len < 12) return false;
        const uint32_t* tbl = zip_crc_table().data();
        ZipCryptoState zc;
        zc.init_password(pwd_bytes, tbl);
        uint8_t eh[12]{};
        for (int i = 0; i < 12; ++i) eh[i] = zc.decrypt_byte(raw[i], tbl);
        uint8_t crc_hi = static_cast<uint8_t>((e.crc32 >> 24) & 0xFFU);
        uint8_t time_hi = static_cast<uint8_t>((e.dos_time >> 8) & 0xFFU);
        if (eh[11] != crc_hi && !((e.flags & 0x0008U) != 0 && eh[11] == time_hi)) {
            return false;
        }
        size_t ct_len = raw_len - 12;
        dec.resize(ct_len);
        for (size_t i = 0; i < ct_len; ++i) dec[i] = zc.decrypt_byte(raw[12 + i], tbl);
    }

    if (e.method == 0) {
        if (dec.size() != e.uncomp_size) return false;
        return !check_crc || libdeflate_crc32(0, dec.data(), dec.size()) == e.crc32;
    }
    if (e.method == 8) {
        std::vector<uint8_t> out(static_cast<size_t>(e.uncomp_size));
        size_t actual_out = 0;
        if (libdeflate_deflate_decompress(decomp, dec.data(), dec.size(), out.data(), out.size(), &actual_out) != LIBDEFLATE_SUCCESS ||
            actual_out != e.uncomp_size) {
            return false;
        }
        return !check_crc || libdeflate_crc32(0, out.data(), out.size()) == e.crc32;
    }
    if (e.method == 14 || e.method == 93) {
        uint32_t crc = 0;
        uint64_t wr = 0;
        bool ok = (e.method == 14)
            ? decode_lzma_buffer(dec.data(), dec.size(), e.uncomp_size, INVALID_HANDLE_VALUE, check_crc, crc, wr, cancel)
            : decode_zstd_buffer(dec.data(), dec.size(), e.uncomp_size, INVALID_HANDLE_VALUE, check_crc, crc, wr, cancel);
        return ok && (!check_crc || crc == e.crc32);
    }
    if (e.method == 12) {
        CMyComPtr<ISequentialInStream> in_st(new BufferSeqInStream(dec.data(), dec.size()));
        FileSinkOutStream* raw_sink = new FileSinkOutStream(INVALID_HANDLE_VALUE, check_crc, cancel);
        CMyComPtr<ISequentialOutStream> out_st(raw_sink);
        auto* raw_bz = new NCompress::NBZip2::CDecoder();
        raw_bz->FinishMode = true;
        CMyComPtr<ICompressCoder> coder(raw_bz);
        UInt64 out_sz = e.uncomp_size;
        HRESULT hr = coder->Code(in_st, out_st, nullptr, &out_sz, nullptr);
        return hr == S_OK && raw_sink->written() == e.uncomp_size && (!check_crc || raw_sink->crc() == e.crc32);
    }
    return false;
}

bool test_zip_mem_probe_pwd_bytes(
    const ZipMemProbe& probe, std::string_view pwd_bytes, libdeflate_decompressor* decomp,
    const std::atomic<bool>& cancel
) {
    if (!probe.ready || probe.items.empty()) return false;
    for (const auto& item : probe.items) {
        if (!test_zip_probe_item_pwd_bytes(item, pwd_bytes, decomp, cancel)) return false;
    }
    return true;
}

bool test_zip_mem_probe_wide(
    const ZipMemProbe& probe, const std::wstring& pwd, libdeflate_decompressor* decomp,
    const std::atomic<bool>& cancel
) {
    std::string u8 = wide_to_utf8(pwd);
    if (test_zip_mem_probe_pwd_bytes(probe, u8, decomp, cancel)) return true;
    bool has_non_ascii = false;
    for (wchar_t ch : pwd) {
        if (ch > 0x7F) { has_non_ascii = true; break; }
    }
    if (has_non_ascii) {
        std::string acp = wide_to_acp(pwd);
        if (!acp.empty() && acp != u8 && test_zip_mem_probe_pwd_bytes(probe, acp, decomp, cancel)) return true;
    }
    return false;
}

// Pick best non-empty encrypted entry index when RAM probe is unavailable (huge entries > 4 MB)
size_t pick_streaming_probe_entry(const ParsedZip& z) {
    size_t best_non_empty = std::string::npos;
    uint64_t best_sz = UINT64_MAX;
    size_t first_any = std::string::npos;
    for (size_t i = 0; i < z.entries.size(); ++i) {
        const auto& e = z.entries[i];
        if (!e.is_encrypted || e.is_dir || e.is_special) continue;
        if (first_any == std::string::npos) first_any = i;
        if ((e.is_aes || e.uncomp_size > 0) && e.comp_size < best_sz) {
            best_sz = e.comp_size;
            best_non_empty = i;
        }
    }
    return (best_non_empty != std::string::npos) ? best_non_empty : first_any;
}

bool is_missing_split_zip_diag(const std::wstring& diag) {
    return diag.find(L"Split ZIP") != std::wstring::npos ||
           diag.find(L"ZIP64 total disk mismatch") != std::wstring::npos ||
           diag.find(L"disk index out of range") != std::wstring::npos;
}

}  // namespace

NativeStatus zip_verify_password(
    const NativeRequest& req, const std::wstring& password, const std::atomic<bool>& cancel
) {
    init_native_engines();
    if (cancel.load(std::memory_order_relaxed)) return NativeStatus::Cancelled;
    try {
        ParsedZip z;
        std::wstring parse_diag;
        if (!parse_zip_archive(req, z, &parse_diag)) {
            return is_missing_split_zip_diag(parse_diag) ? NativeStatus::MissingVolume : NativeStatus::FormatParseError;
        }
        std::wstring unsup_reason;
        if (!check_zip_supported(z, unsup_reason)) return NativeStatus::UnsupportedMethod;
        if (!z.has_encrypted) return NativeStatus::Ok;
        if (password.empty()) {
            ZipVolumeHandles vh_pseudo;
            if (vh_pseudo.open_all(z.disks)) {
                resolve_pseudo_encryption(z, vh_pseudo, cancel);
            }
            if (!z.has_encrypted) return NativeStatus::Ok;
            return NativeStatus::NeedPassword;
        }

        ZipVolumeHandles vh;
        if (!vh.open_all(z.disks)) return NativeStatus::IoError;

        ZipMemProbe probe;
        if (prepare_zip_mem_probe(z, vh, probe)) {
            DeflateDecompGuard decomp;
            if (!decomp.ptr) return NativeStatus::ArchiveError;
            bool ok = test_zip_mem_probe_wide(probe, password, decomp.ptr, cancel);
            if (cancel.load(std::memory_order_relaxed)) return NativeStatus::Cancelled;
            return ok ? NativeStatus::Ok : NativeStatus::WrongPassword;
        }

        // Fallback for huge encrypted entries (> 4 MB compressed)
        size_t eidx = pick_streaming_probe_entry(z);
        if (eidx != std::string::npos) {
            DeflateDecompGuard decomp;
            if (!decomp.ptr) return NativeStatus::ArchiveError;
            std::string u8 = wide_to_utf8(password);
            NativeStatus st = extract_or_test_zip_entry(z, vh, z.entries[eidx], INVALID_HANDLE_VALUE, u8, decomp.ptr, cancel);
            if (st == NativeStatus::WrongPassword) {
                std::string acp = wide_to_acp(password);
                if (!acp.empty() && acp != u8) {
                    st = extract_or_test_zip_entry(z, vh, z.entries[eidx], INVALID_HANDLE_VALUE, acp, decomp.ptr, cancel);
                }
            }
            return st;
        }
        return NativeStatus::Ok;
    } catch (const std::bad_alloc&) {
        return NativeStatus::IoError;
    }
}

std::wstring zip_find_password_parallel(
    const NativeRequest& req, const std::vector<std::wstring>& candidates,
    int workers, const std::atomic<bool>& cancel, NativeStatus* out_status
) {
    init_native_engines();
    if (out_status) *out_status = NativeStatus::WrongPassword;
    if (candidates.empty() || cancel.load(std::memory_order_relaxed)) {
        if (out_status && cancel.load(std::memory_order_relaxed)) *out_status = NativeStatus::Cancelled;
        return {};
    }

    try {
        ParsedZip z;
        std::wstring parse_diag;
        if (!parse_zip_archive(req, z, &parse_diag)) {
            if (out_status) {
                *out_status = is_missing_split_zip_diag(parse_diag) ? NativeStatus::MissingVolume : NativeStatus::FormatParseError;
            }
            return {};
        }
        std::wstring unsup_reason;
        if (!check_zip_supported(z, unsup_reason)) {
            if (out_status) *out_status = NativeStatus::UnsupportedMethod;
            return {};
        }
        if (!z.has_encrypted) {
            if (out_status) *out_status = NativeStatus::Ok;
            return {};
        }

        ZipVolumeHandles vh;
        if (!vh.open_all(z.disks)) {
            if (out_status) *out_status = NativeStatus::IoError;
            return {};
        }

        ZipMemProbe probe;
        if (!prepare_zip_mem_probe(z, vh, probe)) {
            // Reuse already-parsed CD and open volume handles (no redundant reopen per candidate)
            size_t eidx = pick_streaming_probe_entry(z);
            if (eidx == std::string::npos) return {};
            DeflateDecompGuard decomp;
            if (!decomp.ptr) return {};
            for (const auto& c : candidates) {
                if (cancel.load(std::memory_order_relaxed)) {
                    if (out_status) *out_status = NativeStatus::Cancelled;
                    break;
                }
                std::string u8 = wide_to_utf8(c);
                NativeStatus st = extract_or_test_zip_entry(z, vh, z.entries[eidx], INVALID_HANDLE_VALUE, u8, decomp.ptr, cancel);
                if (st == NativeStatus::WrongPassword) {
                    std::string acp = wide_to_acp(c);
                    if (!acp.empty() && acp != u8) {
                        st = extract_or_test_zip_entry(z, vh, z.entries[eidx], INVALID_HANDLE_VALUE, acp, decomp.ptr, cancel);
                    }
                }
                if (st == NativeStatus::Ok) {
                    if (out_status) *out_status = NativeStatus::Ok;
                    return c;
                }
                if (st == NativeStatus::UnsupportedMethod || st == NativeStatus::IoError || st == NativeStatus::Cancelled) {
                    if (out_status) *out_status = st;
                    return {};
                }
            }
            return {};
        }

        size_t hw = std::thread::hardware_concurrency();
        size_t req_workers = static_cast<size_t>(std::max(1, workers));
        size_t n_threads = std::min<size_t>(candidates.size(), std::clamp<size_t>(req_workers, 1, hw ? hw : 4));

        std::atomic<size_t> next_idx{0};
        std::atomic<bool> found_flag{false};
        std::mutex found_mtx;
        std::wstring found_pwd;

        auto worker_fn = [&]() {
            try {
                DeflateDecompGuard decomp;
                if (!decomp.ptr) return;
                while (!found_flag.load(std::memory_order_relaxed) && !cancel.load(std::memory_order_relaxed)) {
                    size_t idx = next_idx.fetch_add(1, std::memory_order_relaxed);
                    if (idx >= candidates.size()) break;
                    if (test_zip_mem_probe_wide(probe, candidates[idx], decomp.ptr, cancel)) {
                        std::lock_guard<std::mutex> lk(found_mtx);
                        if (!found_flag.exchange(true, std::memory_order_relaxed)) {
                            found_pwd = candidates[idx];
                        }
                        break;
                    }
                }
            } catch (...) {
            }
        };

        if (n_threads <= 1) {
            worker_fn();
        } else {
            std::vector<std::thread> pool;
            pool.reserve(n_threads);
            for (size_t t = 0; t < n_threads; ++t) pool.emplace_back(worker_fn);
            for (auto& th : pool) th.join();
        }
        if (out_status) {
            if (!found_pwd.empty()) *out_status = NativeStatus::Ok;
            else if (cancel.load(std::memory_order_relaxed)) *out_status = NativeStatus::Cancelled;
            else *out_status = NativeStatus::WrongPassword;
        }
        return found_pwd;
    } catch (const std::bad_alloc&) {
        if (out_status) *out_status = NativeStatus::IoError;
        return {};
    }
}

NativeExtractResult zip_extract(
    const NativeRequest& req, const std::wstring& out_dir,
    const std::wstring& password, const std::atomic<bool>& cancel, int workers
) {
    init_native_engines();
    NativeExtractResult res;
    try {
        ParsedZip z;
        std::wstring parse_diag;
        if (!parse_zip_archive(req, z, &parse_diag)) {
            bool is_miss = is_missing_split_zip_diag(parse_diag);
            res.status = is_miss ? NativeStatus::MissingVolume : NativeStatus::FormatParseError;
            res.error_msg = L"Invalid or non-standard ZIP central directory (" + parse_diag + L")";
            res.missing_split_volume = is_miss;
            return res;
        }

        res.has_encrypted_entries = z.has_encrypted;

        // Check unsupported compression methods up front before password attempts or creating files
        std::wstring unsup_reason;
        if (!check_zip_supported(z, unsup_reason)) {
            res.status = NativeStatus::UnsupportedMethod;
            res.error_msg = std::move(unsup_reason);
            return res;
        }

        if (z.has_encrypted && password.empty()) {
            ZipVolumeHandles vh_pseudo;
            if (vh_pseudo.open_all(z.disks)) {
                resolve_pseudo_encryption(z, vh_pseudo, cancel);
            }
            if (z.has_encrypted) {
                res.status = NativeStatus::NeedPassword;
                res.error_msg = L"ZIP archive requires password";
                return res;
            }
            res.has_encrypted_entries = false;
        }

        // Resolve password byte encoding (UTF-8 vs ACP for legacy non-ASCII passwords)
        std::string eff_pwd = wide_to_utf8(password);
        if (z.has_encrypted) {
            ZipVolumeHandles vh_probe;
            if (!vh_probe.open_all(z.disks)) {
                res.status = NativeStatus::IoError;
                res.error_msg = L"Failed to open ZIP volume";
                return res;
            }
            DeflateDecompGuard d;
            if (!d.ptr) {
                res.status = NativeStatus::IoError;
                res.error_msg = L"Failed to allocate deflate decompressor";
                return res;
            }
            ZipMemProbe probe;
            if (prepare_zip_mem_probe(z, vh_probe, probe)) {
                if (!test_zip_mem_probe_pwd_bytes(probe, eff_pwd, d.ptr, cancel)) {
                    std::string acp = wide_to_acp(password);
                    if (!acp.empty() && acp != eff_pwd && test_zip_mem_probe_pwd_bytes(probe, acp, d.ptr, cancel)) {
                        eff_pwd = std::move(acp);
                    } else {
                        res.status = cancel.load(std::memory_order_relaxed) ? NativeStatus::Cancelled : NativeStatus::WrongPassword;
                        res.error_msg = L"Wrong password";
                        return res;
                    }
                }
            } else {
                // Large encrypted entries (> 4 MB): also resolve UTF-8 vs ACP before spawning workers
                size_t eidx = pick_streaming_probe_entry(z);
                if (eidx != std::string::npos) {
                    NativeStatus st = extract_or_test_zip_entry(z, vh_probe, z.entries[eidx], INVALID_HANDLE_VALUE, eff_pwd, d.ptr, cancel);
                    if (st == NativeStatus::WrongPassword) {
                        std::string acp = wide_to_acp(password);
                        if (!acp.empty() && acp != eff_pwd) {
                            NativeStatus st2 = extract_or_test_zip_entry(z, vh_probe, z.entries[eidx], INVALID_HANDLE_VALUE, acp, d.ptr, cancel);
                            if (st2 == NativeStatus::Ok) {
                                eff_pwd = std::move(acp);
                                st = NativeStatus::Ok;
                            } else {
                                st = st2;
                            }
                        }
                    }
                    if (st != NativeStatus::Ok) {
                        res.status = st;
                        res.error_msg = (st == NativeStatus::WrongPassword) ? L"Wrong password" : L"ZIP verification failed";
                        return res;
                    }
                }
            }
        }

        if (!ensure_dir_recursive(out_dir)) {
            res.status = NativeStatus::IoError;
            res.error_msg = L"Failed to create output directory";
            return res;
        }

        // Pre-create directories and deduplicate case-insensitive output paths to prevent
        // multithreaded CreateFileW sharing violations or file-vs-directory collisions.
        std::unordered_set<std::wstring> created_dirs;
        std::vector<std::pair<size_t, std::wstring>> file_jobs;
        std::unordered_map<std::wstring, size_t> path_to_job_idx;
        file_jobs.reserve(z.entries.size());

        auto record_parent_dirs = [&](const std::wstring& full_dir) {
            std::wstring key = lower_path_key(full_dir);
            created_dirs.insert(key);
            size_t base_len = out_dir.size();
            size_t sl = key.find_last_of(L'\\');
            while (sl != std::wstring::npos && sl > base_len) {
                std::wstring up = key.substr(0, sl);
                if (!created_dirs.insert(up).second) break;
                sl = up.find_last_of(L'\\');
            }
        };

        for (size_t i = 0; i < z.entries.size(); ++i) {
            const auto& e = z.entries[i];
            if (e.is_special) continue;
            std::wstring clean_rel;
            if (!sanitize_extract_relpath(e.name, clean_rel)) continue;
            std::wstring dst = out_dir;
            if (!dst.empty() && dst.back() != L'\\' && dst.back() != L'/') dst.push_back(L'\\');
            dst.append(clean_rel);
            if (e.is_dir) {
                if (!ensure_dir_recursive(dst)) {
                    res.status = NativeStatus::IoError;
                    res.error_msg = L"Failed to create subdirectory";
                    return res;
                }
                record_parent_dirs(dst);
            } else {
                size_t slash = dst.find_last_of(L"\\/");
                if (slash != std::wstring::npos) {
                    std::wstring pdir = dst.substr(0, slash);
                    if (!ensure_dir_recursive(pdir)) {
                        res.status = NativeStatus::IoError;
                        res.error_msg = L"Failed to create parent directory";
                        return res;
                    }
                    record_parent_dirs(pdir);
                }
                std::wstring key = lower_path_key(dst);
                auto it = path_to_job_idx.find(key);
                if (it != path_to_job_idx.end()) {
                    file_jobs[it->second] = {i, std::move(dst)};  // Keep latest entry (standard unzip semantics)
                } else {
                    path_to_job_idx.emplace(std::move(key), file_jobs.size());
                    file_jobs.emplace_back(i, std::move(dst));
                }
            }
        }

        // Remove any file job that collides with a created directory path
        if (!created_dirs.empty() && !file_jobs.empty()) {
            std::vector<std::pair<size_t, std::wstring>> filtered;
            filtered.reserve(file_jobs.size());
            for (auto& job : file_jobs) {
                if (created_dirs.find(lower_path_key(job.second)) == created_dirs.end()) {
                    filtered.push_back(std::move(job));
                }
            }
            file_jobs.swap(filtered);
        }

        if (file_jobs.empty()) {
            res.status = NativeStatus::Ok;
            return res;
        }

        size_t hw = std::thread::hardware_concurrency();
        size_t req_workers = static_cast<size_t>(std::max(1, workers));
        size_t n_threads = (file_jobs.size() >= 4 && req_workers > 1)
            ? std::min<size_t>({file_jobs.size(), req_workers, std::clamp<size_t>(hw ? hw : 4, 2, 8)})
            : 1;

        std::atomic<size_t> next_job{0};
        std::atomic<uint64_t> extracted_cnt{0};
        std::atomic<bool> failed{false};
        std::mutex err_mtx;
        NativeStatus first_err = NativeStatus::Ok;

        auto run_worker = [&]() {
            try {
                ZipVolumeHandles vh;
                if (!vh.open_all(z.disks)) {
                    std::lock_guard<std::mutex> lk(err_mtx);
                    if (!failed.exchange(true)) first_err = NativeStatus::IoError;
                    return;
                }
                DeflateDecompGuard decomp;
                if (!decomp.ptr) {
                    std::lock_guard<std::mutex> lk(err_mtx);
                    if (!failed.exchange(true)) first_err = NativeStatus::IoError;
                    return;
                }

                while (!failed.load(std::memory_order_relaxed) && !cancel.load(std::memory_order_relaxed)) {
                    size_t j = next_job.fetch_add(1, std::memory_order_relaxed);
                    if (j >= file_jobs.size()) break;
                    const auto& [eidx, dst_path] = file_jobs[j];
                    const ZipEntry& e = z.entries[eidx];

                    HANDLE hOut = CreateFileW(to_long_path(dst_path).c_str(), GENERIC_WRITE, 0, nullptr,
                                              CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
                    if (hOut == INVALID_HANDLE_VALUE) {
                        std::lock_guard<std::mutex> lk(err_mtx);
                        if (!failed.exchange(true)) first_err = NativeStatus::IoError;
                        break;
                    }
                    NativeStatus st = extract_or_test_zip_entry(z, vh, e, hOut, eff_pwd, decomp.ptr, cancel);
                    if (st == NativeStatus::Ok) {
                        set_zip_mtime(hOut, e);
                    }
                    CloseHandle(hOut);
                    if (st != NativeStatus::Ok) {
                        DeleteFileW(to_long_path(dst_path).c_str());
                        std::lock_guard<std::mutex> lk(err_mtx);
                        if (!failed.exchange(true)) first_err = st;
                        break;
                    }
                    extracted_cnt.fetch_add(1, std::memory_order_relaxed);
                }
            } catch (const std::bad_alloc&) {
                std::lock_guard<std::mutex> lk(err_mtx);
                if (!failed.exchange(true)) first_err = NativeStatus::IoError;
            } catch (...) {
                std::lock_guard<std::mutex> lk(err_mtx);
                if (!failed.exchange(true)) first_err = NativeStatus::ArchiveError;
            }
        };

        if (n_threads <= 1) {
            run_worker();
        } else {
            std::vector<std::thread> pool;
            pool.reserve(n_threads);
            for (size_t t = 0; t < n_threads; ++t) pool.emplace_back(run_worker);
            for (auto& th : pool) th.join();
        }

        if (cancel.load(std::memory_order_relaxed)) {
            res.status = NativeStatus::Cancelled;
            res.error_msg = L"Interrupted by user";
        } else if (failed.load()) {
            res.status = first_err;
            if (first_err == NativeStatus::WrongPassword) res.error_msg = L"Wrong password";
            else if (first_err == NativeStatus::UnsupportedMethod) res.error_msg = L"Unsupported ZIP method";
            else if (first_err == NativeStatus::IoError) res.error_msg = L"ZIP I/O error";
            else res.error_msg = L"ZIP extraction error";
        } else {
            res.status = NativeStatus::Ok;
            res.files_extracted = extracted_cnt.load();
        }
    } catch (const std::bad_alloc&) {
        res.status = NativeStatus::IoError;
        res.error_msg = L"Out of memory while extracting ZIP";
    }
    return res;
}

// Unified dispatchers
NativeExtractResult extract_native(
    const NativeRequest& req, const std::wstring& out_dir,
    const std::wstring& password, const std::atomic<bool>& cancel, int workers
) {
    init_native_engines();
    NativeRequest eff = req;
    if (eff.format == NativeFormat::Unknown) {
        eff.format = detect_native_format(eff.primary_path, eff.payload_offset);
    }
    switch (eff.format) {
        case NativeFormat::Zip:
            return zip_extract(eff, out_dir, password, cancel, workers);
        case NativeFormat::SevenZip:
            return sevenz_extract(eff, out_dir, password, cancel);
        case NativeFormat::Rar:
            return rar_extract(eff, out_dir, password, cancel);
        case NativeFormat::Tar:
        case NativeFormat::Gzip:
        case NativeFormat::Bzip2:
        case NativeFormat::Xz:
        case NativeFormat::Zstd:
            return stream_extract(eff, out_dir, cancel);
        default: {
            NativeExtractResult r;
            r.status = NativeStatus::UnsupportedMethod;
            r.error_msg = L"Format handled by fallback";
            return r;
        }
    }
}

NativeStatus verify_password_native(
    const NativeRequest& req, const std::wstring& password, const std::atomic<bool>& cancel
) {
    init_native_engines();
    NativeRequest eff = req;
    if (eff.format == NativeFormat::Unknown) {
        eff.format = detect_native_format(eff.primary_path, eff.payload_offset);
    }
    switch (eff.format) {
        case NativeFormat::Zip: return zip_verify_password(eff, password, cancel);
        case NativeFormat::SevenZip: return sevenz_verify_password(eff, password, cancel);
        case NativeFormat::Rar: return rar_verify_password(eff, password, cancel);
        default: return NativeStatus::UnsupportedMethod;
    }
}

std::wstring find_password_parallel_native(
    const NativeRequest& req, const std::vector<std::wstring>& candidates,
    int workers, const std::atomic<bool>& cancel, NativeStatus* out_status
) {
    init_native_engines();
    NativeRequest eff = req;
    if (eff.format == NativeFormat::Unknown) {
        eff.format = detect_native_format(eff.primary_path, eff.payload_offset);
    }
    switch (eff.format) {
        case NativeFormat::Zip: return zip_find_password_parallel(eff, candidates, workers, cancel, out_status);
        case NativeFormat::SevenZip: return sevenz_find_password_parallel(eff, candidates, workers, cancel, out_status);
        case NativeFormat::Rar: return rar_find_password_parallel(eff, candidates, workers, cancel, out_status);
        default:
            if (out_status) *out_status = NativeStatus::UnsupportedMethod;
            return {};
    }
}

}  // namespace autozip::native
