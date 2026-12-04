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
#include <atomic>
#include <cstdint>
#include <cstring>
#include <limits>
#include <new>
#include <string>
#include <string_view>
#include <vector>

#include "native_engines.h"

#include "../third_party/libdeflate/libdeflate.h"

#include "../third_party/7zip/C/Alloc.h"
#include "../third_party/7zip/C/Xz.h"
#include "../third_party/7zip/C/ZstdDec.h"
#include "../third_party/7zip/CPP/Common/MyCom.h"
#include "../third_party/7zip/CPP/7zip/Compress/BZip2Decoder.h"
#include "../third_party/7zip/CPP/7zip/Compress/DeflateDecoder.h"

namespace autozip::native {

namespace {

static void* stream_capped_alloc(ISzAllocPtr, size_t size) {
    constexpr size_t MAX_SINGLE_ALLOC = 256ULL * 1024 * 1024;
    if (size > MAX_SINGLE_ALLOC) return nullptr;
    return g_Alloc.Alloc(&g_Alloc, size);
}

static void stream_capped_free(ISzAllocPtr, void* addr) {
    g_Alloc.Free(&g_Alloc, addr);
}

static const ISzAlloc kStreamCappedAlloc = {stream_capped_alloc, stream_capped_free};

struct HandleGuard {
    HANDLE h = INVALID_HANDLE_VALUE;
    HandleGuard() = default;
    explicit HandleGuard(HANDLE handle) : h(handle) {}
    ~HandleGuard() { reset(); }
    void reset(HANDLE nh = INVALID_HANDLE_VALUE) {
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        h = nh;
    }
    HandleGuard(const HandleGuard&) = delete;
    HandleGuard& operator=(const HandleGuard&) = delete;
};

struct LibdeflateGuard {
    libdeflate_decompressor* ptr = nullptr;
    LibdeflateGuard() : ptr(libdeflate_alloc_decompressor()) {}
    ~LibdeflateGuard() { if (ptr) libdeflate_free_decompressor(ptr); }
    LibdeflateGuard(const LibdeflateGuard&) = delete;
    LibdeflateGuard& operator=(const LibdeflateGuard&) = delete;
};

// Virtual single-file or multi-volume (.tar.001/.gz.001/...) reader with overflow-safe bounds
struct StreamSource {
    struct Segment {
        HANDLE h = INVALID_HANDLE_VALUE;
        uint64_t size = 0;
        uint64_t base = 0;
    };
    std::vector<Segment> segs;
    uint64_t total_size = 0;

    ~StreamSource() {
        for (auto& s : segs) {
            if (s.h != INVALID_HANDLE_VALUE) CloseHandle(s.h);
        }
    }

    bool open(const NativeRequest& req) {
        std::vector<std::wstring> paths = !req.volume_paths.empty()
            ? req.volume_paths
            : std::vector<std::wstring>{req.primary_path};
        uint64_t running = 0;
        for (const auto& p : paths) {
            HANDLE h = CreateFileW(to_long_path(p).c_str(), GENERIC_READ,
                                   FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                   nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
            if (h == INVALID_HANDLE_VALUE) return false;
            LARGE_INTEGER fsz{};
            if (!GetFileSizeEx(h, &fsz) || fsz.QuadPart < 0) {
                CloseHandle(h);
                return false;
            }
            uint64_t sz = static_cast<uint64_t>(fsz.QuadPart);
            uint64_t next_running = 0;
            if (!checked_add_u64(running, sz, next_running)) {
                CloseHandle(h);
                return false;
            }
            segs.push_back({h, sz, running});
            running = next_running;
        }
        total_size = running;
        return !segs.empty() && total_size > req.payload_offset;
    }

    bool read_at(uint64_t off, uint8_t* dst, size_t want, size_t& got_total) const {
        got_total = 0;
        if (off >= total_size || want == 0) return true;
        while (got_total < want) {
            uint64_t cur = 0;
            if (!checked_add_u64(off, static_cast<uint64_t>(got_total), cur)) return false;
            if (cur >= total_size) break;
            size_t si = 0;
            bool found = false;
            for (; si < segs.size(); ++si) {
                if (cur >= segs[si].base && cur < segs[si].base + segs[si].size) {
                    found = true;
                    break;
                }
            }
            if (!found) break;
            uint64_t local_off = cur - segs[si].base;
            uint64_t avail = segs[si].size - local_off;
            DWORD chunk = static_cast<DWORD>(std::min<uint64_t>({avail, static_cast<uint64_t>(want - got_total), 16ULL * 1024 * 1024}));
            LARGE_INTEGER li{};
            li.QuadPart = static_cast<LONGLONG>(local_off);
            if (!SetFilePointerEx(segs[si].h, li, nullptr, FILE_BEGIN)) return false;
            DWORD got = 0;
            if (!ReadFile(segs[si].h, dst + got_total, chunk, &got, nullptr)) return false;
            if (got == 0) break;
            got_total += got;
        }
        return true;
    }
};

bool write_all(HANDLE h, const uint8_t* data, size_t len) {
    size_t pos = 0;
    while (pos < len) {
        DWORD chunk = static_cast<DWORD>(std::min<size_t>(len - pos, 16ULL * 1024 * 1024));
        DWORD wr = 0;
        if (!WriteFile(h, data + pos, chunk, &wr, nullptr) || wr != chunk) return false;
        pos += wr;
    }
    return true;
}

std::wstring join_out_path(const std::wstring& out_dir, std::wstring_view rel) {
    std::wstring dst = out_dir;
    if (!dst.empty() && dst.back() != L'\\' && dst.back() != L'/') dst.push_back(L'\\');
    dst.append(rel);
    return dst;
}

void set_unix_mtime(HANDLE h, int64_t unix_sec) {
    // Bound unix_sec to prevent 64-bit overflow (up to year 3000)
    if (h == INVALID_HANDLE_VALUE || unix_sec <= 0 || unix_sec > 32503680000LL) return;
    uint64_t win_ticks = (static_cast<uint64_t>(unix_sec) + 11644473600ULL) * 10000000ULL;
    FILETIME ft{};
    ft.dwLowDateTime = static_cast<DWORD>(win_ticks & 0xFFFFFFFFULL);
    ft.dwHighDateTime = static_cast<DWORD>(win_ticks >> 32);
    SetFileTime(h, nullptr, nullptr, &ft);
}

std::wstring derive_single_output_name(const NativeRequest& req, std::wstring_view default_fallback) {
    std::wstring base = req.original_stem;
    if (base.empty()) {
        size_t sl = req.primary_path.find_last_of(L"\\/");
        base = (sl == std::wstring::npos) ? req.primary_path : req.primary_path.substr(sl + 1);
    }
    auto ieq = [](std::wstring_view a, std::wstring_view b) {
        if (a.size() != b.size()) return false;
        for (size_t i = 0; i < a.size(); ++i) {
            wchar_t ca = (a[i] >= L'A' && a[i] <= L'Z') ? static_cast<wchar_t>(a[i] + 32) : a[i];
            wchar_t cb = (b[i] >= L'A' && b[i] <= L'Z') ? static_cast<wchar_t>(b[i] + 32) : b[i];
            if (ca != cb) return false;
        }
        return true;
    };
    auto iends = [&](std::wstring_view s, std::wstring_view suf) {
        return s.size() > suf.size() && ieq(s.substr(s.size() - suf.size()), suf);
    };

    if (iends(base, L".tgz") || iends(base, L".tbz") || iends(base, L".txz")) {
        base = base.substr(0, base.size() - 4) + L".tar";
    } else if (iends(base, L".tbz2") || iends(base, L".tzst")) {
        base = base.substr(0, base.size() - 5) + L".tar";
    } else if (iends(base, L".gz")) {
        base.resize(base.size() - 3);
    } else if (iends(base, L".bz2") || iends(base, L".zst")) {
        base.resize(base.size() - 4);
    } else if (iends(base, L".xz")) {
        base.resize(base.size() - 3);
    }

    std::wstring clean;
    if (!sanitize_extract_relpath(base, clean)) {
        clean = std::wstring(default_fallback);
    }
    return clean;
}

class OffsetSourceSeqInStream final : public ISequentialInStream, public CMyUnknownImp {
    Z7_COM_UNKNOWN_IMP_1(ISequentialInStream)
    Z7_IFACE_COM7_IMP(ISequentialInStream)
public:
    OffsetSourceSeqInStream(const StreamSource& src, uint64_t start_off, uint64_t end_off, const std::atomic<bool>& cancel)
        : src_(src), pos_(start_off), end_(end_off), cancel_(cancel) {}
    uint64_t pos() const { return pos_; }
    bool io_err() const { return io_err_; }
private:
    const StreamSource& src_;
    uint64_t pos_ = 0;
    uint64_t end_ = 0;
    const std::atomic<bool>& cancel_;
    bool io_err_ = false;
};

Z7_COM7F_IMF(OffsetSourceSeqInStream::Read(void* data, UInt32 size, UInt32* processedSize)) {
    if (cancel_.load(std::memory_order_relaxed)) {
        if (processedSize) *processedSize = 0;
        return E_ABORT;
    }
    if (pos_ >= end_ || size == 0) {
        if (processedSize) *processedSize = 0;
        return S_OK;
    }
    size_t want = static_cast<size_t>(std::min<uint64_t>(size, end_ - pos_));
    size_t got = 0;
    if (!src_.read_at(pos_, static_cast<uint8_t*>(data), want, got)) {
        io_err_ = true;
        if (processedSize) *processedSize = 0;
        return E_FAIL;
    }
    pos_ += got;
    if (processedSize) *processedSize = static_cast<UInt32>(got);
    return S_OK;
}

class SimpleFileOutStream final : public ISequentialOutStream, public CMyUnknownImp {
    Z7_COM_UNKNOWN_IMP_1(ISequentialOutStream)
    Z7_IFACE_COM7_IMP(ISequentialOutStream)
public:
    SimpleFileOutStream(HANDLE h, bool do_crc, const std::atomic<bool>& cancel)
        : h_(h), do_crc_(do_crc), cancel_(cancel) {}
    uint64_t written() const { return total_; }
    uint32_t crc() const { return crc_; }
    bool io_err() const { return io_err_; }
private:
    HANDLE h_ = INVALID_HANDLE_VALUE;
    bool do_crc_ = false;
    const std::atomic<bool>& cancel_;
    uint64_t total_ = 0;
    uint32_t crc_ = 0;
    bool io_err_ = false;
};

Z7_COM7F_IMF(SimpleFileOutStream::Write(const void* data, UInt32 size, UInt32* processedSize)) {
    if (cancel_.load(std::memory_order_relaxed)) {
        if (processedSize) *processedSize = 0;
        return E_ABORT;
    }
    if (size > 0) {
        if (do_crc_) crc_ = libdeflate_crc32(crc_, data, size);
        if (!write_all(h_, static_cast<const uint8_t*>(data), size)) {
            io_err_ = true;
            if (processedSize) *processedSize = 0;
            return E_FAIL;
        }
        total_ += size;
    }
    if (processedSize) *processedSize = size;
    return S_OK;
}

// ---------------- TAR Extractor ----------------
bool parse_tar_num(const uint8_t* p, size_t len, uint64_t& out_val) {
    out_val = 0;
    if (len == 0) return false;
    if ((p[0] & 0x80U) != 0) {
        // GNU base-256: 0xFF indicates negative (reject for sizes/offsets), 0x80 positive
        if (p[0] == 0xFFU) return false;
        uint64_t v = p[0] & 0x7FU;
        for (size_t i = 1; i < len; ++i) {
            if (v > (UINT64_MAX >> 8)) return false;  // High-byte overflow
            v = (v << 8) | p[i];
        }
        out_val = v;
        return true;
    }
    size_t i = 0;
    while (i < len && (p[i] == ' ' || p[i] == '\0')) ++i;
    uint64_t v = 0;
    while (i < len && p[i] >= '0' && p[i] <= '7') {
        if (v > (UINT64_MAX >> 3)) return false;
        v = (v << 3) | static_cast<uint64_t>(p[i] - '0');
        ++i;
    }
    while (i < len && (p[i] == ' ' || p[i] == '\0')) ++i;
    if (i < len) return false;  // Reject non-octal garbage in numeric field
    out_val = v;
    return true;
}

bool verify_tar_block_checksum(const uint8_t* blk) {
    uint32_t stored = 0;
    bool saw = false;
    for (size_t i = 148; i < 156; ++i) {
        uint8_t c = blk[i];
        if (c >= '0' && c <= '7') {
            stored = (stored << 3) | static_cast<uint32_t>(c - '0');
            saw = true;
        } else if (c == ' ' || c == '\0') {
            if (saw) break;
        } else {
            return false;  // Reject non-octal garbage in checksum field
        }
    }
    if (!saw) return false;
    uint32_t usum = 0;
    int32_t ssum = 0;
    for (size_t i = 0; i < 512; ++i) {
        uint8_t v = (i >= 148 && i < 156) ? static_cast<uint8_t>(' ') : blk[i];
        usum += v;
        ssum += static_cast<int8_t>(v);
    }
    return usum >= 256 && (stored == usum || (ssum >= 0 && stored == static_cast<uint32_t>(ssum)));
}

void parse_pax_records(std::string_view data, std::string& out_path, int64_t& out_size) {
    size_t pos = 0;
    while (pos < data.size()) {
        size_t sp = data.find(' ', pos);
        if (sp == std::string_view::npos || sp == pos) break;
        size_t avail = data.size() - pos;
        size_t rec_len = 0;
        bool len_ok = true;
        for (size_t k = pos; k < sp; ++k) {
            if (data[k] < '0' || data[k] > '9') { len_ok = false; break; }
            size_t digit = static_cast<size_t>(data[k] - '0');
            if (rec_len > (avail - digit) / 10) { len_ok = false; break; }
            rec_len = rec_len * 10 + digit;
        }
        size_t prefix_len = (sp - pos) + 1;  // length digits + space
        if (!len_ok || rec_len <= prefix_len || rec_len > avail) break;

        std::string_view kv = data.substr(sp + 1, rec_len - prefix_len);
        if (!kv.empty() && kv.back() == '\n') kv.remove_suffix(1);
        size_t eq = kv.find('=');
        if (eq != std::string_view::npos) {
            std::string_view key = kv.substr(0, eq);
            std::string_view val = kv.substr(eq + 1);
            if (key == "path") {
                out_path.assign(val);
            } else if (key == "size") {
                uint64_t sz = 0;
                bool ok = !val.empty();
                constexpr uint64_t MAX_PAX_SZ = static_cast<uint64_t>(std::numeric_limits<int64_t>::max());
                for (char ch : val) {
                    if (ch < '0' || ch > '9') { ok = false; break; }
                    uint64_t d = static_cast<uint64_t>(ch - '0');
                    if (sz > (MAX_PAX_SZ - d) / 10ULL) { ok = false; break; }
                    sz = sz * 10ULL + d;
                }
                if (ok) out_size = static_cast<int64_t>(sz);
            }
        }
        pos += rec_len;  // Strictly increases because rec_len > prefix_len >= 2
    }
}

NativeExtractResult extract_tar(
    const StreamSource& src, uint64_t base_off, uint64_t file_size,
    const std::wstring& out_dir, const std::atomic<bool>& cancel
) {
    NativeExtractResult res;
    if (!ensure_dir_recursive(out_dir)) {
        res.status = NativeStatus::IoError;
        res.error_msg = L"Failed to create output dir";
        return res;
    }

    uint64_t pos = base_off;
    std::string next_long_name;
    int64_t next_pax_size = -1;
    uint64_t extracted = 0;
    bool saw_header = false;
    std::vector<uint8_t> copy_buf(262144);

    while (pos < file_size) {
        if (cancel.load(std::memory_order_relaxed)) {
            res.status = NativeStatus::Cancelled;
            return res;
        }
        if (file_size - pos < 512ULL) {
            res.status = NativeStatus::ArchiveError;
            res.error_msg = L"Truncated TAR trailing block";
            return res;
        }
        uint8_t blk[512]{};
        size_t got = 0;
        if (!src.read_at(pos, blk, 512, got)) {
            res.status = NativeStatus::IoError;
            res.error_msg = L"Failed to read TAR header";
            return res;
        }
        if (got < 512) {
            res.status = NativeStatus::ArchiveError;
            res.error_msg = L"Unexpected EOF in TAR header";
            return res;
        }
        pos += 512ULL;

        bool all_zero = true;
        for (uint8_t b : blk) {
            if (b != 0) { all_zero = false; break; }
        }
        if (all_zero) {
            if (saw_header) break;  // Standard TAR EOF marker
            res.status = NativeStatus::ArchiveError;
            res.error_msg = L"Empty/invalid TAR header";
            return res;
        }

        if (!verify_tar_block_checksum(blk)) {
            res.status = NativeStatus::ArchiveError;
            res.error_msg = L"Invalid TAR header checksum";
            return res;
        }
        saw_header = true;

        char typeflag = static_cast<char>(blk[156]);
        uint64_t hdr_size = 0;
        if (!parse_tar_num(blk + 124, 12, hdr_size)) {
            res.status = NativeStatus::ArchiveError;
            res.error_msg = L"Invalid TAR entry size";
            return res;
        }
        bool is_meta_hdr = (typeflag == 'L' || typeflag == 'K' || typeflag == 'x' || typeflag == 'g');
        uint64_t size = (!is_meta_hdr && next_pax_size >= 0) ? static_cast<uint64_t>(next_pax_size) : hdr_size;

        uint64_t mtime_u = 0;
        int64_t mtime = parse_tar_num(blk + 136, 12, mtime_u) ? static_cast<int64_t>(std::min<uint64_t>(mtime_u, 32503680000ULL)) : 0;

        if (size > file_size - pos || size > UINT64_MAX - 511ULL) {
            res.status = NativeStatus::ArchiveError;
            res.error_msg = L"Truncated TAR entry";
            return res;
        }
        uint64_t padded = (size + 511ULL) & ~511ULL;
        uint64_t next_pos = 0;
        if (!checked_add_u64(pos, padded, next_pos) || next_pos > file_size) {
            // Allow final unpadded entry only if exact size fits and no extra block exists
            if (pos + size <= file_size) {
                next_pos = file_size;
            } else {
                res.status = NativeStatus::ArchiveError;
                res.error_msg = L"Truncated TAR entry padding";
                return res;
            }
        }

        if (is_meta_hdr) {
            if ((typeflag == 'L' || typeflag == 'x') && size <= 1024ULL * 1024ULL) {
                std::string meta(static_cast<size_t>(size), '\0');
                size_t mg = 0;
                if (size > 0 && (!src.read_at(pos, reinterpret_cast<uint8_t*>(meta.data()), meta.size(), mg) || mg != meta.size())) {
                    res.status = NativeStatus::IoError;
                    return res;
                }
                while (!meta.empty() && meta.back() == '\0') meta.pop_back();
                if (typeflag == 'L') {
                    next_long_name = std::move(meta);
                } else if (typeflag == 'x') {
                    parse_pax_records(meta, next_long_name, next_pax_size);
                }
            }
            pos = next_pos;
            continue;
        }

        std::string raw_name;
        if (!next_long_name.empty()) {
            raw_name = std::move(next_long_name);
            next_long_name.clear();
        } else {
            size_t nlen = 0;
            while (nlen < 100 && blk[nlen] != 0) ++nlen;
            std::string name_part(reinterpret_cast<const char*>(blk), nlen);
            // Strictly match POSIX ustar ("ustar\0"), NOT OldGNU ("ustar  \0") where offset 345 is atime!
            if (std::memcmp(blk + 257, "ustar\0", 6) == 0 && blk[345] != 0) {
                size_t plen = 0;
                while (plen < 155 && blk[345 + plen] != 0) ++plen;
                raw_name.assign(reinterpret_cast<const char*>(blk + 345), plen);
                if (!raw_name.empty() && raw_name.back() != '/') raw_name.push_back('/');
                raw_name.append(name_part);
            } else {
                raw_name = std::move(name_part);
            }
        }
        next_pax_size = -1;

        std::wstring wname = utf8_or_acp_to_wide(raw_name, true);
        std::wstring clean_rel;
        bool safe = sanitize_extract_relpath(wname, clean_rel);

        bool is_reg = (typeflag == '\0' || typeflag == '0' || typeflag == '7');
        bool is_dir_entry = (typeflag == '5') || (is_reg && !raw_name.empty() && raw_name.back() == '/');

        if (is_dir_entry) {
            if (safe) {
                std::wstring dpath = join_out_path(out_dir, clean_rel);
                if (!ensure_dir_recursive(dpath)) {
                    res.status = NativeStatus::IoError;
                    res.error_msg = L"Failed to create TAR directory";
                    return res;
                }
            }
            pos = next_pos;
            continue;
        }

        if (is_reg) {
            if (safe) {
                std::wstring fpath = join_out_path(out_dir, clean_rel);
                size_t sl = fpath.find_last_of(L"\\/");
                if (sl != std::wstring::npos && !ensure_dir_recursive(fpath.substr(0, sl))) {
                    res.status = NativeStatus::IoError;
                    res.error_msg = L"Failed to create TAR parent directory";
                    return res;
                }
                HandleGuard hOut(CreateFileW(to_long_path(fpath).c_str(), GENERIC_WRITE, 0, nullptr,
                                             CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr));
                if (hOut.h == INVALID_HANDLE_VALUE) {
                    res.status = NativeStatus::IoError;
                    res.error_msg = L"Failed to create TAR output file";
                    return res;
                }
                uint64_t rem = size;
                uint64_t rpos = pos;
                bool io_ok = true;
                while (rem > 0) {
                    if (cancel.load(std::memory_order_relaxed)) {
                        hOut.reset();
                        DeleteFileW(to_long_path(fpath).c_str());
                        res.status = NativeStatus::Cancelled;
                        return res;
                    }
                    size_t chunk = static_cast<size_t>(std::min<uint64_t>(rem, copy_buf.size()));
                    size_t rg = 0;
                    if (!src.read_at(rpos, copy_buf.data(), chunk, rg) || rg != chunk ||
                        !write_all(hOut.h, copy_buf.data(), chunk)) {
                        io_ok = false;
                        break;
                    }
                    rpos += chunk;
                    rem -= chunk;
                }
                if (io_ok) set_unix_mtime(hOut.h, mtime);
                hOut.reset();
                if (!io_ok) {
                    DeleteFileW(to_long_path(fpath).c_str());
                    res.status = NativeStatus::IoError;
                    return res;
                }
                ++extracted;
            }
        }
        // Symlinks ('2'), hardlinks ('1'), devices/FIFOs ('3','4','6') are safely skipped
        pos = next_pos;
    }

    if (!saw_header) {
        res.status = NativeStatus::ArchiveError;
        res.error_msg = L"No valid TAR headers found";
        return res;
    }
    res.status = NativeStatus::Ok;
    res.files_extracted = extracted;
    return res;
}

// Buffered NUL-terminated C-string reader for GZIP FNAME / FCOMMENT (avoids 1-byte syscall DoS)
bool read_gzip_cstr_buffered(
    const StreamSource& src, uint64_t& p, uint64_t file_size, const std::atomic<bool>& cancel,
    std::string* out_capture, size_t max_capture
) {
    constexpr size_t MAX_SCAN = 1024ULL * 1024ULL;
    uint8_t buf[4096]{};
    size_t scanned = 0;
    while (p < file_size && scanned < MAX_SCAN) {
        if (cancel.load(std::memory_order_relaxed)) return false;
        size_t want = static_cast<size_t>(std::min<uint64_t>({sizeof(buf), file_size - p, MAX_SCAN - scanned}));
        size_t got = 0;
        if (!src.read_at(p, buf, want, got) || got == 0) return false;
        for (size_t i = 0; i < got; ++i) {
            if (buf[i] == 0) {
                if (out_capture && out_capture->size() < max_capture) {
                    size_t take = std::min<size_t>(i, max_capture - out_capture->size());
                    out_capture->append(reinterpret_cast<const char*>(buf), take);
                }
                p += static_cast<uint64_t>(i) + 1ULL;
                return true;
            }
        }
        if (out_capture && out_capture->size() < max_capture) {
            size_t take = std::min<size_t>(got, max_capture - out_capture->size());
            out_capture->append(reinterpret_cast<const char*>(buf), take);
        }
        p += static_cast<uint64_t>(got);
        scanned += got;
    }
    return false;
}

bool is_all_zero_bytes(const uint8_t* p, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        if (p[i] != 0) return false;
    }
    return true;
}

bool is_all_zero_stream_range(const StreamSource& src, uint64_t start, uint64_t end, const std::atomic<bool>& cancel) {
    uint8_t buf[4096]{};
    uint64_t p = start;
    while (p < end) {
        if (cancel.load(std::memory_order_relaxed)) return false;
        size_t want = static_cast<size_t>(std::min<uint64_t>(sizeof(buf), end - p));
        size_t got = 0;
        if (!src.read_at(p, buf, want, got) || got != want) return false;
        if (!is_all_zero_bytes(buf, got)) return false;
        p += got;
    }
    return true;
}

// ---------------- GZIP Extractor (libdeflate fast path + streaming multi-member) ----------------
NativeExtractResult extract_gzip(
    const StreamSource& src, const NativeRequest& req, uint64_t file_size,
    const std::wstring& out_dir, const std::atomic<bool>& cancel
) {
    NativeExtractResult res;
    uint64_t base = req.payload_offset;
    if (file_size <= base || file_size - base < 18ULL) {
        res.status = NativeStatus::ArchiveError;
        res.error_msg = L"Truncated GZIP stream";
        return res;
    }

    uint8_t hdr[10]{};
    size_t hgot = 0;
    if (!src.read_at(base, hdr, 10, hgot) || hgot != 10 || hdr[0] != 0x1F || hdr[1] != 0x8B || hdr[2] != 0x08) {
        res.status = NativeStatus::ArchiveError;
        res.error_msg = L"Invalid GZIP header";
        return res;
    }
    uint8_t flg = hdr[3];
    int64_t mtime = static_cast<int64_t>(
        static_cast<uint32_t>(hdr[4]) | (static_cast<uint32_t>(hdr[5]) << 8) |
        (static_cast<uint32_t>(hdr[6]) << 16) | (static_cast<uint32_t>(hdr[7]) << 24)
    );
    uint64_t p = base + 10ULL;
    if (flg & 0x04) {
        uint8_t xl[2]{};
        size_t g = 0;
        if (!src.read_at(p, xl, 2, g) || g != 2) { res.status = NativeStatus::ArchiveError; return res; }
        uint64_t xlen = static_cast<uint16_t>(xl[0]) | (static_cast<uint16_t>(xl[1]) << 8);
        if (!checked_add_u64(p, 2ULL + xlen, p) || p > file_size) { res.status = NativeStatus::ArchiveError; return res; }
    }
    std::wstring out_name;
    if (flg & 0x08) {
        std::string fname;
        if (!read_gzip_cstr_buffered(src, p, file_size, cancel, &fname, 512)) {
            res.status = cancel.load(std::memory_order_relaxed) ? NativeStatus::Cancelled : NativeStatus::ArchiveError;
            return res;
        }
        if (!fname.empty()) {
            std::wstring w = utf8_or_acp_to_wide(fname, true);
            size_t sl = w.find_last_of(L"\\/");
            if (sl != std::wstring::npos) w = w.substr(sl + 1);
            std::wstring clean;
            if (sanitize_extract_relpath(w, clean)) out_name = clean;
        }
    }
    if (out_name.empty()) {
        out_name = derive_single_output_name(req, L"payload.out");
    }

    if (!ensure_dir_recursive(out_dir)) {
        res.status = NativeStatus::IoError;
        return res;
    }
    std::wstring dst = join_out_path(out_dir, out_name);

    uint64_t comp_total = file_size - base;
    // Fast single-pass libdeflate path for files <= 32 MB compressed
    if (comp_total <= 32ULL * 1024 * 1024) {
        std::vector<uint8_t> comp(static_cast<size_t>(comp_total));
        size_t got = 0;
        if (src.read_at(base, comp.data(), comp.size(), got) && got == comp.size()) {
            LibdeflateGuard decomp;
            if (decomp.ptr) {
                HandleGuard hOut(CreateFileW(to_long_path(dst).c_str(), GENERIC_WRITE, 0, nullptr,
                                             CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr));
                if (hOut.h == INVALID_HANDLE_VALUE) {
                    res.status = NativeStatus::IoError;
                    return res;
                }
                size_t in_off = 0;
                bool fast_ok = true;
                bool need_stream_fallback = false;
                bool io_err = false;
                while (in_off < comp.size()) {
                    if (cancel.load(std::memory_order_relaxed)) { fast_ok = false; break; }
                    size_t rem = comp.size() - in_off;
                    if (rem < 18) {
                        if (in_off > 0 && is_all_zero_bytes(comp.data() + in_off, rem)) break;
                        fast_ok = false;
                        break;
                    }
                    if (comp[in_off] != 0x1F || comp[in_off + 1] != 0x8B) {
                        if (in_off > 0 && is_all_zero_bytes(comp.data() + in_off, rem)) break;
                        fast_ok = false;
                        break;
                    }
                    size_t est = 0;
                    if (in_off == 0) {
                        uint32_t isize = static_cast<uint32_t>(comp[comp.size() - 4]) |
                                         (static_cast<uint32_t>(comp[comp.size() - 3]) << 8) |
                                         (static_cast<uint32_t>(comp[comp.size() - 2]) << 16) |
                                         (static_cast<uint32_t>(comp[comp.size() - 1]) << 24);
                        est = std::clamp<size_t>(isize, 4096, 64ULL * 1024 * 1024);
                    } else {
                        est = std::clamp<size_t>(rem * 4, 4096, 64ULL * 1024 * 1024);
                    }
                    std::vector<uint8_t> out_buf(est);
                    size_t actual_in = 0;
                    size_t actual_out = 0;
                    libdeflate_result lr = libdeflate_gzip_decompress_ex(
                        decomp.ptr, comp.data() + in_off, rem,
                        out_buf.data(), out_buf.size(), &actual_in, &actual_out
                    );
                    while (lr == LIBDEFLATE_INSUFFICIENT_SPACE && out_buf.size() < 64ULL * 1024 * 1024) {
                        out_buf.resize(std::min<size_t>(out_buf.size() * 2, 64ULL * 1024 * 1024));
                        lr = libdeflate_gzip_decompress_ex(
                            decomp.ptr, comp.data() + in_off, rem,
                            out_buf.data(), out_buf.size(), &actual_in, &actual_out
                        );
                    }
                    if (lr == LIBDEFLATE_INSUFFICIENT_SPACE) {
                        fast_ok = false;
                        need_stream_fallback = true;
                        break;
                    }
                    if (lr != LIBDEFLATE_SUCCESS || actual_in == 0) {
                        fast_ok = false;
                        break;
                    }
                    if (actual_out > 0 && !write_all(hOut.h, out_buf.data(), actual_out)) {
                        fast_ok = false;
                        io_err = true;
                        break;
                    }
                    in_off += actual_in;
                }
                if (fast_ok) set_unix_mtime(hOut.h, mtime);
                hOut.reset();
                if (fast_ok) {
                    res.status = NativeStatus::Ok;
                    res.files_extracted = 1;
                    return res;
                }
                DeleteFileW(to_long_path(dst).c_str());
                if (cancel.load(std::memory_order_relaxed)) {
                    res.status = NativeStatus::Cancelled;
                    return res;
                }
                if (io_err) {
                    res.status = NativeStatus::IoError;
                    res.error_msg = L"GZIP write failed";
                    return res;
                }
                if (!need_stream_fallback) {
                    res.status = NativeStatus::ArchiveError;
                    res.error_msg = L"Corrupt or truncated GZIP stream";
                    return res;
                }
            }
        }
    }

    // Streaming fallback via 7-Zip Deflate decoder (handles > 64 MB uncompressed .gz files)
    HandleGuard hOut(CreateFileW(to_long_path(dst).c_str(), GENERIC_WRITE, 0, nullptr,
                                 CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (hOut.h == INVALID_HANDLE_VALUE) {
        res.status = NativeStatus::IoError;
        return res;
    }

    uint64_t mpos = base;
    bool stream_ok = true;
    bool io_err = false;
    int members = 0;
    while (mpos < file_size) {
        if (cancel.load(std::memory_order_relaxed)) { stream_ok = false; break; }
        uint64_t rem = file_size - mpos;
        if (rem < 18ULL) {
            uint8_t tail_chk[18]{};
            size_t tg = 0;
            if (members > 0 && src.read_at(mpos, tail_chk, static_cast<size_t>(rem), tg) &&
                tg == rem && is_all_zero_bytes(tail_chk, tg)) {
                break;
            }
            stream_ok = false;
            break;
        }
        uint8_t mh[10]{};
        size_t g = 0;
        if (!src.read_at(mpos, mh, 10, g) || g != 10) { io_err = true; stream_ok = false; break; }
        if (mh[0] != 0x1F || mh[1] != 0x8B || mh[2] != 0x08) {
            if (members > 0 && is_all_zero_bytes(mh, 10) && is_all_zero_stream_range(src, mpos + 10ULL, file_size, cancel)) {
                break;
            }
            stream_ok = false;
            break;
        }
        uint8_t mf = mh[3];
        if ((mf & 0xE0U) != 0) { stream_ok = false; break; }  // RFC 1952 reserved flags must be zero
        uint64_t dp = mpos + 10ULL;
        if (mf & 0x04) {
            uint8_t xl[2]{};
            if (!src.read_at(dp, xl, 2, g) || g != 2) { stream_ok = false; break; }
            uint64_t xlen = static_cast<uint16_t>(xl[0]) | (static_cast<uint16_t>(xl[1]) << 8);
            if (!checked_add_u64(dp, 2ULL + xlen, dp) || dp >= file_size) { stream_ok = false; break; }
        }
        if ((mf & 0x08) && !read_gzip_cstr_buffered(src, dp, file_size, cancel, nullptr, 0)) { stream_ok = false; break; }
        if ((mf & 0x10) && !read_gzip_cstr_buffered(src, dp, file_size, cancel, nullptr, 0)) { stream_ok = false; break; }
        if (mf & 0x02) {
            if (!checked_add_u64(dp, 2ULL, dp)) { stream_ok = false; break; }
        }
        if (dp >= file_size) { stream_ok = false; break; }

        auto* raw_in = new OffsetSourceSeqInStream(src, dp, file_size, cancel);
        CMyComPtr<ISequentialInStream> in_st(raw_in);
        SimpleFileOutStream* sink = new SimpleFileOutStream(hOut.h, true, cancel);
        CMyComPtr<ISequentialOutStream> out_st(sink);
        auto* raw_coder = new NCompress::NDeflate::NDecoder::CCOMCoder();
        CMyComPtr<ICompressCoder> coder(raw_coder);
        HRESULT hr = coder->Code(in_st, out_st, nullptr, nullptr, nullptr);
        if (sink->io_err() || raw_in->io_err()) { io_err = true; stream_ok = false; break; }
        if (hr != S_OK) { stream_ok = false; break; }
        uint64_t consumed = raw_coder->GetInputProcessedSize();
        uint64_t trl_off = 0;
        if (!checked_add_u64(dp, consumed, trl_off) || trl_off > file_size || file_size - trl_off < 8ULL) {
            stream_ok = false;
            break;
        }
        uint8_t trl[8]{};
        if (!src.read_at(trl_off, trl, 8, g) || g != 8) { io_err = true; stream_ok = false; break; }
        uint32_t exp_crc = static_cast<uint32_t>(trl[0]) | (static_cast<uint32_t>(trl[1]) << 8) |
                           (static_cast<uint32_t>(trl[2]) << 16) | (static_cast<uint32_t>(trl[3]) << 24);
        uint32_t exp_sz = static_cast<uint32_t>(trl[4]) | (static_cast<uint32_t>(trl[5]) << 8) |
                          (static_cast<uint32_t>(trl[6]) << 16) | (static_cast<uint32_t>(trl[7]) << 24);
        if (sink->crc() != exp_crc || static_cast<uint32_t>(sink->written() & 0xFFFFFFFFULL) != exp_sz) {
            stream_ok = false;
            break;
        }
        mpos = trl_off + 8ULL;
        ++members;
    }

    if (stream_ok && members > 0) set_unix_mtime(hOut.h, mtime);
    hOut.reset();
    if (!stream_ok || members == 0) {
        DeleteFileW(to_long_path(dst).c_str());
        if (cancel.load(std::memory_order_relaxed)) res.status = NativeStatus::Cancelled;
        else if (io_err) res.status = NativeStatus::IoError;
        else res.status = NativeStatus::ArchiveError;
        res.error_msg = L"GZIP decompression failed";
        return res;
    }
    res.status = NativeStatus::Ok;
    res.files_extracted = 1;
    return res;
}

// ---------------- BZIP2 Extractor (multi-stream pbzip2/lbzip2 aware) ----------------
NativeExtractResult extract_bzip2(
    const StreamSource& src, const NativeRequest& req, uint64_t file_size,
    const std::wstring& out_dir, const std::atomic<bool>& cancel
) {
    NativeExtractResult res;
    if (!ensure_dir_recursive(out_dir)) {
        res.status = NativeStatus::IoError;
        return res;
    }
    std::wstring dst = join_out_path(out_dir, derive_single_output_name(req, L"payload.out"));

    HandleGuard hOut(CreateFileW(to_long_path(dst).c_str(), GENERIC_WRITE, 0, nullptr,
                                 CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (hOut.h == INVALID_HANDLE_VALUE) {
        res.status = NativeStatus::IoError;
        return res;
    }

    auto* raw_in = new OffsetSourceSeqInStream(src, req.payload_offset, file_size, cancel);
    CMyComPtr<ISequentialInStream> in_st(raw_in);
    SimpleFileOutStream* sink = new SimpleFileOutStream(hOut.h, false, cancel);
    CMyComPtr<ISequentialOutStream> out_st(sink);
    auto* raw_bz = new NCompress::NBZip2::CDecoder();
    raw_bz->Base.DecodeAllStreams = true;  // Decode concatenated / pbzip2 / lbzip2 multi-stream .bz2
    CMyComPtr<ICompressCoder> coder(raw_bz);
    HRESULT hr = coder->Code(in_st, out_st, nullptr, nullptr, nullptr);
    hOut.reset();

    if (cancel.load(std::memory_order_relaxed)) {
        DeleteFileW(to_long_path(dst).c_str());
        res.status = NativeStatus::Cancelled;
        return res;
    }
    if (sink->io_err() || raw_in->io_err()) {
        DeleteFileW(to_long_path(dst).c_str());
        res.status = NativeStatus::IoError;
        res.error_msg = L"BZIP2 I/O failed";
        return res;
    }
    if (hr != S_OK || raw_bz->Base.NeedMoreInput) {
        DeleteFileW(to_long_path(dst).c_str());
        res.status = NativeStatus::ArchiveError;
        res.error_msg = L"BZIP2 decompression failed";
        return res;
    }
    res.status = NativeStatus::Ok;
    res.files_extracted = 1;
    return res;
}

// ---------------- XZ Extractor ----------------
NativeExtractResult extract_xz(
    const StreamSource& src, const NativeRequest& req, uint64_t file_size,
    const std::wstring& out_dir, const std::atomic<bool>& cancel
) {
    NativeExtractResult res;
    if (!ensure_dir_recursive(out_dir)) {
        res.status = NativeStatus::IoError;
        return res;
    }
    std::wstring dst = join_out_path(out_dir, derive_single_output_name(req, L"payload.out"));

    HandleGuard hOut(CreateFileW(to_long_path(dst).c_str(), GENERIC_WRITE, 0, nullptr,
                                 CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (hOut.h == INVALID_HANDLE_VALUE) {
        res.status = NativeStatus::IoError;
        return res;
    }

    CXzUnpacker xz;
    XzUnpacker_Construct(&xz, &kStreamCappedAlloc);
    struct XzGuard {
        CXzUnpacker* p;
        ~XzGuard() { XzUnpacker_Free(p); }
    } xz_guard{&xz};
    XzUnpacker_Init(&xz);

    std::vector<uint8_t> in_buf(131072);
    std::vector<uint8_t> out_buf(262144);
    uint64_t rpos = req.payload_offset;
    size_t in_pos = 0;
    size_t in_size = 0;
    bool ok = true;
    bool io_err = false;

    while (true) {
        if (cancel.load(std::memory_order_relaxed)) { ok = false; break; }
        if (in_pos == in_size && rpos < file_size) {
            size_t want = static_cast<size_t>(std::min<uint64_t>(in_buf.size(), file_size - rpos));
            size_t got = 0;
            if (!src.read_at(rpos, in_buf.data(), want, got) || got == 0) {
                io_err = true;
                ok = false;
                break;
            }
            rpos += got;
            in_pos = 0;
            in_size = got;
        }
        bool src_fin = (rpos >= file_size);
        SizeT src_len = in_size - in_pos;
        SizeT dst_len = out_buf.size();
        ECoderStatus status = CODER_STATUS_NOT_SPECIFIED;
        SRes sres = XzUnpacker_Code(&xz, out_buf.data(), &dst_len, in_buf.data() + in_pos, &src_len,
                                    src_fin ? 1 : 0, CODER_FINISH_ANY, &status);
        in_pos += src_len;
        if (dst_len > 0 && !write_all(hOut.h, out_buf.data(), dst_len)) { io_err = true; ok = false; break; }
        if (sres != SZ_OK) { ok = false; break; }
        if (src_fin && in_pos == in_size && dst_len == 0) {
            if (!XzUnpacker_IsStreamWasFinished(&xz)) ok = false;
            break;
        }
    }

    hOut.reset();

    if (!ok) {
        DeleteFileW(to_long_path(dst).c_str());
        if (cancel.load(std::memory_order_relaxed)) res.status = NativeStatus::Cancelled;
        else if (io_err) res.status = NativeStatus::IoError;
        else res.status = NativeStatus::ArchiveError;
        res.error_msg = L"XZ decompression failed";
        return res;
    }
    res.status = NativeStatus::Ok;
    res.files_extracted = 1;
    return res;
}

// ---------------- ZSTD Extractor ----------------
NativeExtractResult extract_zstd(
    const StreamSource& src, const NativeRequest& req, uint64_t file_size,
    const std::wstring& out_dir, const std::atomic<bool>& cancel
) {
    NativeExtractResult res;
    if (!ensure_dir_recursive(out_dir)) {
        res.status = NativeStatus::IoError;
        return res;
    }
    std::wstring dst = join_out_path(out_dir, derive_single_output_name(req, L"payload.out"));

    HandleGuard hOut(CreateFileW(to_long_path(dst).c_str(), GENERIC_WRITE, 0, nullptr,
                                 CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (hOut.h == INVALID_HANDLE_VALUE) {
        res.status = NativeStatus::IoError;
        return res;
    }

    CZstdDecHandle dec = ZstdDec_Create(&kStreamCappedAlloc, &kStreamCappedAlloc);
    if (!dec) {
        hOut.reset();
        DeleteFileW(to_long_path(dst).c_str());
        res.status = NativeStatus::IoError;
        return res;
    }
    struct ZstdGuard {
        CZstdDecHandle d;
        ~ZstdGuard() { ZstdDec_Destroy(d); }
    } zguard{dec};

    ZstdDec_Init(dec);
    CZstdDecState st{};
    ZstdDecState_Clear(&st);

    std::vector<uint8_t> in_buf(131072);
    uint64_t rpos = req.payload_offset;
    bool ok = true;
    bool io_err = false;
    SRes last_sres = SZ_OK;

    while (true) {
        if (cancel.load(std::memory_order_relaxed)) { ok = false; break; }
        if (st.inPos >= st.inLim && rpos < file_size) {
            size_t want = static_cast<size_t>(std::min<uint64_t>(in_buf.size(), file_size - rpos));
            size_t got = 0;
            if (!src.read_at(rpos, in_buf.data(), want, got) || got == 0) {
                io_err = true;
                ok = false;
                break;
            }
            rpos += got;
            st.inBuf = in_buf.data();
            st.inPos = 0;
            st.inLim = got;
        }
        last_sres = ZstdDec_Decode(dec, &st);
        if (st.needWrite_Size > 0) {
            if (!write_all(hOut.h, st.win + st.wrPos, st.needWrite_Size)) { io_err = true; ok = false; break; }
            st.wrPos += st.needWrite_Size;
            st.needWrite_Size = 0;
        }
        if (last_sres != SZ_OK) { ok = false; break; }
        if (st.status == ZSTD_STATUS_FINISHED_FRAME) {
            if (rpos >= file_size && st.inPos >= st.inLim) break;
        } else if (st.status == ZSTD_STATUS_NEEDS_MORE_INPUT && rpos >= file_size && st.inPos >= st.inLim) {
            break;
        }
    }

    if (ok) {
        CZstdDecResInfo rinfo{};
        ZstdDec_GetResInfo(dec, &st, last_sres, &rinfo);
        if (rinfo.decode_SRes != SZ_OK || rinfo.is_NonFinishedFrame != 0 || rinfo.extraSize != 0 ||
            ZstdDecInfo_GET_NUM_FRAMES(&st.info) == 0) {
            ok = false;
        }
    }

    hOut.reset();

    if (!ok) {
        DeleteFileW(to_long_path(dst).c_str());
        if (cancel.load(std::memory_order_relaxed)) res.status = NativeStatus::Cancelled;
        else if (io_err) res.status = NativeStatus::IoError;
        else res.status = NativeStatus::ArchiveError;
        res.error_msg = L"ZSTD decompression failed";
        return res;
    }
    res.status = NativeStatus::Ok;
    res.files_extracted = 1;
    return res;
}

}  // namespace

NativeExtractResult stream_extract(
    const NativeRequest& req, const std::wstring& out_dir, const std::atomic<bool>& cancel
) {
    init_native_engines();
    NativeExtractResult res;
    try {
        StreamSource src;
        if (!src.open(req)) {
            res.status = NativeStatus::IoError;
            res.error_msg = L"Failed to open archive file or invalid offset";
            return res;
        }
        uint64_t file_size = src.total_size;

        switch (req.format) {
            case NativeFormat::Tar:
                res = extract_tar(src, req.payload_offset, file_size, out_dir, cancel);
                break;
            case NativeFormat::Gzip:
                res = extract_gzip(src, req, file_size, out_dir, cancel);
                break;
            case NativeFormat::Bzip2:
                res = extract_bzip2(src, req, file_size, out_dir, cancel);
                break;
            case NativeFormat::Xz:
                res = extract_xz(src, req, file_size, out_dir, cancel);
                break;
            case NativeFormat::Zstd:
                res = extract_zstd(src, req, file_size, out_dir, cancel);
                break;
            default:
                res.status = NativeStatus::UnsupportedMethod;
                break;
        }
    } catch (const std::bad_alloc&) {
        res.status = NativeStatus::IoError;
        res.error_msg = L"Out of memory during stream extraction";
    }
    return res;
}

}  // namespace autozip::native
