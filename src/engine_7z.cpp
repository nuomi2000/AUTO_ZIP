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
#include <initguid.h>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <mutex>
#include <new>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include "native_engines.h"

#include "../third_party/7zip/CPP/Common/MyCom.h"
#include "../third_party/7zip/CPP/Windows/PropVariant.h"
#include "../third_party/7zip/CPP/7zip/IProgress.h"
#include "../third_party/7zip/CPP/7zip/IStream.h"
#include "../third_party/7zip/CPP/7zip/ICoder.h"
#include "../third_party/7zip/CPP/7zip/IPassword.h"
#include "../third_party/7zip/CPP/7zip/Archive/IArchive.h"
#include "../third_party/7zip/CPP/7zip/Archive/7z/7zHandler.h"

namespace autozip::native {

namespace {

bool safe_seek_u64(uint64_t cur, uint64_t total, int64_t offset, UInt32 origin, uint64_t& out_pos) {
    uint64_t base = 0;
    if (origin == STREAM_SEEK_SET) {
        if (offset < 0) return false;
        out_pos = static_cast<uint64_t>(offset);
        return true;
    } else if (origin == STREAM_SEEK_CUR) {
        base = cur;
    } else if (origin == STREAM_SEEK_END) {
        base = total;
    } else {
        return false;
    }
    if (offset >= 0) {
        return checked_add_u64(base, static_cast<uint64_t>(offset), out_pos);
    }
    // Carefully negate even INT64_MIN without UB
    uint64_t mag = static_cast<uint64_t>(-(offset + 1)) + 1ULL;
    if (mag > base) return false;
    out_pos = base - mag;
    return true;
}

bool is_7z_unsupported_archive(IInArchive* arc) {
    if (!arc) return false;
    NWindows::NCOM::CPropVariant pv;
    if (arc->GetArchiveProperty(kpidErrorFlags, &pv) == S_OK && pv.vt == VT_UI4) {
        if ((pv.ulVal & (kpv_ErrorFlags_UnsupportedMethod | kpv_ErrorFlags_UnsupportedFeature)) != 0) {
            return true;
        }
    }
    return false;
}

struct ProbePick7z {
    UInt32 idx = UINT32_MAX;
    bool has_encrypted = false;
};

ProbePick7z pick_best_7z_probe_item(IInArchive* arc) {
    ProbePick7z res;
    UInt32 num_items = 0;
    if (!arc || arc->GetNumberOfItems(&num_items) != S_OK) return res;

    // Track cumulative unpacked bytes from the start of each solid folder so we pick the
    // cheapest non-zero encrypted item (avoiding 0-byte false positives AND deep solid items).
    std::unordered_map<uint64_t, uint64_t> folder_prefix_bytes;
    uint64_t best_cost = UINT64_MAX;

    for (UInt32 i = 0; i < num_items; ++i) {
        NWindows::NCOM::CPropVariant p_dir, p_anti, p_enc, p_sz, p_blk;
        bool is_dir = (arc->GetProperty(i, kpidIsDir, &p_dir) == S_OK && p_dir.vt == VT_BOOL && p_dir.boolVal != VARIANT_FALSE);
        bool is_anti = (arc->GetProperty(i, kpidIsAnti, &p_anti) == S_OK && p_anti.vt == VT_BOOL && p_anti.boolVal != VARIANT_FALSE);
        if (is_dir || is_anti) continue;

        uint64_t sz = 0;
        if (arc->GetProperty(i, kpidSize, &p_sz) == S_OK) {
            if (p_sz.vt == VT_UI8) sz = p_sz.uhVal.QuadPart;
            else if (p_sz.vt == VT_UI4) sz = p_sz.ulVal;
        }
        uint64_t blk_id = static_cast<uint64_t>(i) | (1ULL << 63);  // Unique fallback if kpidBlock unavailable
        if (arc->GetProperty(i, kpidBlock, &p_blk) == S_OK) {
            if (p_blk.vt == VT_UI4) blk_id = p_blk.ulVal;
            else if (p_blk.vt == VT_UI8) blk_id = p_blk.uhVal.QuadPart;
        }

        uint64_t& cum = folder_prefix_bytes[blk_id];
        uint64_t next_cum = 0;
        cum = checked_add_u64(cum, sz, next_cum) ? next_cum : UINT64_MAX;

        bool is_enc = (arc->GetProperty(i, kpidEncrypted, &p_enc) == S_OK && p_enc.vt == VT_BOOL && p_enc.boolVal != VARIANT_FALSE);
        if (!is_enc) continue;
        res.has_encrypted = true;
        if (sz == 0) continue;  // Never probe 0-byte items (7-Zip skips decoder.Decode() on empty items!)

        if (cum < best_cost) {
            best_cost = cum;
            res.idx = i;
        }
    }
    return res;
}

// Zero-copy multi-volume + base-offset IInStream for 7z archives.
// Transparently handles:
//   - payload_offset > 0 (e.g., 5 MB MP4/PNG/MKV/AVI/PDF cover + trailing 7z) with ZERO disk copy
//   - multi-volume .7z.000/.001/.002 and disguised .7z.001.jpg/.002.png with ZERO hardlinks/renames
class MultiVolumeOffsetInStream final : public IInStream, public IStreamGetSize, public CMyUnknownImp {
    Z7_COM_UNKNOWN_IMP_3(ISequentialInStream, IInStream, IStreamGetSize)
    Z7_IFACE_COM7_IMP(ISequentialInStream)
    Z7_IFACE_COM7_IMP(IInStream)
    Z7_IFACE_COM7_IMP(IStreamGetSize)
public:

    struct Part {
        HANDLE h = INVALID_HANDLE_VALUE;
        uint64_t size = 0;
        uint64_t virt_start = 0;
    };

    ~MultiVolumeOffsetInStream() {
        for (auto& p : parts_) {
            if (p.h != INVALID_HANDLE_VALUE) CloseHandle(p.h);
        }
    }

    bool open(const std::vector<std::wstring>& paths, uint64_t base_offset) {
        base_offset_ = base_offset;
        uint64_t raw_total = 0;
        parts_.reserve(paths.size());
        for (const auto& p : paths) {
            HANDLE h = CreateFileW(to_long_path(p).c_str(), GENERIC_READ,
                                   FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                   nullptr, OPEN_EXISTING, FILE_FLAG_RANDOM_ACCESS, nullptr);
            if (h == INVALID_HANDLE_VALUE) return false;
            LARGE_INTEGER fsz{};
            if (!GetFileSizeEx(h, &fsz) || fsz.QuadPart < 0) {
                CloseHandle(h);
                return false;
            }
            uint64_t sz = static_cast<uint64_t>(fsz.QuadPart);
            uint64_t next_total = 0;
            if (!checked_add_u64(raw_total, sz, next_total)) {
                CloseHandle(h);
                return false;
            }
            parts_.push_back({h, sz, raw_total});
            raw_total = next_total;
        }
        if (raw_total <= base_offset_) return false;
        total_virt_size_ = raw_total - base_offset_;
        pos_ = 0;
        io_err_ = false;
        return true;
    }

    uint64_t total_size() const { return total_virt_size_; }
    bool io_error() const { return io_err_; }

private:
    std::vector<Part> parts_;
    uint64_t base_offset_ = 0;
    uint64_t total_virt_size_ = 0;
    uint64_t pos_ = 0;
    bool io_err_ = false;
};

Z7_COM7F_IMF(MultiVolumeOffsetInStream::Read(void* data, UInt32 size, UInt32* processedSize)) {
    if (processedSize) *processedSize = 0;
    if (size == 0 || pos_ >= total_virt_size_) return S_OK;

    uint64_t raw_pos = 0;
    if (!checked_add_u64(base_offset_, pos_, raw_pos)) {
        io_err_ = true;
        return E_FAIL;
    }
    size_t idx = 0;
    for (; idx < parts_.size(); ++idx) {
        if (raw_pos >= parts_[idx].virt_start && raw_pos < parts_[idx].virt_start + parts_[idx].size) {
            break;
        }
    }
    if (idx >= parts_.size()) return S_OK;

    uint64_t local_off = raw_pos - parts_[idx].virt_start;
    uint64_t avail = parts_[idx].size - local_off;
    DWORD want = static_cast<DWORD>(std::min<uint64_t>(size, avail));

    LARGE_INTEGER li{};
    li.QuadPart = static_cast<LONGLONG>(local_off);
    if (!SetFilePointerEx(parts_[idx].h, li, nullptr, FILE_BEGIN)) {
        io_err_ = true;
        return E_FAIL;
    }

    DWORD got = 0;
    if (!ReadFile(parts_[idx].h, data, want, &got, nullptr)) {
        io_err_ = true;
        return E_FAIL;
    }
    pos_ += got;
    if (processedSize) *processedSize = got;
    return S_OK;
}

Z7_COM7F_IMF(MultiVolumeOffsetInStream::Seek(Int64 offset, UInt32 seekOrigin, UInt64* newPosition)) {
    if (seekOrigin != STREAM_SEEK_SET && seekOrigin != STREAM_SEEK_CUR && seekOrigin != STREAM_SEEK_END) {
        return STG_E_INVALIDFUNCTION;
    }
    uint64_t target = 0;
    if (!safe_seek_u64(pos_, total_virt_size_, offset, seekOrigin, target)) {
        return HRESULT_WIN32_ERROR_NEGATIVE_SEEK;
    }
    pos_ = target;
    if (newPosition) *newPosition = pos_;
    return S_OK;
}

Z7_COM7F_IMF(MultiVolumeOffsetInStream::GetSize(UInt64* size)) {
    if (size) *size = total_virt_size_;
    return S_OK;
}

// Pure-RAM IInStream for blazing-fast multi-threaded password cracking of <= 16 MB 7z files
class SharedMemoryInStream final : public IInStream, public IStreamGetSize, public CMyUnknownImp {
    Z7_COM_UNKNOWN_IMP_3(ISequentialInStream, IInStream, IStreamGetSize)
    Z7_IFACE_COM7_IMP(ISequentialInStream)
    Z7_IFACE_COM7_IMP(IInStream)
    Z7_IFACE_COM7_IMP(IStreamGetSize)
public:

    SharedMemoryInStream(const uint8_t* data, size_t size) : data_(data), size_(size) {}

private:
    const uint8_t* data_ = nullptr;
    size_t size_ = 0;
    uint64_t pos_ = 0;
};

Z7_COM7F_IMF(SharedMemoryInStream::Read(void* data, UInt32 size, UInt32* processedSize)) {
    if (processedSize) *processedSize = 0;
    if (size == 0 || pos_ >= size_) return S_OK;
    size_t avail = size_ - static_cast<size_t>(pos_);
    size_t take = std::min<size_t>(avail, size);
    std::memcpy(data, data_ + static_cast<size_t>(pos_), take);
    pos_ += take;
    if (processedSize) *processedSize = static_cast<UInt32>(take);
    return S_OK;
}

Z7_COM7F_IMF(SharedMemoryInStream::Seek(Int64 offset, UInt32 seekOrigin, UInt64* newPosition)) {
    if (seekOrigin != STREAM_SEEK_SET && seekOrigin != STREAM_SEEK_CUR && seekOrigin != STREAM_SEEK_END) {
        return STG_E_INVALIDFUNCTION;
    }
    uint64_t target = 0;
    if (!safe_seek_u64(pos_, size_, offset, seekOrigin, target)) {
        return HRESULT_WIN32_ERROR_NEGATIVE_SEEK;
    }
    pos_ = target;
    if (newPosition) *newPosition = pos_;
    return S_OK;
}

Z7_COM7F_IMF(SharedMemoryInStream::GetSize(UInt64* size)) {
    if (size) *size = size_;
    return S_OK;
}

class Win32OutStream final : public ISequentialOutStream, public CMyUnknownImp {
    Z7_COM_UNKNOWN_IMP_1(ISequentialOutStream)
    Z7_IFACE_COM7_IMP(ISequentialOutStream)
public:

    Win32OutStream(const std::wstring& path, const std::atomic<bool>& cancel, bool* parent_io_err)
        : path_(path), cancel_(cancel), parent_io_err_(parent_io_err) {}

    ~Win32OutStream() { close(false, false, {}); }

    bool open() {
        h_ = CreateFileW(to_long_path(path_).c_str(), GENERIC_WRITE, 0, nullptr,
                         CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        return h_ != INVALID_HANDLE_VALUE;
    }

    void close(bool keep, bool has_mtime, FILETIME mtime) {
        if (h_ != INVALID_HANDLE_VALUE) {
            if (keep && has_mtime) {
                SetFileTime(h_, nullptr, nullptr, &mtime);
            }
            CloseHandle(h_);
            h_ = INVALID_HANDLE_VALUE;
            if (!keep) DeleteFileW(to_long_path(path_).c_str());
        }
    }

    bool io_error() const { return io_err_; }

private:
    std::wstring path_;
    const std::atomic<bool>& cancel_;
    bool* parent_io_err_ = nullptr;
    HANDLE h_ = INVALID_HANDLE_VALUE;
    bool io_err_ = false;
};

Z7_COM7F_IMF(Win32OutStream::Write(const void* data, UInt32 size, UInt32* processedSize)) {
    if (processedSize) *processedSize = 0;
    if (cancel_.load(std::memory_order_relaxed)) return E_ABORT;
    if (h_ == INVALID_HANDLE_VALUE) {
        io_err_ = true;
        if (parent_io_err_) *parent_io_err_ = true;
        return E_FAIL;
    }
    if (size == 0) return S_OK;
    DWORD wr = 0;
    if (!WriteFile(h_, data, size, &wr, nullptr) || wr != size) {
        io_err_ = true;
        if (parent_io_err_) *parent_io_err_ = true;
        if (processedSize) *processedSize = wr;
        return E_FAIL;
    }
    if (processedSize) *processedSize = wr;
    return S_OK;
}

class Open7zCallback final : public IArchiveOpenCallback, public ICryptoGetTextPassword, public CMyUnknownImp {
    Z7_COM_UNKNOWN_IMP_2(IArchiveOpenCallback, ICryptoGetTextPassword)
    Z7_IFACE_COM7_IMP(IArchiveOpenCallback)
    Z7_IFACE_COM7_IMP(ICryptoGetTextPassword)
public:

    Open7zCallback(const std::wstring& pwd, const std::atomic<bool>& cancel)
        : pwd_(pwd), cancel_(cancel) {}

    bool password_requested() const { return pwd_req_; }

private:
    std::wstring pwd_;
    const std::atomic<bool>& cancel_;
    bool pwd_req_ = false;
};

Z7_COM7F_IMF(Open7zCallback::SetTotal(const UInt64*, const UInt64*)) {
    return cancel_.load(std::memory_order_relaxed) ? E_ABORT : S_OK;
}

Z7_COM7F_IMF(Open7zCallback::SetCompleted(const UInt64*, const UInt64*)) {
    return cancel_.load(std::memory_order_relaxed) ? E_ABORT : S_OK;
}

Z7_COM7F_IMF(Open7zCallback::CryptoGetTextPassword(BSTR* password)) {
    pwd_req_ = true;
    if (cancel_.load(std::memory_order_relaxed)) return E_ABORT;
    if (pwd_.empty()) return E_ABORT;
    *password = SysAllocStringLen(pwd_.c_str(), static_cast<UINT>(pwd_.size()));
    return (*password) ? S_OK : E_OUTOFMEMORY;
}

class Extract7zCallback final : public IArchiveExtractCallback, public ICryptoGetTextPassword, public CMyUnknownImp {
    Z7_COM_UNKNOWN_IMP_3(IProgress, IArchiveExtractCallback, ICryptoGetTextPassword)
    Z7_IFACE_COM7_IMP(IProgress)
    Z7_IFACE_COM7_IMP(IArchiveExtractCallback)
    Z7_IFACE_COM7_IMP(ICryptoGetTextPassword)
public:

    Extract7zCallback(
        IInArchive* arc, const std::wstring& out_dir, const std::wstring& pwd,
        bool test_only, const std::atomic<bool>& cancel
    ) : arc_(arc), out_dir_(out_dir), pwd_(pwd), test_only_(test_only), cancel_(cancel) {}

    bool password_requested() const { return pwd_req_; }
    bool io_error() const { return io_err_; }
    bool any_error() const { return first_status_ != NativeStatus::Ok; }
    NativeStatus status() const { return first_status_; }
    uint64_t files_extracted() const { return files_ok_; }

private:
    IInArchive* arc_ = nullptr;
    std::wstring out_dir_;
    std::wstring pwd_;
    bool test_only_ = false;
    const std::atomic<bool>& cancel_;
    bool pwd_req_ = false;
    bool any_enc_ok_ = false;
    bool io_err_ = false;
    bool cur_has_mtime_ = false;
    FILETIME cur_mtime_{};
    bool cur_is_file_ = false;
    bool cur_is_encrypted_ = false;
    Win32OutStream* cur_out_raw_ = nullptr;
    CMyComPtr<ISequentialOutStream> cur_out_ref_;
    NativeStatus first_status_ = NativeStatus::Ok;
    uint64_t files_ok_ = 0;
};

Z7_COM7F_IMF(Extract7zCallback::SetTotal(UInt64)) {
    return cancel_.load(std::memory_order_relaxed) ? E_ABORT : S_OK;
}

Z7_COM7F_IMF(Extract7zCallback::SetCompleted(const UInt64*)) {
    return cancel_.load(std::memory_order_relaxed) ? E_ABORT : S_OK;
}

Z7_COM7F_IMF(Extract7zCallback::GetStream(UInt32 index, ISequentialOutStream** outStream, Int32 askExtractMode)) {
    *outStream = nullptr;
    cur_out_raw_ = nullptr;
    cur_out_ref_.Release();
    cur_has_mtime_ = false;
    cur_is_file_ = false;
    cur_is_encrypted_ = false;

    if (cancel_.load(std::memory_order_relaxed)) return E_ABORT;
    if (first_status_ != NativeStatus::Ok) return E_ABORT;

    NWindows::NCOM::CPropVariant prop_enc;
    if (arc_->GetProperty(index, kpidEncrypted, &prop_enc) == S_OK && prop_enc.vt == VT_BOOL &&
        prop_enc.boolVal != VARIANT_FALSE) {
        cur_is_encrypted_ = true;
    }

    if (test_only_ || askExtractMode != NArchive::NExtract::NAskMode::kExtract) {
        return S_OK;
    }

    // Safely skip anti-items (deletion markers) and symlinks / reparse points
    NWindows::NCOM::CPropVariant prop_anti;
    if (arc_->GetProperty(index, kpidIsAnti, &prop_anti) == S_OK && prop_anti.vt == VT_BOOL &&
        prop_anti.boolVal != VARIANT_FALSE) {
        return S_OK;
    }
    NWindows::NCOM::CPropVariant prop_attr;
    if (arc_->GetProperty(index, kpidAttrib, &prop_attr) == S_OK && prop_attr.vt == VT_UI4) {
        uint32_t attr = prop_attr.ulVal;
        bool is_reparse = (attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
        bool is_unix_symlink = ((attr >> 16) & 0xF000U) == 0xA000U;
        if (is_reparse || is_unix_symlink) {
            return S_OK;
        }
    }

    NWindows::NCOM::CPropVariant prop_dir;
    bool is_dir = false;
    if (arc_->GetProperty(index, kpidIsDir, &prop_dir) == S_OK && prop_dir.vt == VT_BOOL) {
        is_dir = (prop_dir.boolVal != VARIANT_FALSE);
    }

    NWindows::NCOM::CPropVariant prop_path;
    std::wstring rel_raw;
    if (arc_->GetProperty(index, kpidPath, &prop_path) == S_OK && prop_path.vt == VT_BSTR && prop_path.bstrVal) {
        rel_raw.assign(prop_path.bstrVal);
    }
    if (rel_raw.empty()) {
        rel_raw = L"item_" + std::to_wstring(index);
    }

    std::wstring clean_rel;
    if (!sanitize_extract_relpath(rel_raw, clean_rel)) {
        return S_OK;  // Safely skip Zip-Slip path
    }

    std::wstring full_dst = out_dir_;
    if (!full_dst.empty() && full_dst.back() != L'\\' && full_dst.back() != L'/') full_dst.push_back(L'\\');
    full_dst.append(clean_rel);

    if (is_dir) {
        if (!ensure_dir_recursive(full_dst)) {
            io_err_ = true;
            if (first_status_ == NativeStatus::Ok) first_status_ = NativeStatus::IoError;
            return E_FAIL;
        }
        return S_OK;
    }

    size_t slash = full_dst.find_last_of(L"\\/");
    if (slash != std::wstring::npos && !ensure_dir_recursive(full_dst.substr(0, slash))) {
        io_err_ = true;
        if (first_status_ == NativeStatus::Ok) first_status_ = NativeStatus::IoError;
        return E_FAIL;
    }

    NWindows::NCOM::CPropVariant prop_mt;
    if (arc_->GetProperty(index, kpidMTime, &prop_mt) == S_OK && prop_mt.vt == VT_FILETIME) {
        cur_has_mtime_ = true;
        cur_mtime_ = prop_mt.filetime;
    }

    cur_out_raw_ = new Win32OutStream(full_dst, cancel_, &io_err_);
    cur_out_ref_ = cur_out_raw_;
    if (!cur_out_raw_->open()) {
        cur_out_ref_.Release();
        cur_out_raw_ = nullptr;
        io_err_ = true;
        if (first_status_ == NativeStatus::Ok) first_status_ = NativeStatus::IoError;
        return E_FAIL;
    }
    cur_is_file_ = true;
    *outStream = cur_out_ref_.Detach();
    cur_out_ref_ = *outStream;
    return S_OK;
}

Z7_COM7F_IMF(Extract7zCallback::PrepareOperation(Int32)) {
    return cancel_.load(std::memory_order_relaxed) ? E_ABORT : S_OK;
}

Z7_COM7F_IMF(Extract7zCallback::SetOperationResult(Int32 opRes)) {
    using namespace NArchive::NExtract::NOperationResult;
    bool ok = (opRes == kOK);
    if (cur_out_raw_) {
        bool io_err = cur_out_raw_->io_error();
        if (io_err) io_err_ = true;
        cur_out_raw_->close(ok && !io_err, cur_has_mtime_, cur_mtime_);
        if (io_err && first_status_ == NativeStatus::Ok) first_status_ = NativeStatus::IoError;
        cur_out_ref_.Release();
        cur_out_raw_ = nullptr;
    }
    if (ok) {
        if (cur_is_file_) {
            ++files_ok_;
            if (cur_is_encrypted_) any_enc_ok_ = true;
        }
    } else if (first_status_ == NativeStatus::Ok) {
        if (cancel_.load(std::memory_order_relaxed)) {
            first_status_ = NativeStatus::Cancelled;
        } else if (io_err_) {
            first_status_ = NativeStatus::IoError;
        } else if (opRes == kUnsupportedMethod) {
            first_status_ = NativeStatus::UnsupportedMethod;
        } else if (opRes == kWrongPassword ||
                   (pwd_req_ && !any_enc_ok_ && (opRes == kDataError || opRes == kCRCError))) {
            first_status_ = pwd_.empty() ? NativeStatus::NeedPassword : NativeStatus::WrongPassword;
        } else {
            first_status_ = NativeStatus::ArchiveError;
        }
    }
    // Abort remaining blocks immediately upon error instead of decoding hundreds more blocks
    return (first_status_ != NativeStatus::Ok) ? E_ABORT : S_OK;
}

Z7_COM7F_IMF(Extract7zCallback::CryptoGetTextPassword(BSTR* password)) {
    pwd_req_ = true;
    if (cancel_.load(std::memory_order_relaxed)) return E_ABORT;
    if (pwd_.empty()) return E_ABORT;
    *password = SysAllocStringLen(pwd_.c_str(), static_cast<UINT>(pwd_.size()));
    return (*password) ? S_OK : E_OUTOFMEMORY;
}

std::vector<std::wstring> resolve_7z_paths(const NativeRequest& req) {
    if (!req.volume_paths.empty()) return req.volume_paths;
    return {req.primary_path};
}

bool is_7z_stream_truncated_volume(IInStream* st, uint64_t total_virt_size) {
    if (!st || total_virt_size < 32ULL) return false;
    UInt64 new_pos = 0;
    if (st->Seek(0, STREAM_SEEK_SET, &new_pos) != S_OK) return false;
    uint8_t hdr[32]{};
    size_t total_got = 0;
    while (total_got < 32) {
        UInt32 got = 0;
        if (st->Read(hdr + total_got, static_cast<UInt32>(32 - total_got), &got) != S_OK || got == 0) break;
        total_got += got;
    }
    if (total_got != 32) return false;
    static constexpr uint8_t sig[6] = {0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C};
    if (std::memcmp(hdr, sig, 6) != 0) return false;

    auto r32 = [](const uint8_t* p) -> uint32_t {
        return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
               (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
    };
    auto r64 = [&](const uint8_t* p) -> uint64_t {
        return static_cast<uint64_t>(r32(p)) | (static_cast<uint64_t>(r32(p + 4)) << 32);
    };

    uint32_t stored_crc = r32(hdr + 8);
    uint32_t c = 0xFFFFFFFFU;
    for (size_t i = 12; i < 32; ++i) {
        c ^= hdr[i];
        for (int b = 0; b < 8; ++b) c = (c & 1U) ? (0xEDB88320U ^ (c >> 1)) : (c >> 1);
    }
    if ((c ^ 0xFFFFFFFFU) != stored_crc) return false;

    uint64_t next_off = r64(hdr + 12);
    uint64_t next_sz = r64(hdr + 20);
    if (next_sz == 0) return false;
    uint64_t nh_abs = 0;
    uint64_t nh_end = 0;
    if (!checked_add_u64(32ULL, next_off, nh_abs) || !checked_add_u64(nh_abs, next_sz, nh_end)) {
        return false;
    }
    return nh_end > total_virt_size;
}

bool load_small_7z_into_ram(const NativeRequest& req, std::vector<uint8_t>& out_buf) {
    auto paths = resolve_7z_paths(req);
    uint64_t total = 0;
    for (const auto& p : paths) {
        WIN32_FILE_ATTRIBUTE_DATA fad{};
        if (!GetFileAttributesExW(to_long_path(p).c_str(), GetFileExInfoStandard, &fad)) return false;
        total += (static_cast<uint64_t>(fad.nFileSizeHigh) << 32) | fad.nFileSizeLow;
    }
    if (total <= req.payload_offset) return false;
    uint64_t payload_sz = total - req.payload_offset;
    if (payload_sz > 16ULL * 1024 * 1024) return false;

    auto* raw_st = new MultiVolumeOffsetInStream();
    CMyComPtr<IInStream> st(raw_st);
    if (!raw_st->open(paths, req.payload_offset)) return false;

    out_buf.resize(static_cast<size_t>(payload_sz));
    size_t done = 0;
    while (done < out_buf.size()) {
        UInt32 want = static_cast<UInt32>(std::min<size_t>(out_buf.size() - done, 1024ULL * 1024ULL));
        UInt32 got = 0;
        if (st->Read(out_buf.data() + done, want, &got) != S_OK || got == 0) return false;
        done += got;
    }
    return true;
}

}  // namespace

NativeStatus sevenz_verify_password(
    const NativeRequest& req, const std::wstring& password, const std::atomic<bool>& cancel
) {
    init_native_engines();
    if (cancel.load(std::memory_order_relaxed)) return NativeStatus::Cancelled;

    try {
        auto paths = resolve_7z_paths(req);
        auto* raw_st = new MultiVolumeOffsetInStream();
        CMyComPtr<IInStream> in_st(raw_st);
        if (!raw_st->open(paths, req.payload_offset)) return NativeStatus::IoError;

        CMyComPtr<IInArchive> arc(new NArchive::N7z::CHandler());
        auto* raw_open = new Open7zCallback(password, cancel);
        CMyComPtr<IArchiveOpenCallback> open_cb(raw_open);
        const UInt64 max_check = 0;
        HRESULT hr = arc->Open(in_st, &max_check, open_cb);
        if (cancel.load(std::memory_order_relaxed)) return NativeStatus::Cancelled;
        if (hr != S_OK) {
            if (raw_st->io_error()) return NativeStatus::IoError;
            if (raw_open->password_requested()) {
                return password.empty() ? NativeStatus::NeedPassword : NativeStatus::WrongPassword;
            }
            if (is_7z_unsupported_archive(arc)) return NativeStatus::UnsupportedMethod;
            if (is_7z_stream_truncated_volume(in_st, raw_st->total_size())) return NativeStatus::MissingVolume;
            return NativeStatus::ArchiveError;
        }

        // If header was encrypted and Open() succeeded with our password, password is verified!
        if (raw_open->password_requested()) {
            arc->Close();
            return NativeStatus::Ok;
        }

        // Otherwise probe cheapest non-zero encrypted item (avoiding 0-byte false positives!)
        ProbePick7z pick = pick_best_7z_probe_item(arc);
        if (!pick.has_encrypted) {
            arc->Close();
            return NativeStatus::Ok;  // Not encrypted
        }
        if (password.empty()) {
            arc->Close();
            return NativeStatus::NeedPassword;
        }
        if (pick.idx == UINT32_MAX) {
            // Archive has only 0-byte encrypted items; cannot meaningfully crack/reject password
            arc->Close();
            return NativeStatus::Ok;
        }

        auto* raw_ext = new Extract7zCallback(arc, L"", password, /*test_only=*/true, cancel);
        CMyComPtr<IArchiveExtractCallback> ext_cb(raw_ext);
        HRESULT ehr = arc->Extract(&pick.idx, 1, /*testMode=*/1, ext_cb);
        arc->Close();
        if (cancel.load(std::memory_order_relaxed)) return NativeStatus::Cancelled;
        if (raw_st->io_error() || raw_ext->io_error()) return NativeStatus::IoError;
        if (ehr == S_OK && !raw_ext->any_error()) return NativeStatus::Ok;
        if (raw_ext->any_error()) return raw_ext->status();
        return raw_ext->password_requested() ? NativeStatus::WrongPassword : NativeStatus::ArchiveError;
    } catch (const std::bad_alloc&) {
        return NativeStatus::IoError;
    }
}

std::wstring sevenz_find_password_parallel(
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
        auto paths = resolve_7z_paths(req);
        std::vector<uint8_t> ram_buf;
        bool use_ram = load_small_7z_into_ram(req, ram_buf);

        bool header_encrypted = false;
        UInt32 probe_idx = UINT32_MAX;
        {
            CMyComPtr<IInStream> probe_st;
            MultiVolumeOffsetInStream* mv_probe = nullptr;
            if (use_ram) {
                probe_st = new SharedMemoryInStream(ram_buf.data(), ram_buf.size());
            } else {
                mv_probe = new MultiVolumeOffsetInStream();
                if (!mv_probe->open(paths, req.payload_offset)) {
                    delete mv_probe;
                    if (out_status) *out_status = NativeStatus::IoError;
                    return {};
                }
                probe_st = mv_probe;
            }
            CMyComPtr<IInArchive> arc(new NArchive::N7z::CHandler());
            auto* raw_open = new Open7zCallback(L"", cancel);
            CMyComPtr<IArchiveOpenCallback> open_cb(raw_open);
            const UInt64 max_check = 0;
            HRESULT hr = arc->Open(probe_st, &max_check, open_cb);
            if (hr != S_OK) {
                if (mv_probe && mv_probe->io_error()) {
                    if (out_status) *out_status = NativeStatus::IoError;
                    return {};
                }
                header_encrypted = raw_open->password_requested();
                if (!header_encrypted) {
                    if (out_status) {
                        uint64_t st_sz = use_ram ? static_cast<uint64_t>(ram_buf.size())
                                                 : (mv_probe ? mv_probe->total_size() : 0ULL);
                        if (is_7z_unsupported_archive(arc)) {
                            *out_status = NativeStatus::UnsupportedMethod;
                        } else if (is_7z_stream_truncated_volume(probe_st, st_sz)) {
                            *out_status = NativeStatus::MissingVolume;
                        } else {
                            *out_status = NativeStatus::ArchiveError;
                        }
                    }
                    return {};
                }
            } else {
                ProbePick7z pick = pick_best_7z_probe_item(arc);
                arc->Close();
                if (!pick.has_encrypted) {
                    if (out_status) *out_status = NativeStatus::Ok;
                    return {};
                }
                if (pick.idx == UINT32_MAX) return {};
                probe_idx = pick.idx;
            }
        }

        size_t hw = std::thread::hardware_concurrency();
        size_t req_workers = static_cast<size_t>(std::max(1, workers));
        size_t n_threads = std::min<size_t>(candidates.size(), std::clamp<size_t>(req_workers, 1, hw ? hw : 4));

        std::atomic<size_t> next_idx{0};
        std::atomic<bool> found_flag{false};
        std::atomic<bool> abort_unsup{false};
        std::mutex found_mtx;
        std::wstring found_pwd;

        auto worker_fn = [&]() {
            try {
                // For non-header-encrypted 7z, open the stream & archive ONCE per worker thread
                // and reuse arc->Extract(&probe_idx, ...) across candidates (zero repeated Open/CreateFileW!)
                CMyComPtr<IInStream> reused_st;
                CMyComPtr<IInArchive> reused_arc;
                if (!header_encrypted) {
                    if (use_ram) {
                        reused_st = new SharedMemoryInStream(ram_buf.data(), ram_buf.size());
                    } else {
                        auto* r = new MultiVolumeOffsetInStream();
                        if (!r->open(paths, req.payload_offset)) { delete r; return; }
                        reused_st = r;
                    }
                    reused_arc = new NArchive::N7z::CHandler();
                    auto* ro = new Open7zCallback(L"", cancel);
                    CMyComPtr<IArchiveOpenCallback> ocb(ro);
                    const UInt64 mc = 0;
                    if (reused_arc->Open(reused_st, &mc, ocb) != S_OK) {
                        reused_arc.Release();
                        return;
                    }
                }

                while (!found_flag.load(std::memory_order_relaxed) &&
                       !abort_unsup.load(std::memory_order_relaxed) &&
                       !cancel.load(std::memory_order_relaxed)) {
                    size_t idx = next_idx.fetch_add(1, std::memory_order_relaxed);
                    if (idx >= candidates.size()) break;
                    const std::wstring& pw = candidates[idx];

                    bool matched = false;
                    if (header_encrypted) {
                        CMyComPtr<IInStream> st;
                        if (use_ram) {
                            st = new SharedMemoryInStream(ram_buf.data(), ram_buf.size());
                        } else {
                            auto* r = new MultiVolumeOffsetInStream();
                            if (!r->open(paths, req.payload_offset)) { delete r; break; }
                            st = r;
                        }
                        CMyComPtr<IInArchive> arc(new NArchive::N7z::CHandler());
                        auto* raw_open = new Open7zCallback(pw, cancel);
                        CMyComPtr<IArchiveOpenCallback> open_cb(raw_open);
                        const UInt64 max_check = 0;
                        HRESULT hr = arc->Open(st, &max_check, open_cb);
                        if (hr == S_OK) {
                            matched = true;
                            arc->Close();
                        } else if (is_7z_unsupported_archive(arc)) {
                            abort_unsup.store(true, std::memory_order_relaxed);
                            break;
                        }
                    } else {
                        auto* raw_ext = new Extract7zCallback(reused_arc, L"", pw, /*test_only=*/true, cancel);
                        CMyComPtr<IArchiveExtractCallback> ext_cb(raw_ext);
                        HRESULT ehr = reused_arc->Extract(&probe_idx, 1, /*testMode=*/1, ext_cb);
                        if (raw_ext->status() == NativeStatus::UnsupportedMethod) {
                            abort_unsup.store(true, std::memory_order_relaxed);
                            break;
                        }
                        matched = (ehr == S_OK && !raw_ext->any_error());
                    }

                    if (matched) {
                        std::lock_guard<std::mutex> lk(found_mtx);
                        if (!found_flag.exchange(true, std::memory_order_relaxed)) {
                            found_pwd = pw;
                        }
                        break;
                    }
                }
                if (reused_arc) reused_arc->Close();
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
            else if (abort_unsup.load()) *out_status = NativeStatus::UnsupportedMethod;
            else if (cancel.load(std::memory_order_relaxed)) *out_status = NativeStatus::Cancelled;
            else *out_status = NativeStatus::WrongPassword;
        }
        return found_pwd;
    } catch (const std::bad_alloc&) {
        if (out_status) *out_status = NativeStatus::IoError;
        return {};
    }
}

NativeExtractResult sevenz_extract(
    const NativeRequest& req, const std::wstring& out_dir,
    const std::wstring& password, const std::atomic<bool>& cancel
) {
    init_native_engines();
    NativeExtractResult res;
    try {
        auto paths = resolve_7z_paths(req);

        auto* raw_st = new MultiVolumeOffsetInStream();
        CMyComPtr<IInStream> in_st(raw_st);
        if (!raw_st->open(paths, req.payload_offset)) {
            res.status = NativeStatus::IoError;
            res.error_msg = L"Failed to open 7z volume(s)";
            return res;
        }

        CMyComPtr<IInArchive> arc(new NArchive::N7z::CHandler());
        auto* raw_open = new Open7zCallback(password, cancel);
        CMyComPtr<IArchiveOpenCallback> open_cb(raw_open);
        const UInt64 max_check = 0;
        HRESULT hr = arc->Open(in_st, &max_check, open_cb);
        if (cancel.load(std::memory_order_relaxed)) {
            res.status = NativeStatus::Cancelled;
            res.error_msg = L"Interrupted by user";
            return res;
        }
        if (hr != S_OK) {
            if (raw_st->io_error()) {
                res.status = NativeStatus::IoError;
                res.error_msg = L"I/O error while reading 7z header";
            } else if (raw_open->password_requested()) {
                res.has_encrypted_entries = true;
                res.is_header_encrypted = true;
                res.status = password.empty() ? NativeStatus::NeedPassword : NativeStatus::WrongPassword;
                res.error_msg = password.empty() ? L"7z header requires password" : L"Wrong password";
            } else if (is_7z_unsupported_archive(arc)) {
                res.status = NativeStatus::UnsupportedMethod;
                res.error_msg = L"Unsupported 7z archive feature or codec";
            } else if (is_7z_stream_truncated_volume(in_st, raw_st->total_size())) {
                res.status = NativeStatus::MissingVolume;
                res.missing_split_volume = true;
                res.error_msg = L"Incomplete/split 7z archive (missing continuation volume(s))";
            } else {
                res.status = NativeStatus::ArchiveError;
                res.error_msg = L"Cannot open 7z archive";
            }
            return res;
        }

        if (raw_open->password_requested()) {
            res.has_encrypted_entries = true;
            res.is_header_encrypted = true;
        }

        if (!ensure_dir_recursive(out_dir)) {
            arc->Close();
            res.status = NativeStatus::IoError;
            res.error_msg = L"Failed to create output directory";
            return res;
        }

        auto* raw_ext = new Extract7zCallback(arc, out_dir, password, /*test_only=*/false, cancel);
        CMyComPtr<IArchiveExtractCallback> ext_cb(raw_ext);
        HRESULT ehr = arc->Extract(nullptr, static_cast<UInt32>(-1), /*testMode=*/0, ext_cb);
        arc->Close();

        if (raw_ext->password_requested()) {
            res.has_encrypted_entries = true;
        }
        if (cancel.load(std::memory_order_relaxed)) {
            res.status = NativeStatus::Cancelled;
            res.error_msg = L"Interrupted by user";
        } else if (raw_st->io_error() || raw_ext->io_error()) {
            res.status = NativeStatus::IoError;
            res.error_msg = L"7z I/O error during extraction";
        } else if (raw_ext->any_error()) {
            res.status = raw_ext->status();
            if (res.status == NativeStatus::NeedPassword) res.error_msg = L"Password required";
            else if (res.status == NativeStatus::WrongPassword) res.error_msg = L"Wrong password";
            else if (res.status == NativeStatus::UnsupportedMethod) res.error_msg = L"Unsupported 7z compression method";
            else if (res.status == NativeStatus::IoError) res.error_msg = L"7z I/O error";
            else res.error_msg = L"7z extraction failed";
        } else if (ehr != S_OK) {
            if (raw_ext->password_requested()) {
                res.status = password.empty() ? NativeStatus::NeedPassword : NativeStatus::WrongPassword;
                res.error_msg = password.empty() ? L"Password required" : L"Wrong password";
            } else {
                res.status = NativeStatus::ArchiveError;
                res.error_msg = L"7z extraction error";
            }
        } else {
            res.status = NativeStatus::Ok;
            res.files_extracted = raw_ext->files_extracted();
        }
    } catch (const std::bad_alloc&) {
        res.status = NativeStatus::IoError;
        res.error_msg = L"Out of memory during 7z extraction";
    }
    return res;
}

}  // namespace autozip::native
