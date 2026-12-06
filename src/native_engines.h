#pragma once

#include <atomic>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace autozip::native {

enum class NativeFormat {
    Unknown,
    Zip,
    SevenZip,
    Rar,
    Tar,
    Gzip,
    Bzip2,
    Xz,
    Zstd
};

enum class NativeStatus {
    Ok,
    NeedPassword,
    WrongPassword,
    UnsupportedMethod,
    FormatParseError,
    MissingVolume,
    ArchiveError,
    Cancelled,
    IoError
};

struct NamedVolumeEntry {
    std::wstring canonical_name_lower;  // e.g. L"test.part2.rar" or L"test.r00"
    std::wstring actual_path;           // Full on-disk path (may live in another directory or be obfuscated)
    int part_num = -1;                  // Volume number (e.g. 2 for .part2.rar, 0 for .r00)
    bool is_old_rar_cont = false;       // True for old-style .r00/.r01/.s00 continuation volumes
};

struct NativeRequest {
    std::wstring primary_path;
    uint64_t payload_offset = 0;
    std::vector<std::wstring> volume_paths;
    std::vector<NamedVolumeEntry> named_volumes;  // Cross-directory / obfuscated RAR volume map
    NativeFormat format = NativeFormat::Unknown;
    std::wstring original_stem;
};

struct NativeExtractResult {
    NativeStatus status = NativeStatus::UnsupportedMethod;
    std::wstring error_msg;
    uint64_t files_extracted = 0;
    bool has_encrypted_entries = false;
    bool is_header_encrypted = false;
    bool missing_split_volume = false;
};

// One-time initialization of global lookup tables (CRC32/CRC64/AES-NI/SHA1-NI/SHA256-NI).
void init_native_engines();

// Format identification helper (uses file header + optional ZIP tail check at payload_offset).
NativeFormat detect_native_format(const std::wstring& path, uint64_t payload_offset = 0);
const wchar_t* format_display_name(NativeFormat fmt);

inline bool checked_add_u64(uint64_t a, uint64_t b, uint64_t& out) {
    if (b > UINT64_MAX - a) return false;
    out = a + b;
    return true;
}

// Security & filesystem helpers shared across all native extractors.
bool sanitize_extract_relpath(std::wstring_view raw_rel, std::wstring& out_clean);
std::wstring to_long_path(const std::wstring& p);
bool ensure_dir_recursive(const std::wstring& dir);
std::wstring utf8_or_acp_to_wide(std::string_view raw, bool prefer_utf8);
std::string wide_to_utf8(std::wstring_view w);
std::string wide_to_acp(std::wstring_view w);

// Engine-specific entry points.
NativeExtractResult zip_extract(
    const NativeRequest& req, const std::wstring& out_dir,
    const std::wstring& password, const std::atomic<bool>& cancel, int workers
);
NativeStatus zip_verify_password(
    const NativeRequest& req, const std::wstring& password, const std::atomic<bool>& cancel
);
std::wstring zip_find_password_parallel(
    const NativeRequest& req, const std::vector<std::wstring>& candidates,
    int workers, const std::atomic<bool>& cancel, NativeStatus* out_status = nullptr
);

NativeExtractResult sevenz_extract(
    const NativeRequest& req, const std::wstring& out_dir,
    const std::wstring& password, const std::atomic<bool>& cancel
);
NativeStatus sevenz_verify_password(
    const NativeRequest& req, const std::wstring& password, const std::atomic<bool>& cancel
);
std::wstring sevenz_find_password_parallel(
    const NativeRequest& req, const std::vector<std::wstring>& candidates,
    int workers, const std::atomic<bool>& cancel, NativeStatus* out_status = nullptr
);

NativeExtractResult rar_extract(
    const NativeRequest& req, const std::wstring& out_dir,
    const std::wstring& password, const std::atomic<bool>& cancel
);
NativeStatus rar_verify_password(
    const NativeRequest& req, const std::wstring& password, const std::atomic<bool>& cancel
);
std::wstring rar_find_password_parallel(
    const NativeRequest& req, const std::vector<std::wstring>& candidates,
    int workers, const std::atomic<bool>& cancel, NativeStatus* out_status = nullptr
);

NativeExtractResult stream_extract(
    const NativeRequest& req, const std::wstring& out_dir, const std::atomic<bool>& cancel
);

// Unified dispatchers.
NativeExtractResult extract_native(
    const NativeRequest& req, const std::wstring& out_dir,
    const std::wstring& password, const std::atomic<bool>& cancel, int workers
);
NativeStatus verify_password_native(
    const NativeRequest& req, const std::wstring& password, const std::atomic<bool>& cancel
);
std::wstring find_password_parallel_native(
    const NativeRequest& req, const std::vector<std::wstring>& candidates,
    int workers, const std::atomic<bool>& cancel, NativeStatus* out_status = nullptr
);

}  // namespace autozip::native
