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

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <new>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_set>
#include <vector>

#include "native_engines.h"

#include "../third_party/7zip/C/Sha256.h"
#include "../third_party/unrar/dll.hpp"

namespace autozip::native {

namespace {

// UnRAR's internal ErrHandler is a process-wide global (third_party/unrar/global.hpp).
// Serialize RAR* calls with this mutex for 100% race-free UnRAR execution,
// while RAR5 password cracking runs completely lock-free across all CPU cores via SHA-NI PswCheck!
std::mutex g_unrar_mtx;

constexpr uint64_t UNRAR_MAX_SFX_OFFSET = 4ULL * 1024 * 1024;  // Matches UnRAR MAXSFXSIZE

struct RarArcGuard {
    HANDLE h = nullptr;
    explicit RarArcGuard(HANDLE handle) : h(handle) {}
    ~RarArcGuard() { if (h) RARCloseArchive(h); }
    RarArcGuard(const RarArcGuard&) = delete;
    RarArcGuard& operator=(const RarArcGuard&) = delete;
};

bool read_rar5_vint(const uint8_t* p, size_t avail, uint64_t& val, size_t& width) {
    val = 0;
    width = 0;
    for (size_t i = 0; i < 10 && i < avail; ++i) {
        uint8_t b = p[i];
        if (i == 9 && (b & 0x7EU) != 0) return false;
        val |= (static_cast<uint64_t>(b & 0x7FU) << (i * 7));
        ++width;
        if ((b & 0x80U) == 0) return true;
    }
    return false;
}

bool read_at_off(HANDLE h, uint64_t off, uint8_t* dst, DWORD want, DWORD& got) {
    got = 0;
    LARGE_INTEGER li{};
    li.QuadPart = static_cast<LONGLONG>(off);
    if (!SetFilePointerEx(h, li, nullptr, FILE_BEGIN)) return false;
    return ReadFile(h, dst, want, &got, nullptr) != 0;
}

// ====================================================================
// Lock-Free Hardware SHA-NI RAR5 PBKDF2-HMAC-SHA256 PswCheck Verifier
// Bit-exact with RARLAB UnRAR crypt5.cpp (100% stateless & thread-safe)
// ====================================================================
struct Rar5PswCheckInfo {
    bool valid = false;
    bool is_header_encrypted = false;
    uint8_t kdf_count = 0;
    uint8_t salt[16]{};
    uint8_t pswcheck[8]{};
};

bool extract_rar5_pswcheck_info(const std::wstring& path, uint64_t base_offset, Rar5PswCheckInfo& out) {
    out = {};
    HANDLE h = CreateFileW(to_long_path(path).c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_FLAG_RANDOM_ACCESS, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER fsz{};
    if (!GetFileSizeEx(h, &fsz) || fsz.QuadPart <= 0 || static_cast<uint64_t>(fsz.QuadPart) <= base_offset + 16ULL) {
        CloseHandle(h);
        return false;
    }
    uint64_t file_size = static_cast<uint64_t>(fsz.QuadPart);

    uint8_t sig[8]{};
    DWORD got = 0;
    if (!read_at_off(h, base_offset, sig, 8, got) || got != 8 ||
        std::memcmp(sig, "Rar!\x1A\x07\x01\x00", 8) != 0) {
        CloseHandle(h);
        return false;
    }

    auto rv = [](const uint8_t* p, size_t n, size_t& idx, uint64_t& val) -> bool {
        size_t w = 0;
        if (!read_rar5_vint(p + idx, n - idx, val, w)) return false;
        idx += w;
        return true;
    };

    auto verify_pswcheck_csm = [](const uint8_t psw[8], const uint8_t csm[4]) -> bool {
        CSha256 sha;
        Sha256_Init(&sha);
        Sha256_Update(&sha, psw, 8);
        uint8_t dig[32]{};
        Sha256_Final(&sha, dig);
        return std::memcmp(dig, csm, 4) == 0;
    };

    uint64_t pos = base_offset + 8ULL;
    for (int blk = 0; blk < 256 && pos + 7 <= file_size; ++blk) {
        uint8_t peek[16]{};
        DWORD pgot = 0;
        if (!read_at_off(h, pos, peek, sizeof(peek), pgot) || pgot < 6) break;
        uint64_t hdr_size = 0;
        size_t sz_w = 0;
        if (!read_rar5_vint(peek + 4, pgot - 4, hdr_size, sz_w) || hdr_size < 2 || hdr_size > 65536ULL) break;
        uint64_t body_off = pos + 4ULL + sz_w;
        if (body_off > file_size || hdr_size > file_size - body_off) break;

        std::vector<uint8_t> hb(static_cast<size_t>(hdr_size));
        DWORD hgot = 0;
        if (!read_at_off(h, body_off, hb.data(), static_cast<DWORD>(hb.size()), hgot) || hgot != hb.size()) break;

        size_t hp = 0;
        uint64_t htype = 0, hflags = 0, extra_sz = 0, data_sz = 0;
        if (!rv(hb.data(), hb.size(), hp, htype)) break;
        if (!rv(hb.data(), hb.size(), hp, hflags)) break;
        if ((hflags & 0x0001ULL) != 0 && !rv(hb.data(), hb.size(), hp, extra_sz)) break;
        if ((hflags & 0x0002ULL) != 0 && !rv(hb.data(), hb.size(), hp, data_sz)) break;

        if (htype == 4) {
            // Archive Encryption Header
            uint64_t enc_ver = 0, enc_flags = 0;
            if (rv(hb.data(), hb.size(), hp, enc_ver) && enc_ver == 0 &&
                rv(hb.data(), hb.size(), hp, enc_flags) && (enc_flags & 0x0001ULL) != 0 &&
                hp + 1 + 16 + 12 <= hb.size()) {
                uint8_t kdf = hb[hp++];
                if (kdf <= 24 && verify_pswcheck_csm(hb.data() + hp + 16, hb.data() + hp + 24)) {
                    out.valid = true;
                    out.is_header_encrypted = true;
                    out.kdf_count = kdf;
                    std::memcpy(out.salt, hb.data() + hp, 16);
                    std::memcpy(out.pswcheck, hb.data() + hp + 16, 8);
                }
            }
            break;
        }

        if (htype == 2 && (hflags & 0x0001ULL) != 0 && extra_sz > 0 && extra_sz <= hb.size() - hp) {
            size_t ex_start = hb.size() - static_cast<size_t>(extra_sz);
            size_t ep = ex_start;
            while (ep < hb.size()) {
                uint64_t rec_sz = 0, rec_type = 0;
                if (!rv(hb.data(), hb.size(), ep, rec_sz) || rec_sz == 0 || rec_sz > hb.size() - ep) break;
                size_t rec_end = ep + static_cast<size_t>(rec_sz);
                if (!rv(hb.data(), rec_end, ep, rec_type)) break;
                if (rec_type == 1) {
                    uint64_t enc_ver = 0, enc_flags = 0;
                    if (rv(hb.data(), rec_end, ep, enc_ver) && enc_ver == 0 &&
                        rv(hb.data(), rec_end, ep, enc_flags) && (enc_flags & 0x0001ULL) != 0 &&
                        ep + 1 + 16 + 16 + 12 <= rec_end) {
                        uint8_t kdf = hb[ep++];
                        const uint8_t* salt = hb.data() + ep;
                        const uint8_t* psw = hb.data() + ep + 32;  // after 16B salt + 16B IV
                        const uint8_t* csm = psw + 8;
                        if (kdf <= 24 && verify_pswcheck_csm(psw, csm)) {
                            out.valid = true;
                            out.kdf_count = kdf;
                            std::memcpy(out.salt, salt, 16);
                            std::memcpy(out.pswcheck, psw, 8);
                            CloseHandle(h);
                            return true;
                        }
                    }
                }
                ep = rec_end;
            }
        }

        if (htype == 5) break;
        if (data_sz > file_size - (body_off + hdr_size)) break;
        pos = body_off + hdr_size + data_sz;
    }

    CloseHandle(h);
    return out.valid;
}

bool verify_rar5_pswcheck(const Rar5PswCheckInfo& info, const std::wstring& password) {
    if (!info.valid) return false;
    // Match UnRAR's MAXPASSWORD*4 UTF-8 limit without splitting a multi-byte UTF-8 sequence
    std::string pwd_u8 = wide_to_utf8(password);
    if (pwd_u8.size() > 2048) {
        size_t cut = 2048;
        while (cut > 0 && (static_cast<uint8_t>(pwd_u8[cut]) & 0xC0U) == 0x80U) --cut;
        pwd_u8.resize(cut);
    }

    uint8_t key_block[64]{};
    if (pwd_u8.size() > 64) {
        CSha256 ksha;
        Sha256_Init(&ksha);
        Sha256_Update(&ksha, reinterpret_cast<const Byte*>(pwd_u8.data()), pwd_u8.size());
        Sha256_Final(&ksha, key_block);
    } else if (!pwd_u8.empty()) {
        std::memcpy(key_block, pwd_u8.data(), pwd_u8.size());
    }

    uint8_t ipad[64]{};
    uint8_t opad[64]{};
    for (int i = 0; i < 64; ++i) {
        ipad[i] = key_block[i] ^ 0x36U;
        opad[i] = key_block[i] ^ 0x5CU;
    }

    CSha256 base_i, base_o;
    Sha256_Init(&base_i);
    Sha256_Update(&base_i, ipad, 64);
    Sha256_Init(&base_o);
    Sha256_Update(&base_o, opad, 64);

    auto hmac_sha256_fast = [&](const uint8_t* data, size_t len, uint8_t out[32]) {
        CSha256 ci = base_i;
        Sha256_Update(&ci, data, len);
        uint8_t idig[32]{};
        Sha256_Final(&ci, idig);
        CSha256 co = base_o;
        Sha256_Update(&co, idig, 32);
        Sha256_Final(&co, out);
    };

    uint8_t salt_blk[20]{};
    std::memcpy(salt_blk, info.salt, 16);
    salt_blk[19] = 1;

    uint8_t u[32]{};
    hmac_sha256_fast(salt_blk, 20, u);
    uint8_t fn[32]{};
    std::memcpy(fn, u, 32);

    uint32_t total_iters = (1U << info.kdf_count) + 32U - 1U;
    uint8_t u2[32]{};
    for (uint32_t j = 0; j < total_iters; ++j) {
        hmac_sha256_fast(u, 32, u2);
        std::memcpy(u, u2, 32);
        for (int k = 0; k < 32; ++k) fn[k] ^= u[k];
    }

    uint8_t computed[8]{};
    for (int i = 0; i < 32; ++i) computed[i & 7] ^= fn[i];
    return std::memcmp(computed, info.pswcheck, 8) == 0;
}

std::wstring rar_lower_wide(std::wstring_view s) {
    std::wstring out(s);
    if (!out.empty()) {
        CharLowerBuffW(out.data(), static_cast<DWORD>(out.size()));
    }
    return out;
}

bool parse_asked_rar_vol_num(std::wstring_view base_lower, int& out_num, bool& out_old_cont) {
    out_num = -1;
    out_old_cont = false;
    // Match old-style .r00..r99 (0..99) and .s00..s99 (100..199) at end (handles >100 volumes cleanly!)
    size_t last_dot = base_lower.find_last_of(L'.');
    if (last_dot != std::wstring_view::npos && last_dot + 3 <= base_lower.size()) {
        std::wstring_view ext = base_lower.substr(last_dot + 1);
        if ((ext.size() == 3 || ext.size() == 4) && (ext[0] == L'r' || ext[0] == L's')) {
            int val = 0;
            bool ok = true;
            for (size_t i = 1; i < ext.size(); ++i) {
                if (ext[i] < L'0' || ext[i] > L'9') { ok = false; break; }
                val = val * 10 + (ext[i] - L'0');
            }
            if (ok) {
                out_num = (ext[0] == L's') ? (100 + val) : val;
                out_old_cont = true;
                return true;
            }
        }
    }
    // Match RIGHTMOST .part<digits>. in basename (consistent with classify_raw_name on e.g. movie.part1.cut.part2.rar)
    size_t pos = base_lower.size();
    while (pos > 0) {
        size_t hit = base_lower.rfind(L".part", pos - 1);
        if (hit == std::wstring_view::npos) break;
        size_t dstart = hit + 5;
        size_t dend = dstart;
        while (dend < base_lower.size() && base_lower[dend] >= L'0' && base_lower[dend] <= L'9') ++dend;
        if (dend > dstart && dend - dstart <= 6 && dend < base_lower.size() && base_lower[dend] == L'.') {
            int val = 0;
            for (size_t i = dstart; i < dend; ++i) val = val * 10 + (base_lower[i] - L'0');
            out_num = val;
            out_old_cont = false;
            return true;
        }
        pos = hit;
    }
    return false;
}

struct RarCallbackCtx {
    std::wstring password;
    const std::atomic<bool>& cancel;
    const std::vector<NamedVolumeEntry>* named_volumes = nullptr;
    std::unordered_set<std::wstring> offered_paths;
    int cur_part_num = -1;
    bool cur_is_old_cont = false;
    bool pwd_requested = false;
    bool missing_volume = false;

    void init_primary(const std::wstring& primary_path) {
        offered_paths.insert(rar_lower_wide(primary_path));
        size_t sl = primary_path.find_last_of(L"\\/");
        std::wstring base = rar_lower_wide(sl == std::wstring::npos ? std::wstring_view(primary_path) : std::wstring_view(primary_path).substr(sl + 1));
        parse_asked_rar_vol_num(base, cur_part_num, cur_is_old_cont);
    }

    void record_opened_volume(std::wstring_view vol_path) {
        std::wstring key = rar_lower_wide(vol_path);
        offered_paths.insert(key);
        if (named_volumes) {
            for (const auto& nv : *named_volumes) {
                if (rar_lower_wide(nv.actual_path) == key) {
                    cur_part_num = nv.part_num;
                    cur_is_old_cont = nv.is_old_rar_cont;
                    return;
                }
            }
        }
        size_t sl = vol_path.find_last_of(L"\\/");
        std::wstring base = rar_lower_wide(sl == std::wstring_view::npos ? vol_path : vol_path.substr(sl + 1));
        int pn = -1;
        bool old_c = false;
        if (parse_asked_rar_vol_num(base, pn, old_c)) {
            cur_part_num = pn;
            cur_is_old_cont = old_c;
        }
    }
};

int CALLBACK rar_callback(UINT msg, LPARAM user_data, LPARAM p1, LPARAM p2) {
    auto* ctx = reinterpret_cast<RarCallbackCtx*>(user_data);
    if (!ctx) return -1;
    if (ctx->cancel.load(std::memory_order_relaxed)) return -1;

    if (msg == UCM_NEEDPASSWORDW) {
        ctx->pwd_requested = true;
        if (ctx->password.empty() || p1 == 0 || p2 <= 0) return -1;
        wchar_t* dst = reinterpret_cast<wchar_t*>(p1);
        size_t cap = static_cast<size_t>(p2);
        size_t copy_len = std::min<size_t>(ctx->password.size(), cap - 1);
        std::memcpy(dst, ctx->password.c_str(), copy_len * sizeof(wchar_t));
        dst[copy_len] = L'\0';
        return 1;
    }
    if (msg == UCM_NEEDPASSWORD) {
        ctx->pwd_requested = true;
        if (ctx->password.empty() || p1 == 0 || p2 <= 0) return -1;
        std::string acp = wide_to_acp(ctx->password);
        char* dst = reinterpret_cast<char*>(p1);
        size_t cap = static_cast<size_t>(p2);
        size_t copy_len = std::min<size_t>(acp.size(), cap - 1);
        std::memcpy(dst, acp.c_str(), copy_len);
        dst[copy_len] = '\0';
        return 1;
    }
    if (msg == UCM_CHANGEVOLUMEW) {
        if (p2 == RAR_VOL_NOTIFY) {
            if (p1 != 0) {
                ctx->record_opened_volume(reinterpret_cast<const wchar_t*>(p1));
            }
            return 1;
        }
        if (p2 == RAR_VOL_ASK) {
            if (p1 != 0 && ctx->named_volumes && !ctx->named_volumes->empty()) {
                std::wstring_view asked(reinterpret_cast<const wchar_t*>(p1));
                size_t sl = asked.find_last_of(L"\\/");
                std::wstring asked_base = rar_lower_wide(sl == std::wstring_view::npos ? asked : asked.substr(sl + 1));

                auto try_offer = [&](const NamedVolumeEntry& nv) -> bool {
                    if (nv.actual_path.empty() || nv.actual_path.size() >= 65000) return false;
                    std::wstring key = rar_lower_wide(nv.actual_path);
                    if (!ctx->offered_paths.insert(key).second) return false;
                    wchar_t* dst = reinterpret_cast<wchar_t*>(p1);
                    std::memcpy(dst, nv.actual_path.c_str(), (nv.actual_path.size() + 1) * sizeof(wchar_t));
                    return true;
                };

                // Tier 1: Exact canonical filename match (e.g. test.part2.rar -> C:\root\2\test.part2.rar)
                for (const auto& nv : *ctx->named_volumes) {
                    if (nv.canonical_name_lower == asked_base && try_offer(nv)) {
                        return 1;
                    }
                }
                // Tier 2: Obfuscated continuation prefix match (e.g. test.part2.rar.mp4 starts with test.part2.rar.)
                for (const auto& nv : *ctx->named_volumes) {
                    if (!nv.canonical_name_lower.empty() &&
                        asked_base.size() > nv.canonical_name_lower.size() &&
                        asked_base.starts_with(nv.canonical_name_lower) &&
                        asked_base[nv.canonical_name_lower.size()] == L'.' &&
                        try_offer(nv)) {
                        return 1;
                    }
                }
                // Tier 3: Exact part-number match (handles .part1.exe -> .part2.exe/.part02.rar)
                int asked_part = -1;
                bool asked_old = false;
                bool parsed_asked = parse_asked_rar_vol_num(asked_base, asked_part, asked_old);
                if (parsed_asked) {
                    for (const auto& nv : *ctx->named_volumes) {
                        if (nv.part_num == asked_part && nv.is_old_rar_cont == asked_old &&
                            try_offer(nv)) {
                            return 1;
                        }
                    }
                }
                // Tier 4 (strictly gated): ONLY when UnRAR could not increment the volume number due to a
                // disguised extension (e.g. "vid.part1.mp4" -> "vid.part1.mp5" where asked_part == cur_part_num,
                // or "test.rar.mp4" -> "test.rar.m00" where !parsed_asked).
                // STRICTLY requires exact next sequential volume (cur_part_num + 1, or 0 for old-style .r00)
                // so a missing middle volume (e.g. part2 missing while part3 exists) is NEVER silently skipped!
                if (parsed_asked && !asked_old && ctx->cur_part_num >= 0 && asked_part == ctx->cur_part_num) {
                    int want_part = ctx->cur_part_num + 1;
                    for (const auto& nv : *ctx->named_volumes) {
                        if (!nv.is_old_rar_cont && nv.part_num == want_part && try_offer(nv)) {
                            return 1;
                        }
                    }
                } else if (!parsed_asked) {
                    if (ctx->cur_part_num >= 0 && !ctx->cur_is_old_cont) {
                        int want_part = ctx->cur_part_num + 1;
                        for (const auto& nv : *ctx->named_volumes) {
                            if (!nv.is_old_rar_cont && nv.part_num == want_part && try_offer(nv)) {
                                return 1;
                            }
                        }
                    } else {
                        int want_old = ctx->cur_is_old_cont ? (ctx->cur_part_num + 1) : 0;
                        for (const auto& nv : *ctx->named_volumes) {
                            if (nv.is_old_rar_cont && nv.part_num == want_old && try_offer(nv)) {
                                return 1;
                            }
                        }
                    }
                }
            }
            ctx->missing_volume = true;
            return -1;  // Never block waiting for interactive volume prompt
        }
        return 1;
    }
    if (msg == UCM_CHANGEVOLUME) {
        if (p2 == RAR_VOL_ASK) {
            ctx->missing_volume = true;
            return -1;
        }
        return 1;
    }
    if (msg == UCM_PROCESSDATA) {
        return ctx->cancel.load(std::memory_order_relaxed) ? -1 : 1;
    }
    if (msg == UCM_LARGEDICT) {
        return 1;  // Allow large RAR5 dictionaries up to memory limits
    }
    return 1;
}

NativeStatus rar_code_to_status(int code, bool pwd_req, bool pwd_empty, bool psw_confirmed, bool cancelled) {
    if (cancelled) return NativeStatus::Cancelled;
    if (code == ERAR_SUCCESS || code == ERAR_END_ARCHIVE) return NativeStatus::Ok;
    if (code == ERAR_MISSING_PASSWORD) return NativeStatus::NeedPassword;
    if (code == ERAR_BAD_PASSWORD) return pwd_empty ? NativeStatus::NeedPassword : NativeStatus::WrongPassword;
    if (code == ERAR_BAD_DATA && pwd_req && !psw_confirmed) {
        return pwd_empty ? NativeStatus::NeedPassword : NativeStatus::WrongPassword;
    }
    if (code == ERAR_UNKNOWN_FORMAT || code == ERAR_LARGE_DICT) return NativeStatus::UnsupportedMethod;
    if (code == ERAR_EOPEN || code == ERAR_ECREATE || code == ERAR_EREAD || code == ERAR_EWRITE || code == ERAR_NO_MEMORY) {
        return NativeStatus::IoError;
    }
    return NativeStatus::ArchiveError;
}

NativeStatus rar_test_locked(
    const std::wstring& path, const std::wstring& password,
    const std::vector<NamedVolumeEntry>* named_volumes, const std::atomic<bool>& cancel
) {
    std::lock_guard<std::mutex> lk(g_unrar_mtx);
    RarCallbackCtx ctx{password, cancel, named_volumes, {}, -1, false, false, false};
    ctx.init_primary(path);

    std::wstring path_copy = path;
    RAROpenArchiveDataEx rx{};
    rx.ArcNameW = path_copy.data();
    rx.OpenMode = RAR_OM_EXTRACT;
    rx.Callback = rar_callback;
    rx.UserData = reinterpret_cast<LPARAM>(&ctx);

    HANDLE hArc = RAROpenArchiveEx(&rx);
    if (!hArc) {
        return rar_code_to_status(static_cast<int>(rx.OpenResult), ctx.pwd_requested, password.empty(), false, cancel.load());
    }
    RarArcGuard arc_guard(hArc);

    RARHeaderDataEx hdr{};
    int r_code = ERAR_SUCCESS;
    bool saw_encrypted = false;
    bool header_enc = (rx.Flags & ROADF_ENCHEADERS) != 0;
    while ((r_code = RARReadHeaderEx(hArc, &hdr)) == ERAR_SUCCESS) {
        if (cancel.load(std::memory_order_relaxed)) {
            return NativeStatus::Cancelled;
        }
        bool is_dir = (hdr.Flags & RHDF_DIRECTORY) != 0;
        bool is_enc = (hdr.Flags & RHDF_ENCRYPTED) != 0;
        bool is_empty = (hdr.UnpSize == 0 && hdr.UnpSizeHigh == 0);
        bool is_redir = (hdr.RedirType != 0);
        if (!is_dir && is_enc) {
            saw_encrypted = true;
            if (password.empty()) {
                return NativeStatus::NeedPassword;
            }
            // Skip 0-byte and link entries during password probing (UnRAR returns ERAR_SUCCESS for any password on them!)
            if (!is_empty && !is_redir) {
                int p_code = RARProcessFileW(hArc, RAR_TEST, nullptr, nullptr);
                if (ctx.missing_volume) return NativeStatus::MissingVolume;
                return rar_code_to_status(p_code, true, false, false, cancel.load());
            }
        }
        int p_code = RARProcessFileW(hArc, RAR_SKIP, nullptr, nullptr);
        if (p_code != ERAR_SUCCESS) {
            if (ctx.missing_volume) return NativeStatus::MissingVolume;
            return rar_code_to_status(p_code, ctx.pwd_requested, password.empty(), false, cancel.load());
        }
        std::memset(&hdr, 0, sizeof(hdr));
    }
    if (ctx.missing_volume) return NativeStatus::MissingVolume;
    NativeStatus st = rar_code_to_status(r_code, ctx.pwd_requested, password.empty(), false, cancel.load());
    // If archive had ONLY 0-byte encrypted files (no header encryption & no non-empty data tested),
    // do not falsely claim any candidate password matched!
    if (st == NativeStatus::Ok && saw_encrypted && !header_enc) {
        return NativeStatus::UnsupportedMethod;
    }
    return st;
}

}  // namespace

NativeStatus rar_verify_password(
    const NativeRequest& req, const std::wstring& password, const std::atomic<bool>& cancel
) {
    init_native_engines();
    if (cancel.load(std::memory_order_relaxed)) return NativeStatus::Cancelled;
    if (req.volume_paths.size() > 1 || req.payload_offset >= UNRAR_MAX_SFX_OFFSET) {
        return NativeStatus::UnsupportedMethod;
    }

    // Fast lock-free SHA-NI check for RAR5 archives with PswCheck
    Rar5PswCheckInfo r5;
    if (extract_rar5_pswcheck_info(req.primary_path, req.payload_offset, r5)) {
        if (password.empty()) return NativeStatus::NeedPassword;
        return verify_rar5_pswcheck(r5, password) ? NativeStatus::Ok : NativeStatus::WrongPassword;
    }

    return rar_test_locked(req.primary_path, password, &req.named_volumes, cancel);
}

std::wstring rar_find_password_parallel(
    const NativeRequest& req, const std::vector<std::wstring>& candidates,
    int workers, const std::atomic<bool>& cancel, NativeStatus* out_status
) {
    init_native_engines();
    if (out_status) *out_status = NativeStatus::WrongPassword;
    if (candidates.empty() || cancel.load(std::memory_order_relaxed)) {
        if (out_status && cancel.load(std::memory_order_relaxed)) *out_status = NativeStatus::Cancelled;
        return {};
    }
    if (req.volume_paths.size() > 1 || req.payload_offset >= UNRAR_MAX_SFX_OFFSET) {
        if (out_status) *out_status = NativeStatus::UnsupportedMethod;
        return {};
    }

    try {
        // RAR5 lock-free 8-core SHA-NI parallel cracker
        Rar5PswCheckInfo r5;
        if (extract_rar5_pswcheck_info(req.primary_path, req.payload_offset, r5)) {
            size_t hw = std::thread::hardware_concurrency();
            size_t req_workers = static_cast<size_t>(std::max(1, workers));
            size_t n_threads = std::min<size_t>(candidates.size(), std::clamp<size_t>(req_workers, 1, hw ? hw : 4));
            std::atomic<size_t> next_idx{0};
            std::atomic<bool> found_flag{false};
            std::mutex found_mtx;
            std::wstring found_pwd;

            auto worker_fn = [&]() {
                try {
                    while (!found_flag.load(std::memory_order_relaxed) && !cancel.load(std::memory_order_relaxed)) {
                        size_t idx = next_idx.fetch_add(1, std::memory_order_relaxed);
                        if (idx >= candidates.size()) break;
                        if (verify_rar5_pswcheck(r5, candidates[idx])) {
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
        }

        // RAR4 / RAR5-without-PswCheck in-process fallback (serialized safely under g_unrar_mtx, zero CreateProcess!)
        for (const auto& pw : candidates) {
            if (cancel.load(std::memory_order_relaxed)) {
                if (out_status) *out_status = NativeStatus::Cancelled;
                break;
            }
            NativeStatus st = rar_test_locked(req.primary_path, pw, &req.named_volumes, cancel);
            if (st == NativeStatus::Ok) {
                if (out_status) *out_status = NativeStatus::Ok;
                return pw;
            }
            if (st == NativeStatus::UnsupportedMethod || st == NativeStatus::MissingVolume ||
                st == NativeStatus::IoError || st == NativeStatus::Cancelled) {
                if (out_status) *out_status = st;
                return {};
            }
        }
        return {};
    } catch (const std::bad_alloc&) {
        if (out_status) *out_status = NativeStatus::IoError;
        return {};
    }
}

NativeExtractResult rar_extract(
    const NativeRequest& req, const std::wstring& out_dir,
    const std::wstring& password, const std::atomic<bool>& cancel
) {
    init_native_engines();
    NativeExtractResult res;
    if (cancel.load(std::memory_order_relaxed)) {
        res.status = NativeStatus::Cancelled;
        return res;
    }
    if (req.volume_paths.size() > 1 || req.payload_offset >= UNRAR_MAX_SFX_OFFSET) {
        res.status = NativeStatus::UnsupportedMethod;
        res.error_msg = L"RAR raw-split or large-offset archive requires staging/fallback";
        return res;
    }

    try {
    // Fast pre-check for RAR5 wrong password before acquiring UnRAR lock
    Rar5PswCheckInfo r5;
    bool psw_confirmed = false;
    if (extract_rar5_pswcheck_info(req.primary_path, req.payload_offset, r5)) {
        res.has_encrypted_entries = true;
        if (r5.is_header_encrypted) res.is_header_encrypted = true;
        if (password.empty()) {
            res.status = NativeStatus::NeedPassword;
            res.error_msg = L"RAR5 archive requires password";
            return res;
        }
        if (!verify_rar5_pswcheck(r5, password)) {
            res.status = NativeStatus::WrongPassword;
            res.error_msg = L"Wrong password";
            return res;
        }
        psw_confirmed = true;
    }

    if (!ensure_dir_recursive(out_dir)) {
        res.status = NativeStatus::IoError;
        res.error_msg = L"Failed to create output directory";
        return res;
    }

    std::lock_guard<std::mutex> lk(g_unrar_mtx);
    RarCallbackCtx ctx{password, cancel, &req.named_volumes, {}, -1, false, false, false};
    ctx.init_primary(req.primary_path);

    std::wstring path_copy = req.primary_path;
    RAROpenArchiveDataEx rx{};
    rx.ArcNameW = path_copy.data();
    rx.OpenMode = RAR_OM_EXTRACT;
    rx.Callback = rar_callback;
    rx.UserData = reinterpret_cast<LPARAM>(&ctx);

    HANDLE hArc = RAROpenArchiveEx(&rx);
    if (!hArc) {
        res.status = rar_code_to_status(static_cast<int>(rx.OpenResult), ctx.pwd_requested, password.empty(), psw_confirmed, cancel.load());
        if (ctx.pwd_requested) {
            res.has_encrypted_entries = true;
            res.is_header_encrypted = true;
        }
        res.error_msg = L"Cannot open RAR archive (code " + std::to_wstring(rx.OpenResult) + L")";
        return res;
    }
    RarArcGuard arc_guard(hArc);

    if ((rx.Flags & ROADF_ENCHEADERS) != 0) {
        res.has_encrypted_entries = true;
        res.is_header_encrypted = true;
    }

    std::vector<wchar_t> fname_ex_buf(4096, L'\0');
    std::vector<wchar_t> redir_buf(4096, L'\0');
    RARHeaderDataEx hdr{};
    auto reset_hdr = [&]() {
        std::memset(&hdr, 0, sizeof(hdr));
        fname_ex_buf[0] = L'\0';
        redir_buf[0] = L'\0';
        hdr.FileNameEx = fname_ex_buf.data();
        hdr.FileNameExSize = static_cast<unsigned int>(fname_ex_buf.size());
        hdr.RedirName = redir_buf.data();
        hdr.RedirNameSize = static_cast<unsigned int>(redir_buf.size());
    };
    reset_hdr();

    int r_code = ERAR_SUCCESS;
    uint64_t extracted = 0;
    NativeStatus final_st = NativeStatus::Ok;

    while ((r_code = RARReadHeaderEx(hArc, &hdr)) == ERAR_SUCCESS) {
        if (cancel.load(std::memory_order_relaxed)) {
            final_st = NativeStatus::Cancelled;
            break;
        }
        bool is_enc = (hdr.Flags & RHDF_ENCRYPTED) != 0;
        if (is_enc) {
            res.has_encrypted_entries = true;
            if (password.empty()) {
                final_st = NativeStatus::NeedPassword;
                break;
            }
        }
        bool is_dir = (hdr.Flags & RHDF_DIRECTORY) != 0;

        const wchar_t* raw_fname = (fname_ex_buf[0] != L'\0') ? fname_ex_buf.data() : hdr.FileNameW;
        std::wstring clean_rel;
        if (!sanitize_extract_relpath(raw_fname, clean_rel)) {
            int p_code = RARProcessFileW(hArc, RAR_SKIP, nullptr, nullptr);
            if (p_code != ERAR_SUCCESS) {
                final_st = rar_code_to_status(p_code, ctx.pwd_requested, password.empty(), psw_confirmed, cancel.load());
                break;
            }
            reset_hdr();
            continue;
        }

        std::wstring dst = out_dir;
        if (!dst.empty() && dst.back() != L'\\' && dst.back() != L'/') dst.push_back(L'\\');
        dst.append(clean_rel);

        // Handle RAR5 redirection entries:
        // - RedirType 1..4 (Unix/Win symlinks, NTFS junctions, hardlinks): safely skip.
        // - RedirType 5 (FSREDIR_FILECOPY, WinRAR -oi deduplicated file): safely copy within out_dir!
        if (hdr.RedirType != 0) {
            int p_code = RARProcessFileW(hArc, RAR_SKIP, nullptr, nullptr);
            if (p_code != ERAR_SUCCESS) {
                final_st = rar_code_to_status(p_code, ctx.pwd_requested, password.empty(), psw_confirmed, cancel.load());
                break;
            }
            if (hdr.RedirType == 5) {
                std::wstring src_clean;
                if (redir_buf[0] == L'\0' || !sanitize_extract_relpath(redir_buf.data(), src_clean)) {
                    final_st = NativeStatus::UnsupportedMethod;
                    break;
                }
                std::wstring src_full = out_dir;
                if (!src_full.empty() && src_full.back() != L'\\' && src_full.back() != L'/') src_full.push_back(L'\\');
                src_full.append(src_clean);
                size_t sl = dst.find_last_of(L"\\/");
                if (sl != std::wstring::npos && !ensure_dir_recursive(dst.substr(0, sl))) {
                    final_st = NativeStatus::IoError;
                    break;
                }
                if (!CopyFileW(to_long_path(src_full).c_str(), to_long_path(dst).c_str(), FALSE)) {
                    final_st = NativeStatus::UnsupportedMethod;
                    break;
                }
                ++extracted;
            }
            reset_hdr();
            continue;
        }

        if (is_dir) {
            if (!ensure_dir_recursive(dst)) {
                final_st = NativeStatus::IoError;
                break;
            }
            int p_code = RARProcessFileW(hArc, RAR_SKIP, nullptr, nullptr);
            if (p_code != ERAR_SUCCESS) {
                final_st = rar_code_to_status(p_code, ctx.pwd_requested, password.empty(), psw_confirmed, cancel.load());
                break;
            }
        } else {
            size_t sl = dst.find_last_of(L"\\/");
            if (sl != std::wstring::npos && !ensure_dir_recursive(dst.substr(0, sl))) {
                final_st = NativeStatus::IoError;
                break;
            }
            int p_code = RARProcessFileW(hArc, RAR_EXTRACT, nullptr, dst.data());
            if (p_code != ERAR_SUCCESS) {
                final_st = rar_code_to_status(p_code, ctx.pwd_requested, password.empty(), psw_confirmed, cancel.load());
                break;
            }
            if (is_enc && (hdr.UnpSize != 0 || hdr.UnpSizeHigh != 0)) {
                psw_confirmed = true;
            }
            ++extracted;
        }
        reset_hdr();
    }

    if (final_st == NativeStatus::Ok && r_code != ERAR_END_ARCHIVE) {
        final_st = rar_code_to_status(r_code, ctx.pwd_requested, password.empty(), psw_confirmed, cancel.load());
    }
    if (ctx.missing_volume && final_st != NativeStatus::Cancelled) {
        final_st = NativeStatus::MissingVolume;
    }
    res.status = final_st;
    res.files_extracted = extracted;
    res.missing_split_volume = ctx.missing_volume;
    if (final_st != NativeStatus::Ok) {
        if (final_st == NativeStatus::NeedPassword) res.error_msg = L"RAR archive requires password";
        else if (final_st == NativeStatus::WrongPassword) res.error_msg = L"Wrong password";
        else if (ctx.missing_volume) res.error_msg = L"Missing split RAR volume";
        else if (final_st == NativeStatus::IoError) res.error_msg = L"RAR I/O error";
        else res.error_msg = L"RAR extraction error";
    }
    } catch (const std::bad_alloc&) {
        res.status = NativeStatus::IoError;
        res.error_msg = L"Out of memory during RAR extraction";
    }
    return res;
}

}  // namespace autozip::native
