// AUTO_ZIP v4.3 - Standalone Native C++20 Win64 Recursive Archive & Disguised Archive Extractor
// Built-in static engines: ZIP/ZIP64 (libdeflate), 7z (7-Zip SDK), RAR4/RAR5 (UnRAR), TAR/GZ/BZ2/XZ/ZSTD.
// Zero external runtime or package dependencies (static /MT CRT, pure Win32 APIs; Bandizip bz.exe optional fallback).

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
#include <shobjidl.h>
#include <shellapi.h>
#include <emmintrin.h>
#include <intrin.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cwctype>
#include <deque>
#include <iostream>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "native_engines.h"

namespace autozip {

// ====================================================================
// Constants & Lookup Tables
// ====================================================================
constexpr uint64_t PROBE_ENTRY_MAX_BYTES = 4ULL * 1024 * 1024;
constexpr uint64_t BZ_HEADER_WINDOW_BYTES = 4ULL * 1024 * 1024;
constexpr uint64_t MMAP_DEEP_SCAN_BYTES = 32ULL * 1024 * 1024;
constexpr uint64_t ZIP_TAIL_SCAN_BYTES = 131072ULL;
constexpr uint64_t MIN_MAGIC_ARCHIVE_BYTES = 32ULL;

constexpr uint8_t SIG_ZIP_LOCAL[4] = {0x50, 0x4B, 0x03, 0x04};
constexpr uint8_t SIG_ZIP_EOCD[4] = {0x50, 0x4B, 0x05, 0x06};
constexpr uint8_t SIG_ZIP_SPANNED[4] = {0x50, 0x4B, 0x07, 0x08};
constexpr uint8_t SIG_ZIP64_LOC[4] = {0x50, 0x4B, 0x06, 0x07};
constexpr uint8_t SIG_ZIP_CD[4] = {0x50, 0x4B, 0x01, 0x02};
constexpr uint8_t SIG_7Z[6] = {0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C};
constexpr uint8_t SIG_RAR4[7] = {0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00};
constexpr uint8_t SIG_RAR5[8] = {0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00};

// ====================================================================
// UTF-8 / UTF-16 & Case Helpers
// ====================================================================
std::wstring utf8_to_wide(std::string_view s, bool strict_utf8 = false) {
    if (s.empty()) return {};
    DWORD flags = strict_utf8 ? MB_ERR_INVALID_CHARS : 0;
    int len = MultiByteToWideChar(CP_UTF8, flags, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (len <= 0) return {};
    std::wstring out(static_cast<size_t>(len), L'\0');
    MultiByteToWideChar(CP_UTF8, flags, s.data(), static_cast<int>(s.size()), out.data(), len);
    return out;
}

std::wstring bytes_to_wide_auto(std::string_view s) {
    if (s.empty()) return {};
    int len = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()), nullptr, 0);
    UINT cp = CP_UTF8;
    DWORD flags = MB_ERR_INVALID_CHARS;
    if (len <= 0) {
        cp = CP_ACP;
        flags = 0;
        len = MultiByteToWideChar(cp, flags, s.data(), static_cast<int>(s.size()), nullptr, 0);
    }
    if (len <= 0) return {};
    std::wstring out(static_cast<size_t>(len), L'\0');
    MultiByteToWideChar(cp, flags, s.data(), static_cast<int>(s.size()), out.data(), len);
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

std::wstring to_lower_ascii_wide(std::wstring_view s) {
    std::wstring out;
    out.reserve(s.size());
    for (wchar_t ch : s) {
        if (ch >= L'A' && ch <= L'Z') {
            out.push_back(static_cast<wchar_t>(ch + (L'a' - L'A')));
        } else {
            out.push_back(ch);
        }
    }
    return out;
}

std::wstring to_lower_win32(std::wstring s) {
    if (!s.empty()) {
        CharLowerBuffW(s.data(), static_cast<DWORD>(s.size()));
    }
    return s;
}

std::string to_lower_ascii(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (unsigned char ch : s) {
        if (ch >= 'A' && ch <= 'Z') {
            out.push_back(static_cast<char>(ch + ('a' - 'A')));
        } else {
            out.push_back(static_cast<char>(ch));
        }
    }
    return out;
}

bool iequals_ascii(std::wstring_view a, std::wstring_view b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        wchar_t ca = (a[i] >= L'A' && a[i] <= L'Z') ? static_cast<wchar_t>(a[i] + 32) : a[i];
        wchar_t cb = (b[i] >= L'A' && b[i] <= L'Z') ? static_cast<wchar_t>(b[i] + 32) : b[i];
        if (ca != cb) return false;
    }
    return true;
}

bool iends_with_ascii(std::wstring_view s, std::wstring_view suffix) {
    if (s.size() < suffix.size()) return false;
    return iequals_ascii(s.substr(s.size() - suffix.size()), suffix);
}

bool istarts_with_ascii(std::wstring_view s, std::wstring_view prefix) {
    if (s.size() < prefix.size()) return false;
    return iequals_ascii(s.substr(0, prefix.size()), prefix);
}

bool icontains_ascii(std::string_view hay, std::string_view needle) {
    if (needle.empty()) return true;
    if (hay.size() < needle.size()) return false;
    std::string lh = to_lower_ascii(hay);
    std::string ln = to_lower_ascii(needle);
    return lh.find(ln) != std::string::npos;
}

std::wstring trim_ws_and_quotes(std::wstring_view sv) {
    while (!sv.empty() && (sv.front() == L' ' || sv.front() == L'\t' || sv.front() == L'\r' || sv.front() == L'\n')) {
        sv.remove_prefix(1);
    }
    while (!sv.empty() && (sv.back() == L' ' || sv.back() == L'\t' || sv.back() == L'\r' || sv.back() == L'\n')) {
        sv.remove_suffix(1);
    }
    if (sv.size() >= 2 && sv.front() == L'"' && sv.back() == L'"') {
        sv.remove_prefix(1);
        sv.remove_suffix(1);
    } else {
        while (!sv.empty() && sv.front() == L'"') sv.remove_prefix(1);
        while (!sv.empty() && sv.back() == L'"') sv.remove_suffix(1);
    }
    return std::wstring(sv);
}

std::wstring get_env_var(const wchar_t* name) {
    DWORD needed = GetEnvironmentVariableW(name, nullptr, 0);
    if (needed == 0) return {};
    std::wstring buf(needed, L'\0');
    DWORD got = GetEnvironmentVariableW(name, buf.data(), needed);
    if (got == 0 || got >= needed) return {};
    buf.resize(got);
    return buf;
}

int get_env_int(const wchar_t* name, int fallback) {
    std::wstring val = get_env_var(name);
    if (val.empty()) return fallback;
    try {
        return std::stoi(val);
    } catch (...) {
        return fallback;
    }
}

std::atomic<bool> g_cancel_requested{false};

BOOL WINAPI console_ctrl_handler(DWORD ctrl_type) {
    if (ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT) {
        g_cancel_requested.store(true, std::memory_order_relaxed);
        return TRUE;
    }
    return FALSE;
}

std::wstring random_hex_8() {
    static std::atomic<uint32_t> seq{0};
    uint32_t s = seq.fetch_add(1, std::memory_order_relaxed);
    uint64_t ticks = GetTickCount64();
    LARGE_INTEGER perf{};
    QueryPerformanceCounter(&perf);
    uint32_t v = static_cast<uint32_t>(
        ticks ^ static_cast<uint64_t>(perf.QuadPart) ^ (static_cast<uint64_t>(GetCurrentProcessId()) << 16) ^
        static_cast<uint64_t>(s * 2654435761U)
    );
    wchar_t buf[16]{};
    swprintf_s(buf, L"%08x", v);
    return buf;
}

// ====================================================================
// Win32 Path & Filesystem Helpers
// ====================================================================
std::wstring path_join(std::wstring_view dir, std::wstring_view child) {
    if (dir.empty()) return std::wstring(child);
    if (child.empty()) return std::wstring(dir);
    std::wstring out(dir);
    while (!out.empty() && (out.back() == L'\\' || out.back() == L'/')) {
        out.pop_back();
    }
    if (!out.empty() && out.back() == L':') {
        out.push_back(L'\\');
    } else {
        out.push_back(L'\\');
    }
    while (!child.empty() && (child.front() == L'\\' || child.front() == L'/')) {
        child.remove_prefix(1);
    }
    out.append(child);
    return out;
}

std::wstring path_parent(std::wstring_view p) {
    while (p.size() > 3 && (p.back() == L'\\' || p.back() == L'/')) {
        p.remove_suffix(1);
    }
    size_t pos = p.find_last_of(L"\\/");
    if (pos == std::wstring_view::npos) return {};
    if (pos == 2 && p.size() >= 3 && p[1] == L':') {
        return std::wstring(p.substr(0, 3));
    }
    if (pos == 0) return std::wstring(p.substr(0, 1));
    return std::wstring(p.substr(0, pos));
}

std::wstring path_filename(std::wstring_view p) {
    while (p.size() > 1 && (p.back() == L'\\' || p.back() == L'/')) {
        p.remove_suffix(1);
    }
    size_t pos = p.find_last_of(L"\\/");
    if (pos == std::wstring_view::npos) return std::wstring(p);
    return std::wstring(p.substr(pos + 1));
}

std::wstring path_ext(std::wstring_view p) {
    std::wstring fn = path_filename(p);
    size_t dot = fn.find_last_of(L'.');
    if (dot == std::wstring::npos || dot == 0) return {};
    return to_lower_ascii_wide(std::wstring_view(fn).substr(dot));
}

std::wstring path_stem(std::wstring_view p) {
    std::wstring fn = path_filename(p);
    size_t dot = fn.find_last_of(L'.');
    if (dot == std::wstring::npos || dot == 0) return fn;
    return fn.substr(0, dot);
}

std::wstring path_full(const std::wstring& p) {
    DWORD needed = GetFullPathNameW(p.c_str(), 0, nullptr, nullptr);
    if (needed == 0) return p;
    std::wstring out(needed, L'\0');
    DWORD got = GetFullPathNameW(p.c_str(), needed, out.data(), nullptr);
    if (got == 0 || got >= needed) return p;
    out.resize(got);
    while (out.size() > 3 && out.back() == L'\\') {
        out.pop_back();
    }
    return out;
}

std::wstring to_win32_long_path(const std::wstring& p) {
    if (p.empty()) return p;
    if (p.starts_with(L"\\\\?\\") || p.starts_with(L"\\\\.\\")) return p;
    std::wstring norm = p;
    for (wchar_t& ch : norm) {
        if (ch == L'/') ch = L'\\';
    }
    bool is_abs_drive = norm.size() >= 3 && norm[1] == L':' && norm[2] == L'\\';
    bool is_unc = norm.starts_with(L"\\\\");
    if (norm.size() < 240 && (is_abs_drive || is_unc)) return norm;
    std::wstring full = path_full(norm);
    if (full.size() < 240 || full.starts_with(L"\\\\?\\") || full.starts_with(L"\\\\.\\")) return full;
    if (full.starts_with(L"\\\\")) return L"\\\\?\\UNC\\" + full.substr(2);
    if (full.size() >= 3 && full[1] == L':' && full[2] == L'\\') return L"\\\\?\\" + full;
    return full;
}

std::wstring get_exe_dir() {
    wchar_t buf[MAX_PATH * 4]{};
    DWORD n = GetModuleFileNameW(nullptr, buf, static_cast<DWORD>(std::size(buf)));
    if (n == 0 || n >= std::size(buf)) return L".";
    return path_parent(std::wstring_view(buf, n));
}

std::wstring get_temp_root() {
    wchar_t buf[MAX_PATH * 2]{};
    DWORD n = GetTempPathW(static_cast<DWORD>(std::size(buf)), buf);
    if (n == 0 || n >= std::size(buf)) return L".";
    std::wstring s(buf, n);
    while (s.size() > 3 && s.back() == L'\\') s.pop_back();
    return s;
}

bool file_exists(const std::wstring& p) {
    DWORD attr = GetFileAttributesW(to_win32_long_path(p).c_str());
    return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

bool dir_exists(const std::wstring& p) {
    DWORD attr = GetFileAttributesW(to_win32_long_path(p).c_str());
    return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

bool path_exists(const std::wstring& p) {
    return GetFileAttributesW(to_win32_long_path(p).c_str()) != INVALID_FILE_ATTRIBUTES;
}

bool get_file_size(const std::wstring& p, uint64_t& out_size) {
    WIN32_FILE_ATTRIBUTE_DATA fad{};
    if (!GetFileAttributesExW(to_win32_long_path(p).c_str(), GetFileExInfoStandard, &fad)) return false;
    if (fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) return false;
    out_size = (static_cast<uint64_t>(fad.nFileSizeHigh) << 32) | fad.nFileSizeLow;
    return true;
}

bool ensure_dir_recursive(const std::wstring& dir) {
    return native::ensure_dir_recursive(dir);
}

bool remove_dir_recursive(const std::wstring& dir) {
    if (!dir_exists(dir)) return true;
    WIN32_FIND_DATAW ffd{};
    std::wstring pat = path_join(dir, L"*");
    HANDLE hFind = FindFirstFileExW(to_win32_long_path(pat).c_str(), FindExInfoBasic, &ffd, FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH);
    if (hFind != INVALID_HANDLE_VALUE) {
        do {
            std::wstring_view name(ffd.cFileName);
            if (name == L"." || name == L"..") continue;
            std::wstring child = path_join(dir, name);
            std::wstring lp_child = to_win32_long_path(child);
            if (ffd.dwFileAttributes & FILE_ATTRIBUTE_READONLY) {
                SetFileAttributesW(lp_child.c_str(), ffd.dwFileAttributes & ~FILE_ATTRIBUTE_READONLY);
            }
            if (ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                if (ffd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
                    RemoveDirectoryW(lp_child.c_str());
                } else {
                    remove_dir_recursive(child);
                }
            } else {
                DeleteFileW(lp_child.c_str());
            }
        } while (FindNextFileW(hFind, &ffd));
        FindClose(hFind);
    }
    std::wstring lp_dir = to_win32_long_path(dir);
    DWORD dir_attr = GetFileAttributesW(lp_dir.c_str());
    if (dir_attr != INVALID_FILE_ATTRIBUTES && (dir_attr & FILE_ATTRIBUTE_READONLY)) {
        SetFileAttributesW(lp_dir.c_str(), dir_attr & ~FILE_ATTRIBUTE_READONLY);
    }
    return RemoveDirectoryW(lp_dir.c_str()) != 0;
}

bool remove_dir_recursive_retry(const std::wstring& dir, int max_attempts = 4) {
    for (int i = 0; i < max_attempts; ++i) {
        if (remove_dir_recursive(dir) || !dir_exists(dir)) return true;
        Sleep(25);
    }
    return !dir_exists(dir);
}

bool is_dir_non_empty(const std::wstring& dir) {
    if (!dir_exists(dir)) return false;
    WIN32_FIND_DATAW ffd{};
    std::wstring pat = path_join(dir, L"*");
    HANDLE hFind = FindFirstFileExW(to_win32_long_path(pat).c_str(), FindExInfoBasic, &ffd, FindExSearchNameMatch, nullptr, 0);
    if (hFind == INVALID_HANDLE_VALUE) return false;
    bool has_item = false;
    do {
        std::wstring_view name(ffd.cFileName);
        if (name != L"." && name != L"..") {
            has_item = true;
            break;
        }
    } while (FindNextFileW(hFind, &ffd));
    FindClose(hFind);
    return has_item;
}

bool is_path_within(const std::wstring& child, const std::wstring& root) {
    if (child.empty() || root.empty()) return false;
    std::wstring nc = to_lower_win32(path_full(child));
    std::wstring nr = to_lower_win32(path_full(root));
    if (nc.empty() || nr.empty()) return false;
    while (nr.size() > 3 && nr.back() == L'\\') nr.pop_back();
    if (nc == nr) return true;
    if (nc.size() <= nr.size()) return false;
    if (nc.compare(0, nr.size(), nr) != 0) return false;
    return nr.back() == L'\\' || nc[nr.size()] == L'\\';
}

std::wstring make_temp_dir(const std::wstring& base_parent, const wchar_t* prefix) {
    for (int i = 0; i < 16; ++i) {
        std::wstring cand = path_join(base_parent, std::wstring(prefix) + random_hex_8());
        if (CreateDirectoryW(to_win32_long_path(cand).c_str(), nullptr)) {
            return cand;
        }
    }
    return {};
}

// ====================================================================
// Console ANSI Color, UTF-8/UTF-16 I/O & Rotating Logger
// ====================================================================
void enable_windows_ansi() {
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    if (hOut != INVALID_HANDLE_VALUE) {
        DWORD mode = 0;
        if (GetConsoleMode(hOut, &mode)) {
            SetConsoleMode(hOut, mode | 0x0004 /* ENABLE_VIRTUAL_TERMINAL_PROCESSING */);
        }
    }
}

void write_stdout_line(std::wstring_view line, const wchar_t* ansi_color) {
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    if (hOut == INVALID_HANDLE_VALUE) return;

    std::wstring payload;
    if (ansi_color && ansi_color[0] != L'\0') {
        payload.append(ansi_color);
        payload.append(line);
        payload.append(L"\x1b[0m\r\n");
    } else {
        payload.append(line);
        payload.append(L"\r\n");
    }

    DWORD mode = 0;
    if (GetFileType(hOut) == FILE_TYPE_CHAR && GetConsoleMode(hOut, &mode)) {
        DWORD written = 0;
        WriteConsoleW(hOut, payload.data(), static_cast<DWORD>(payload.size()), &written, nullptr);
    } else {
        std::string u8 = wide_to_utf8(payload);
        DWORD written = 0;
        WriteFile(hOut, u8.data(), static_cast<DWORD>(u8.size()), &written, nullptr);
    }
}

bool read_line_utf16(std::wstring& out_line) {
    out_line.clear();
    HANDLE hIn = GetStdHandle(STD_INPUT_HANDLE);
    if (hIn == INVALID_HANDLE_VALUE) return false;

    DWORD mode = 0;
    if (GetFileType(hIn) == FILE_TYPE_CHAR && GetConsoleMode(hIn, &mode)) {
        wchar_t buf[2048]{};
        DWORD read_chars = 0;
        if (!ReadConsoleW(hIn, buf, static_cast<DWORD>(std::size(buf) - 1), &read_chars, nullptr)) {
            return false;
        }
        if (read_chars == 0) return false;
        out_line.assign(buf, read_chars);
        while (!out_line.empty() && (out_line.back() == L'\r' || out_line.back() == L'\n')) {
            out_line.pop_back();
        }
        return true;
    }

    std::string raw;
    char ch = 0;
    DWORD got = 0;
    while (ReadFile(hIn, &ch, 1, &got, nullptr) && got == 1) {
        if (ch == '\n') break;
        if (ch != '\r') raw.push_back(ch);
    }
    if (raw.empty() && got == 0) return false;
    out_line = bytes_to_wide_auto(raw);
    return true;
}

class Logger {
public:
    Logger(const std::wstring& log_dir, const std::wstring& script_dir) {
        std::wstring legacy_boot = path_join(script_dir, L"_boot.log");
        if (file_exists(legacy_boot)) {
            DeleteFileW(to_win32_long_path(legacy_boot).c_str());
        }
        if (log_dir.empty() || !ensure_dir_recursive(log_dir)) return;

        // Rotate extract_*.log keeping latest 29 before opening new one
        struct LogEntry {
            FILETIME ft;
            std::wstring path;
        };
        std::vector<LogEntry> old_logs;
        WIN32_FIND_DATAW ffd{};
        std::wstring pat = path_join(log_dir, L"extract_*.log");
        HANDLE hFind = FindFirstFileExW(to_win32_long_path(pat).c_str(), FindExInfoBasic, &ffd, FindExSearchNameMatch, nullptr, 0);
        if (hFind != INVALID_HANDLE_VALUE) {
            do {
                if ((ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
                    old_logs.push_back({ffd.ftLastWriteTime, path_join(log_dir, ffd.cFileName)});
                }
            } while (FindNextFileW(hFind, &ffd));
            FindClose(hFind);
        }
        if (old_logs.size() >= 30) {
            std::sort(old_logs.begin(), old_logs.end(), [](const LogEntry& a, const LogEntry& b) {
                return CompareFileTime(&a.ft, &b.ft) > 0;
            });
            for (size_t i = 29; i < old_logs.size(); ++i) {
                DeleteFileW(to_win32_long_path(old_logs[i].path).c_str());
            }
        }

        SYSTEMTIME st{};
        GetLocalTime(&st);
        wchar_t fname[64]{};
        swprintf_s(fname, L"extract_%04d%02d%02d_%02d%02d%02d_%s.log",
                   st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, random_hex_8().substr(0, 5).c_str());
        log_path_ = path_join(log_dir, fname);
        h_file_ = CreateFileW(to_win32_long_path(log_path_).c_str(), FILE_APPEND_DATA, FILE_SHARE_READ, nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    }

    ~Logger() {
        if (h_file_ != INVALID_HANDLE_VALUE) {
            CloseHandle(h_file_);
        }
    }

    Logger(const Logger&) = delete;
    Logger& operator=(const Logger&) = delete;

    void log(std::wstring_view msg = L"") {
        if (msg.empty()) {
            write_stdout_line(L"", nullptr);
            append_utf8("\r\n");
            return;
        }

        std::wstring_view stripped = msg;
        while (!stripped.empty() && (stripped.front() == L' ' || stripped.front() == L'\t')) {
            stripped.remove_prefix(1);
        }

        const wchar_t* color = nullptr;
        if (stripped.starts_with(L"[OK]") || stripped.starts_with(L"[DONE]")) {
            color = L"\x1b[92m";
        } else if (stripped.starts_with(L"[FAIL]") || stripped.starts_with(L"[ERROR]")) {
            color = L"\x1b[91m";
        } else if (stripped.starts_with(L"[SKIP]") || stripped.starts_with(L"[WARN]") || stripped.starts_with(L"[CANCEL]")) {
            color = L"\x1b[93m";
        } else if (stripped.starts_with(L"[EXTRACT]") || stripped.starts_with(L"[EXTRACT ") || stripped.starts_with(L"====")) {
            color = L"\x1b[96m";
        } else if (stripped.starts_with(L"[INFO]") || stripped.starts_with(L"[SCAN]") ||
                   stripped.starts_with(L"+") || stripped.starts_with(L"- ")) {
            color = L"\x1b[90m";
        }

        write_stdout_line(msg, color);

        if (h_file_ != INVALID_HANDLE_VALUE) {
            SYSTEMTIME st{};
            GetLocalTime(&st);
            char ts[32]{};
            sprintf_s(ts, "%04d-%02d-%02d %02d:%02d:%02d.%02d ",
                      st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds / 10);
            std::string line = ts;
            line.append(wide_to_utf8(msg));
            line.append("\r\n");
            append_utf8(line);
        }
    }

private:
    void append_utf8(std::string_view text) {
        if (h_file_ == INVALID_HANDLE_VALUE || text.empty()) return;
        DWORD written = 0;
        WriteFile(h_file_, text.data(), static_cast<DWORD>(text.size()), &written, nullptr);
    }

    std::wstring log_path_;
    HANDLE h_file_ = INVALID_HANDLE_VALUE;
};

// ====================================================================
// Bandizip Auto-Discovery (Portable across PCs without config)
// ====================================================================
std::wstring read_reg_string(HKEY root, const wchar_t* subkey, const wchar_t* value_name, REGSAM wow_flag) {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, subkey, 0, KEY_READ | wow_flag, &hKey) != ERROR_SUCCESS) return {};
    DWORD type = 0;
    DWORD cb = 0;
    std::wstring result;
    if (RegQueryValueExW(hKey, value_name, nullptr, &type, nullptr, &cb) == ERROR_SUCCESS &&
        (type == REG_SZ || type == REG_EXPAND_SZ) && cb >= sizeof(wchar_t)) {
        std::wstring buf(cb / sizeof(wchar_t), L'\0');
        if (RegQueryValueExW(hKey, value_name, nullptr, &type, reinterpret_cast<LPBYTE>(buf.data()), &cb) == ERROR_SUCCESS) {
            while (!buf.empty() && buf.back() == L'\0') buf.pop_back();
            if (type == REG_EXPAND_SZ && !buf.empty()) {
                DWORD exp_len = ExpandEnvironmentStringsW(buf.c_str(), nullptr, 0);
                if (exp_len > 0) {
                    std::wstring exp_buf(exp_len, L'\0');
                    DWORD got = ExpandEnvironmentStringsW(buf.c_str(), exp_buf.data(), exp_len);
                    if (got > 0 && got <= exp_len) {
                        while (!exp_buf.empty() && exp_buf.back() == L'\0') exp_buf.pop_back();
                        buf = std::move(exp_buf);
                    }
                }
            }
            result = trim_ws_and_quotes(buf);
        }
    }
    RegCloseKey(hKey);
    return result;
}

std::wstring find_bandizip_exe(const std::wstring& exe_dir) {
    // 1. Explicit BZ environment variable
    std::wstring env_bz = trim_ws_and_quotes(get_env_var(L"BZ"));
    if (!env_bz.empty() && file_exists(env_bz)) return env_bz;

    // 2. Portable bz.exe next to AUTO_ZIP.exe
    std::wstring local_bz = path_join(exe_dir, L"bz.exe");
    if (file_exists(local_bz)) return local_bz;

    // 3. Standard install locations
    std::vector<std::wstring> fixed_paths = {
        L"C:\\Program Files\\Bandizip\\bz.exe",
        L"C:\\Program Files (x86)\\Bandizip\\bz.exe",
    };
    if (auto pw64 = get_env_var(L"ProgramW6432"); !pw64.empty()) {
        fixed_paths.push_back(path_join(pw64, L"Bandizip\\bz.exe"));
    }
    if (auto lad = get_env_var(L"LOCALAPPDATA"); !lad.empty()) {
        fixed_paths.push_back(path_join(lad, L"Bandizip\\bz.exe"));
    }
    for (const auto& cand : fixed_paths) {
        if (file_exists(cand)) return cand;
    }

    // 4. System PATH lookup
    wchar_t path_buf[MAX_PATH * 4]{};
    if (SearchPathW(nullptr, L"bz.exe", nullptr, static_cast<DWORD>(std::size(path_buf)), path_buf, nullptr) > 0) {
        if (file_exists(path_buf)) return path_buf;
    }

    // 5. Windows Registry lookup (App Paths & Bandizip keys)
    const REGSAM flags[2] = {KEY_WOW64_64KEY, KEY_WOW64_32KEY};
    for (REGSAM wow : flags) {
        if (auto ap = read_reg_string(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\Bandizip.exe", nullptr, wow); !ap.empty()) {
            std::wstring cand = path_join(path_parent(ap), L"bz.exe");
            if (file_exists(cand)) return cand;
        }
        for (HKEY hive : {HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER}) {
            for (const wchar_t* val : {L"ProgramFolder", static_cast<const wchar_t*>(nullptr)}) {
                if (auto pf = read_reg_string(hive, L"SOFTWARE\\Bandizip", val, wow); !pf.empty()) {
                    std::wstring cand = dir_exists(pf) ? path_join(pf, L"bz.exe") : path_join(path_parent(pf), L"bz.exe");
                    if (file_exists(cand)) return cand;
                }
            }
        }
    }

    return {};
}

// ====================================================================
// Extension & Suffix Tables
// ====================================================================
const std::unordered_set<std::wstring>& archive_extensions() {
    static const std::unordered_set<std::wstring> s = {
        L".zip", L".zipx", L".7z", L".rar", L".tar", L".gz", L".tgz", L".bz2", L".tbz", L".tbz2",
        L".xz", L".txz", L".zst", L".tzst", L".lz4", L".cab", L".iso", L".udf", L".img",
        L".lzh", L".lha", L".arj", L".ace", L".wim", L".esd", L".swm", L".xar", L".pkg",
        L".alz", L".egg", L".b1", L".cpio", L".rpm", L".deb", L".dmg", L".vhd", L".vhdx",
        L".cbz", L".cbr", L".cb7",
        L".000", L".001", L".r00", L".z01", L".zx01"
    };
    return s;
}

const std::unordered_set<std::wstring>& zip_container_extensions() {
    static const std::unordered_set<std::wstring> s = {
        L".docx", L".xlsx", L".pptx", L".docm", L".xlsm", L".pptm", L".dotx", L".xltx", L".potx",
        L".odt", L".ods", L".odp", L".epub", L".apk", L".aab", L".jar", L".war", L".ear",
        L".xpi", L".vsix", L".nupkg", L".whl", L".ipa", L".kra", L".ora", L".pages", L".numbers", L".key"
    };
    return s;
}

const std::unordered_set<std::wstring>& media_extensions() {
    static const std::unordered_set<std::wstring> s = {
        L".mp4", L".mkv", L".avi", L".mov", L".wmv", L".flv", L".webm", L".ts", L".m2ts", L".mpg", L".mpeg", L".m4v", L".rmvb", L".rm",
        L".mp3", L".flac", L".wav", L".m4a", L".ogg", L".aac", L".wma", L".opus", L".ape",
        L".jpg", L".jpeg", L".png", L".gif", L".bmp", L".webp", L".tif", L".tiff", L".heic", L".avif", L".ico", L".psd"
    };
    return s;
}

const std::unordered_set<std::wstring>& plain_text_extensions() {
    static const std::unordered_set<std::wstring> s = {
        L".txt", L".md", L".log", L".ini", L".cfg", L".conf", L".json", L".xml", L".yaml", L".yml",
        L".csv", L".tsv", L".html", L".htm", L".css", L".js", L".ts", L".py", L".bat", L".cmd", L".ps1",
        L".sh", L".c", L".cpp", L".h", L".java", L".go", L".rs", L".nfo", L".srt", L".ass", L".ssa", L".vtt", L".lrc", L".url"
    };
    return s;
}

bool strip_incomplete_download_suffix(std::wstring_view fname, std::wstring_view& out_stripped) {
    static constexpr const wchar_t* partial_exts[] = {
        L".downloading", L".crdownload", L".aria2", L".bc!", L".!ut", L".!qb"
    };
    for (const wchar_t* pe : partial_exts) {
        size_t len = wcslen(pe);
        if (fname.size() > len && iends_with_ascii(fname, pe)) {
            out_stripped = fname.substr(0, fname.size() - len);
            return !out_stripped.empty();
        }
    }
    return false;
}

bool is_junk_filename(std::wstring_view fname) {
    if (fname.starts_with(L"._")) return true;
    if (iequals_ascii(fname, L".ds_store") || iequals_ascii(fname, L"thumbs.db") || iequals_ascii(fname, L"desktop.ini")) {
        return true;
    }
    std::wstring_view dummy;
    return strip_incomplete_download_suffix(fname, dummy);
}

// ====================================================================
// Subsystem 1: Multi-Volume Classification, Obfuscation & Hardlink Staging
// ====================================================================
enum class VolumeKind {
    Single,
    DotNumExt,
    PartArchive,
    OldRarCont,
    SplitZipCont,
    SplitZipxCont,
    GenericNum
};

struct VolumeInfo {
    bool is_explicit_volume = false;
    bool is_cont = false;
    bool is_obfuscated = false;
    bool can_have_siblings = false;
    std::wstring canonical_name;
    std::wstring group_name;
    std::wstring stem;
    std::wstring base_ext;
    std::wstring disguise_suffix;
    VolumeKind kind = VolumeKind::Single;
    int part_num = -1;
};

bool is_all_ascii_digits(std::wstring_view sv) {
    if (sv.empty()) return false;
    for (wchar_t c : sv) {
        if (c < L'0' || c > L'9') return false;
    }
    return true;
}

bool parse_ascii_int(std::wstring_view sv, int& out) {
    if (!is_all_ascii_digits(sv) || sv.size() > 7) return false;
    int v = 0;
    for (wchar_t c : sv) v = v * 10 + (c - L'0');
    out = v;
    return true;
}

bool ends_with_dot_num_ext_stem(std::wstring_view s) {
    static constexpr const wchar_t* exts[] = {
        L".7z", L".zip", L".zipx", L".rar", L".tar", L".iso", L".gz", L".bz2", L".xz", L".zst", L".cab"
    };
    for (const wchar_t* ext : exts) {
        if (iends_with_ascii(s, ext) && s.size() > wcslen(ext)) return true;
    }
    return false;
}

VolumeInfo classify_raw_name(std::wstring_view clean_name) {
    VolumeInfo info;
    info.canonical_name = std::wstring(clean_name);
    info.group_name = std::wstring(clean_name);

    size_t dot = clean_name.find_last_of(L'.');
    if (dot != std::wstring_view::npos && dot > 0) {
        std::wstring_view before_dot = clean_name.substr(0, dot);
        std::wstring_view after_dot = clean_name.substr(dot + 1);

        // 1. DotNumExt: <stem>.<arc_ext>.<2..4 digits>
        if (after_dot.size() >= 2 && after_dot.size() <= 4 && is_all_ascii_digits(after_dot) &&
            ends_with_dot_num_ext_stem(before_dot)) {
            int num = 0;
            parse_ascii_int(after_dot, num);
            info.is_explicit_volume = true;
            info.can_have_siblings = true;
            info.is_cont = (num > 1);
            info.group_name = std::wstring(before_dot);
            info.stem = std::wstring(before_dot);
            info.kind = VolumeKind::DotNumExt;
            info.part_num = num;
            return info;
        }

        // 2. PartArchive: <stem>.part<digits>.(rar|7z|zip|zipx|exe)
        if (iequals_ascii(after_dot, L"rar") || iequals_ascii(after_dot, L"7z") ||
            iequals_ascii(after_dot, L"zip") || iequals_ascii(after_dot, L"zipx") ||
            iequals_ascii(after_dot, L"exe")) {
            size_t prev_dot = before_dot.find_last_of(L'.');
            if (prev_dot != std::wstring_view::npos && prev_dot > 0) {
                std::wstring_view seg = before_dot.substr(prev_dot + 1);
                if (istarts_with_ascii(seg, L"part")) {
                    std::wstring_view digits = seg.substr(4);
                    int num = 0;
                    if (parse_ascii_int(digits, num)) {
                        std::wstring base_ext = iequals_ascii(after_dot, L"exe")
                            ? L".rar"
                            : (L"." + to_lower_ascii_wide(after_dot));
                        info.is_explicit_volume = true;
                        info.can_have_siblings = true;
                        info.is_cont = (num > 1);
                        info.stem = std::wstring(before_dot.substr(0, prev_dot));
                        info.base_ext = base_ext;
                        info.group_name = info.stem + base_ext;
                        info.kind = VolumeKind::PartArchive;
                        info.part_num = num;
                        return info;
                    }
                }
            }
        }

        // 3. OldRarCont: <stem>.[rs]<2..3 digits> (.r00..r99 => 0..99, .s00..s99 => 100..199)
        if ((after_dot.size() == 3 || after_dot.size() == 4) &&
            (after_dot[0] == L'r' || after_dot[0] == L'R' || after_dot[0] == L's' || after_dot[0] == L'S') &&
            is_all_ascii_digits(after_dot.substr(1))) {
            int num = 0;
            parse_ascii_int(after_dot.substr(1), num);
            if (after_dot[0] == L's' || after_dot[0] == L'S') num += 100;
            info.is_explicit_volume = true;
            info.can_have_siblings = true;
            info.is_cont = true;
            info.stem = std::wstring(before_dot);
            info.base_ext = L".rar";
            info.group_name = info.stem + L".rar";
            info.kind = VolumeKind::OldRarCont;
            info.part_num = num;
            return info;
        }

        // 4. SplitZipCont: <stem>.z<2..3 digits>
        if ((after_dot.size() == 3 || after_dot.size() == 4) &&
            (after_dot[0] == L'z' || after_dot[0] == L'Z') &&
            is_all_ascii_digits(after_dot.substr(1))) {
            int num = 0;
            parse_ascii_int(after_dot.substr(1), num);
            info.is_explicit_volume = true;
            info.can_have_siblings = true;
            info.is_cont = true;
            info.stem = std::wstring(before_dot);
            info.base_ext = L".zip";
            info.group_name = info.stem + L".zip";
            info.kind = VolumeKind::SplitZipCont;
            info.part_num = num;
            return info;
        }

        // 5. SplitZipxCont: <stem>.zx<2..3 digits>
        if ((after_dot.size() == 4 || after_dot.size() == 5) &&
            istarts_with_ascii(after_dot, L"zx") &&
            is_all_ascii_digits(after_dot.substr(2))) {
            int num = 0;
            parse_ascii_int(after_dot.substr(2), num);
            info.is_explicit_volume = true;
            info.can_have_siblings = true;
            info.is_cont = true;
            info.stem = std::wstring(before_dot);
            info.base_ext = L".zipx";
            info.group_name = info.stem + L".zipx";
            info.kind = VolumeKind::SplitZipxCont;
            info.part_num = num;
            return info;
        }

        // 6. GenericNum: <stem>.<3..4 digits>
        if ((after_dot.size() == 3 || after_dot.size() == 4) && is_all_ascii_digits(after_dot)) {
            int num = 0;
            parse_ascii_int(after_dot, num);
            info.is_explicit_volume = true;
            info.can_have_siblings = true;
            info.is_cont = (num > 1);
            info.stem = std::wstring(before_dot);
            info.group_name = info.stem;
            info.kind = VolumeKind::GenericNum;
            info.part_num = num;
            return info;
        }

        // 7. Potential main volume for OldRar (.rar), SplitZip (.zip), SplitZipx (.zipx)
        if (iequals_ascii(after_dot, L"rar") || iequals_ascii(after_dot, L"zip") || iequals_ascii(after_dot, L"zipx")) {
            info.can_have_siblings = true;
            info.stem = std::wstring(before_dot);
            info.base_ext = L"." + to_lower_ascii_wide(after_dot);
        }
    }

    return info;
}

bool is_core_archive_tail(std::wstring_view s) {
    static constexpr const wchar_t* core_exts[] = {
        L".7z", L".rar", L".zip", L".zipx", L".tar", L".tgz", L".gz", L".bz2",
        L".xz", L".zst", L".cab", L".iso", L".wim", L".alz", L".egg", L".lzh"
    };
    for (const wchar_t* ce : core_exts) {
        size_t len = wcslen(ce);
        if (s.size() > len && iends_with_ascii(s, ce)) return true;
    }
    return false;
}

bool strip_one_disguise_suffix(std::wstring_view cur, std::wstring_view& next_sv) {
    static constexpr const wchar_t* disguise_exts[] = {
        L".mp4", L".mkv", L".avi", L".mov", L".wmv", L".flv", L".ts", L".webm", L".rmvb",
        L".3gp", L".m4v", L".mp4v",
        L".mp3", L".flac", L".wav", L".m4a", L".ogg", L".aac", L".opus",
        L".jpg", L".jpeg", L".png", L".gif", L".webp", L".bmp", L".ico", L".svg",
        L".tif", L".tiff", L".heic", L".avif", L".psd",
        L".pdf", L".txt", L".doc", L".docx", L".xls", L".xlsx", L".ppt", L".pptx", L".apk",
        L".epub", L".rtf", L".csv", L".xml", L".json", L".html", L".htm", L".md",
        L".srt", L".ass", L".vtt", L".nfo", L".7zip",
        L".bak", L".bin", L".dat", L".tmp", L".del", L".delete", L".rename",
        L".log", L".cfg", L".ini", L".old", L".orig", L".remove", L".change", L".fix", L".ext",
        L".删", L".刪", L".改", L".去", L".删我", L".刪我", L".删掉", L".刪掉",
        L".去掉", L".改名", L".后缀", L".後綴", L".重命名"
    };
    for (const wchar_t* ext : disguise_exts) {
        size_t len = wcslen(ext);
        if (cur.size() > len + 1 && iends_with_ascii(cur, ext)) {
            next_sv = cur.substr(0, cur.size() - len);
            return true;
        }
    }

    static constexpr const wchar_t* copy_suffixes[] = {
        L" - 副本", L" - 複本", L" - copy", L"_副本", L"_複本", L"_copy", L"-副本", L"-copy"
    };
    for (const wchar_t* cs : copy_suffixes) {
        size_t len = wcslen(cs);
        if (cur.size() > len + 1 && iends_with_ascii(cur, cs)) {
            next_sv = cur.substr(0, cur.size() - len);
            return true;
        }
    }

    static constexpr const wchar_t* cjk_tags[] = {
        L"改回后缀", L"改回後綴", L"去掉后缀", L"去掉後綴", L"删除后缀", L"刪除後綴",
        L"删掉后缀", L"刪掉後綴", L"删后缀", L"刪後綴", L"改副檔名", L"改副档名",
        L"改扩展名", L"改格式", L"去后缀", L"去後綴",
        L"删掉我", L"刪掉我", L"删除我", L"刪除我", L"去掉我", L"改后缀", L"改後綴", L"重命名",
        L"防和谐", L"防和諧", L"防爆", L"改回",
        L"删我", L"刪我", L"去我", L"改我", L"删掉", L"刪掉", L"删除", L"刪除",
        L"去掉", L"改名", L"后缀", L"後綴",
        L"删", L"刪", L"改", L"去"
    };
    for (const wchar_t* tag : cjk_tags) {
        size_t len = wcslen(tag);
        if (cur.size() > len && cur.ends_with(tag)) {
            std::wstring_view rem = cur.substr(0, cur.size() - len);
            if (!rem.empty() && (rem.back() == L'_' || rem.back() == L'-' || rem.back() == L' ' || rem.back() == L'.')) {
                rem.remove_suffix(1);
            }
            if (!rem.empty()) {
                next_sv = rem;
                return true;
            }
        }
    }

    // Trailing (N), [N], （N）, or 【N】
    if (cur.size() >= 4 && (cur.back() == L')' || cur.back() == L']' || cur.back() == L'）' || cur.back() == L'】')) {
        wchar_t open_ch = L'(';
        if (cur.back() == L']') open_ch = L'[';
        else if (cur.back() == L'）') open_ch = L'（';
        else if (cur.back() == L'】') open_ch = L'【';
        size_t pos = cur.find_last_of(open_ch);
        if (pos != std::wstring_view::npos && pos > 1 && pos + 2 <= cur.size()) {
            std::wstring_view inside = cur.substr(pos + 1, cur.size() - pos - 2);
            if (is_all_ascii_digits(inside)) {
                std::wstring_view rem = cur.substr(0, pos);
                while (!rem.empty() && rem.back() == L' ') rem.remove_suffix(1);
                if (!rem.empty()) {
                    next_sv = rem;
                    return true;
                }
            }
        }
    }

    // Trailing single '_' or '-' directly after archive/volume extension
    if (cur.size() > 3 && (cur.back() == L'_' || cur.back() == L'-')) {
        std::wstring_view cand = cur.substr(0, cur.size() - 1);
        VolumeInfo vi = classify_raw_name(cand);
        std::wstring cext = path_ext(cand);
        if (vi.is_explicit_volume || (!cext.empty() && archive_extensions().contains(cext))) {
            next_sv = cand;
            return true;
        }
    }

    // Trailing '1' directly after archive ext (.7z1, .rar1, .zip1, .zipx1, .tar1)
    static constexpr const wchar_t* trail1_exts[] = {L".7z1", L".rar1", L".zip1", L".zipx1", L".tar1"};
    for (const wchar_t* ext : trail1_exts) {
        size_t len = wcslen(ext);
        if (cur.size() > len && iends_with_ascii(cur, ext)) {
            next_sv = cur.substr(0, cur.size() - 1);
            return true;
        }
    }

    // Arbitrary trailing custom suffix after a valid archive/volume extension (e.g., .7z.001.baiduyun, .7z.删掉后解压)
    size_t dot = cur.find_last_of(L'.');
    if (dot != std::wstring_view::npos && dot > 1 && dot + 1 < cur.size()) {
        std::wstring_view before_dot = cur.substr(0, dot);
        std::wstring_view tail_ext = cur.substr(dot);
        if (tail_ext.size() >= 2 && tail_ext.size() <= 25) {
            std::wstring_view inc_dummy;
            bool is_non_disguise = strip_incomplete_download_suffix(cur, inc_dummy);
            if (!is_non_disguise) {
                static constexpr const wchar_t* non_disguise_tail_exts[] = {
                    L".md5", L".sha1", L".sha256", L".sha512", L".sfv", L".sig", L".asc",
                    L".par", L".par2", L".torrent", L".lnk", L".url", L".exe", L".msi", L".dll", L".sys"
                };
                for (const wchar_t* nd : non_disguise_tail_exts) {
                    if (iequals_ascii(tail_ext, nd)) {
                        is_non_disguise = true;
                        break;
                    }
                }
            }
            if (!is_non_disguise) {
                std::wstring low_tail = to_lower_ascii_wide(tail_ext);
                if (!archive_extensions().contains(low_tail) && !classify_raw_name(cur).is_explicit_volume) {
                    if (classify_raw_name(before_dot).is_explicit_volume || is_core_archive_tail(before_dot)) {
                        next_sv = before_dot;
                        return true;
                    }
                }
            }
        }
    }

    return false;
}

std::pair<std::wstring, std::wstring> strip_disguise_suffix(std::wstring_view filename) {
    std::wstring_view cur = filename;
    std::wstring_view next_sv;
    for (int pass = 0; pass < 4; ++pass) {
        if (!strip_one_disguise_suffix(cur, next_sv)) break;
        if (next_sv.empty() || next_sv == L".") break;
        cur = next_sv;
    }

    if (cur.size() != filename.size()) {
        VolumeInfo probe = classify_raw_name(cur);
        std::wstring ext = path_ext(cur);
        if (probe.is_explicit_volume || (!ext.empty() && archive_extensions().contains(ext))) {
            return {std::wstring(cur), std::wstring(filename.substr(cur.size()))};
        }
    }
    return {std::wstring(filename), L""};
}

VolumeInfo classify_volume(std::wstring_view filename) {
    auto [clean_name, disguise_suffix] = strip_disguise_suffix(filename);
    VolumeInfo info = classify_raw_name(clean_name);
    info.is_obfuscated = !disguise_suffix.empty();
    info.disguise_suffix = std::move(disguise_suffix);
    return info;
}

bool is_explicit_numbered_family(VolumeKind k) {
    return k == VolumeKind::DotNumExt || k == VolumeKind::PartArchive || k == VolumeKind::GenericNum;
}

std::wstring volume_group_key(const VolumeInfo& v) {
    const wchar_t* family = L"single|";
    if (v.kind == VolumeKind::DotNumExt) {
        family = L"dotnum|";
    } else if (v.kind == VolumeKind::PartArchive) {
        family = L"part|";
    } else if (v.kind == VolumeKind::GenericNum) {
        family = L"gennum|";
    } else if (v.kind == VolumeKind::OldRarCont || (v.kind == VolumeKind::Single && iequals_ascii(v.base_ext, L".rar"))) {
        family = L"rar|";
    } else if (v.kind == VolumeKind::SplitZipCont || (v.kind == VolumeKind::Single && iequals_ascii(v.base_ext, L".zip"))) {
        family = L"zip|";
    } else if (v.kind == VolumeKind::SplitZipxCont || (v.kind == VolumeKind::Single && iequals_ascii(v.base_ext, L".zipx"))) {
        family = L"zipx|";
    }
    std::wstring key = std::wstring(family) + to_lower_win32(v.group_name);
    if (std::wcscmp(family, L"single|") == 0) {
        key.push_back(L'|');
        key.append(to_lower_win32(v.disguise_suffix));
    }
    return key;
}

bool is_volume_sibling(const VolumeInfo& a, const VolumeInfo& b) {
    if (!a.can_have_siblings || !b.can_have_siblings) return false;
    if (!iequals_ascii(a.group_name, b.group_name)) return false;

    if (a.kind == b.kind && is_explicit_numbered_family(a.kind)) {
        return true;
    }

    auto is_rar_family = [](const VolumeInfo& v) {
        return v.kind == VolumeKind::OldRarCont || (v.kind == VolumeKind::Single && iequals_ascii(v.base_ext, L".rar"));
    };
    auto is_zip_family = [](const VolumeInfo& v) {
        return v.kind == VolumeKind::SplitZipCont || (v.kind == VolumeKind::Single && iequals_ascii(v.base_ext, L".zip"));
    };
    auto is_zipx_family = [](const VolumeInfo& v) {
        return v.kind == VolumeKind::SplitZipxCont || (v.kind == VolumeKind::Single && iequals_ascii(v.base_ext, L".zipx"));
    };

    bool same_archive_family = (a.kind == b.kind) ||
                               (is_rar_family(a) && is_rar_family(b)) ||
                               (is_zip_family(a) && is_zip_family(b)) ||
                               (is_zipx_family(a) && is_zipx_family(b));
    if (!same_archive_family) return false;

    if (a.is_explicit_volume || b.is_explicit_volume) {
        return !iequals_ascii(a.canonical_name, b.canonical_name) || (a.is_explicit_volume && b.is_explicit_volume);
    }

    return iequals_ascii(a.disguise_suffix, b.disguise_suffix);
}

bool parse_loose_part_name(std::wstring_view filename, std::wstring& out_stem, int& out_num) {
    out_stem.clear();
    out_num = -1;
    // Matches RIGHTMOST <stem>.part<digits>.<ext> (consistent with classify_raw_name on e.g. movie.part1.cut.part2.mp4)
    size_t pos = filename.size();
    while (pos > 0) {
        size_t hit = filename.rfind(L'.', pos - 1);
        if (hit == std::wstring_view::npos) break;
        if (hit > 0 && hit + 6 < filename.size()) {
            std::wstring_view after = filename.substr(hit + 1);
            if (istarts_with_ascii(after, L"part")) {
                size_t dstart = 4;
                size_t dend = dstart;
                while (dend < after.size() && after[dend] >= L'0' && after[dend] <= L'9') ++dend;
                if (dend > dstart && dend - dstart <= 6 && dend < after.size() && after[dend] == L'.') {
                    int val = 0;
                    if (parse_ascii_int(after.substr(dstart, dend - dstart), val)) {
                        out_stem = std::wstring(filename.substr(0, hit));
                        out_num = val;
                        return true;
                    }
                }
            }
        }
        pos = hit;
    }
    return false;
}

std::vector<std::wstring> split_path_segments_lower(const std::wstring& p) {
    std::wstring full = to_lower_win32(path_full(p));
    while (full.size() > 3 && (full.back() == L'\\' || full.back() == L'/')) full.pop_back();
    std::vector<std::wstring> segs;
    size_t i = 0;
    while (i < full.size()) {
        while (i < full.size() && (full[i] == L'\\' || full[i] == L'/')) ++i;
        if (i >= full.size()) break;
        size_t start = i;
        while (i < full.size() && full[i] != L'\\' && full[i] != L'/') ++i;
        segs.push_back(full.substr(start, i - start));
    }
    return segs;
}

int dir_tree_distance(const std::wstring& dir_a, const std::wstring& dir_b) {
    auto sa = split_path_segments_lower(dir_a);
    auto sb = split_path_segments_lower(dir_b);
    if (sa.empty() || sb.empty() || sa[0] != sb[0]) return 9999;
    size_t lcp = 0;
    while (lcp < sa.size() && lcp < sb.size() && sa[lcp] == sb[lcp]) ++lcp;
    return static_cast<int>((sa.size() - lcp) + (sb.size() - lcp));
}

std::wstring canonicalize_dir_lower(const std::wstring& dir) {
    if (dir.empty()) return L"";
    auto strip_long_prefix = [](std::wstring s) -> std::wstring {
        if (istarts_with_ascii(s, L"\\\\?\\UNC\\")) {
            s = L"\\\\" + s.substr(8);
        } else if (s.starts_with(L"\\\\?\\")) {
            s = s.substr(4);
        }
        return s;
    };
    std::wstring full = strip_long_prefix(path_full(dir));
    // Expand 8.3 short path segments (e.g. C:\Users\FX608L~1\AppData\Local\Temp) so
    // env/registry comparisons never suffer from short-vs-long path mismatch!
    std::wstring lp_in = to_win32_long_path(full);
    DWORD need = GetLongPathNameW(lp_in.c_str(), nullptr, 0);
    if (need > 1 && need < 32768) {
        std::wstring expanded(need, L'\0');
        DWORD got = GetLongPathNameW(lp_in.c_str(), expanded.data(), need);
        if (got > 0 && got < need) {
            expanded.resize(got);
            full = strip_long_prefix(std::move(expanded));
        }
    }
    while (full.size() > 3 && (full.back() == L'\\' || full.back() == L'/')) full.pop_back();
    return to_lower_win32(std::move(full));
}

bool is_safe_auto_parent_root(const std::wstring& dir) {
    if (dir.empty() || !dir_exists(dir)) return false;
    std::wstring low = canonicalize_dir_lower(dir);
    // Never auto-climb into a drive root (C:\) or UNC share root (\\srv\share)
    if (low.size() <= 3) return false;
    if (low.starts_with(L"\\\\")) {
        size_t s1 = low.find(L'\\', 2);
        size_t s2 = (s1 != std::wstring::npos) ? low.find(L'\\', s1 + 1) : std::wstring::npos;
        if (s2 == std::wstring::npos) return false;
    }
    // NOTE: Do NOT include SystemDrive ("C:") here because GetFullPathNameW("C:") resolves to CWD!
    static constexpr const wchar_t* blocked_env[] = {
        L"USERPROFILE", L"SystemRoot", L"ProgramFiles", L"ProgramFiles(x86)", L"PUBLIC",
        L"TEMP", L"TMP", L"LOCALAPPDATA", L"APPDATA", L"ProgramData"
    };
    for (const wchar_t* ev : blocked_env) {
        std::wstring val = trim_ws_and_quotes(get_env_var(ev));
        if (!val.empty()) {
            std::wstring vlow = canonicalize_dir_lower(val);
            if (!vlow.empty() && low == vlow) return false;
        }
    }
    // Also block %USERPROFILE%\AppData and X:\Users directly
    if (std::wstring up = trim_ws_and_quotes(get_env_var(L"USERPROFILE")); !up.empty()) {
        std::wstring uplow = canonicalize_dir_lower(up);
        if (!uplow.empty() && low == uplow + L"\\appdata") return false;
    }
    if (low.size() >= 8 && low[1] == L':' && low.substr(2) == L"\\users") return false;
    return true;
}

bool is_broad_user_dir(const std::wstring& dir) {
    if (dir.empty()) return false;
    static const std::unordered_set<std::wstring> broad_dirs = []() {
        std::unordered_set<std::wstring> s;
        auto add_dir = [&](const std::wstring& p) {
            if (p.empty()) return;
            std::wstring c = canonicalize_dir_lower(p);
            if (!c.empty()) s.insert(std::move(c));
        };
        if (std::wstring up = trim_ws_and_quotes(get_env_var(L"USERPROFILE")); !up.empty()) {
            static constexpr const wchar_t* shell_subs[] = {
                L"Desktop", L"Downloads", L"Documents", L"Pictures", L"Videos", L"Music"
            };
            for (const wchar_t* sub : shell_subs) add_dir(path_join(up, sub));
        }
        for (const wchar_t* od_env : {L"OneDrive", L"OneDriveConsumer", L"OneDriveCommercial"}) {
            if (std::wstring od = trim_ws_and_quotes(get_env_var(od_env)); !od.empty()) {
                for (const wchar_t* sub : {L"Desktop", L"Documents", L"Pictures"}) {
                    add_dir(path_join(od, sub));
                }
            }
        }
        // Catch redirected Windows Known Folders (e.g. D:\Downloads, OneDrive Desktop) via Registry (zero extra DLLs!)
        static constexpr const wchar_t* reg_vals[] = {
            L"Desktop", L"Personal", L"{374DE290-123F-4565-9164-39C4925E467B}",
            L"My Pictures", L"My Video", L"My Music"
        };
        for (const wchar_t* rv : reg_vals) {
            std::wstring rp = read_reg_string(
                HKEY_CURRENT_USER,
                L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders",
                rv, 0
            );
            if (!rp.empty()) add_dir(rp);
        }
        return s;
    }();
    return broad_dirs.contains(canonicalize_dir_lower(dir));
}

struct SevenZHeaderMeta {
    uint64_t expected_total = 0;
    uint64_t next_off = 0;
    uint64_t next_sz = 0;
    uint32_t next_crc = 0;
};

bool parse_7z_start_header(const std::wstring& path, uint64_t payload_offset, SevenZHeaderMeta& out);
uint32_t get_split_zip_expected_cont_count(const std::wstring& path);
bool is_declared_multivol_single(const std::wstring& path, const VolumeInfo& v_info);

std::wstring path_root_key_lower(const std::wstring& full_path) {
    std::wstring low = to_lower_win32(full_path);
    if (low.starts_with(L"\\\\?\\unc\\")) low = L"\\\\" + low.substr(8);
    else if (low.starts_with(L"\\\\?\\")) low = low.substr(4);
    if (low.size() >= 2 && low[1] == L':') return low.substr(0, 2);
    if (low.starts_with(L"\\\\")) {
        size_t s1 = low.find(L'\\', 2);
        if (s1 == std::wstring::npos) return L"";
        size_t s2 = low.find(L'\\', s1 + 1);
        return (s2 == std::wstring::npos) ? low : low.substr(0, s2);
    }
    return L"";
}

std::wstring common_ancestor_dir(const std::vector<std::wstring>& paths) {
    if (paths.empty()) return L"";
    auto to_dir = [](const std::wstring& p) -> std::wstring {
        std::wstring f = path_full(p);
        return dir_exists(f) ? f : path_parent(f);
    };
    std::wstring cur = to_dir(paths[0]);
    std::wstring root0 = path_root_key_lower(cur);
    if (cur.empty() || root0.empty()) return L"";
    for (size_t i = 1; i < paths.size(); ++i) {
        std::wstring d = to_dir(paths[i]);
        if (d.empty() || path_root_key_lower(d) != root0) return L"";
        while (!cur.empty() && !is_path_within(d, cur)) {
            std::wstring p = path_parent(cur);
            if (p.empty() || path_root_key_lower(p) != root0 || to_lower_win32(p) == to_lower_win32(cur)) return L"";
            cur = p;
        }
        if (cur.empty()) return L"";
    }
    return cur;
}

// Read-only cross-directory split-volume discovery (zero file moves!).
// Supports same-folder, scope_root-wide, origin_dir-anchored, and safe multi-level parent discovery
// (e.g. root/1/test.part1.exe + root/2/test.part2.rar, root/001/test.mp4 -> test_extracted/1.7z.001 + root/1.7z.002/.003,
// old-style test.exe/.rar + test.r00, split test.zip + test.z01, and loose disguised test.part1.mp4 + test.part2.mp4).
std::vector<std::wstring> find_split_volumes_in_scope(
    const std::wstring& archive_path, const std::wstring& scope_root = L"",
    bool allow_parent_probe = true, const std::wstring& origin_dir = L"",
    uint64_t payload_offset = 0, bool* out_needs_more = nullptr
) {
    std::vector<std::wstring> result;
    if (out_needs_more) *out_needs_more = false;
    if (!file_exists(archive_path)) return result;

    std::wstring full_self = path_full(archive_path);
    std::wstring fname = path_filename(full_self);
    VolumeInfo v_info = classify_volume(fname);
    std::wstring loose_stem;
    int loose_num = -1;
    bool has_loose = parse_loose_part_name(fname, loose_stem, loose_num);
    bool is_exe_single = (v_info.kind == VolumeKind::Single && iequals_ascii(path_ext(v_info.canonical_name), L".exe"));

    if (!v_info.can_have_siblings && !has_loose && !is_exe_single) return result;

    std::wstring dir_path = path_parent(full_self);
    std::wstring norm_self = to_lower_win32(full_self);

    auto is_matching_cand = [&](std::wstring_view cname, const VolumeInfo& cvi, std::wstring& out_role_key) -> bool {
        if (v_info.can_have_siblings && is_volume_sibling(v_info, cvi)) {
            if (is_explicit_numbered_family(cvi.kind)) {
                out_role_key = L"num|" + std::to_wstring(cvi.part_num);
            } else if (cvi.kind == VolumeKind::OldRarCont) {
                out_role_key = L"oldrar|" + std::to_wstring(cvi.part_num);
            } else if (cvi.kind == VolumeKind::SplitZipCont || cvi.kind == VolumeKind::SplitZipxCont) {
                out_role_key = L"szip|" + std::to_wstring(cvi.part_num);
            } else {
                out_role_key = L"main|" + to_lower_win32(cvi.canonical_name);
            }
            return true;
        }
        // Old-style RAR SFX: <stem>.exe <-> <stem>.r00/.r01/.s00
        if (is_exe_single && cvi.kind == VolumeKind::OldRarCont &&
            iequals_ascii(cvi.stem, path_stem(v_info.canonical_name))) {
            out_role_key = L"oldrar|" + std::to_wstring(cvi.part_num);
            return true;
        }
        if (v_info.kind == VolumeKind::OldRarCont && cvi.kind == VolumeKind::Single &&
            iequals_ascii(path_ext(cvi.canonical_name), L".exe") &&
            iequals_ascii(path_stem(cvi.canonical_name), v_info.stem)) {
            out_role_key = L"main_exe";
            return true;
        }
        // Loose renamed .part<N>.<ext> (e.g. test.part1.mp4 <-> test.part2.mp4 / test.part2.rar):
        // Never cross-pair two DIFFERENT explicit archive families (e.g. pack.part1.7z vs pack.part2.rar),
        // and never pair plain text/subtitle files (.srt/.txt/.nfo/.ass)!
        if (has_loose) {
            if (!(v_info.is_explicit_volume && cvi.is_explicit_volume)) {
                std::wstring cext = path_ext(cname);
                bool is_text_or_sub = !cext.empty() && (plain_text_extensions().contains(cext) ||
                                                        iequals_ascii(cext, L".srt") ||
                                                        iequals_ascii(cext, L".ass") ||
                                                        iequals_ascii(cext, L".vtt"));
                if (!is_text_or_sub) {
                    std::wstring cs;
                    int cn = -1;
                    if (parse_loose_part_name(cname, cs, cn) && iequals_ascii(cs, loose_stem)) {
                        out_role_key = L"num|" + std::to_wstring(cn);
                        return true;
                    }
                }
            }
        }
        return false;
    };

    struct Picked {
        std::wstring path;
        int dist = 9999;
        int prio = 0;  // 3=self, 2=plain, 1=obfuscated
        VolumeKind kind = VolumeKind::Single;
        int part_num = -1;
        bool is_cont = false;
    };
    std::unordered_map<std::wstring, Picked> best_by_role;
    std::unordered_map<std::wstring, int> visited_max_rem;

    // Always anchor archive_path itself under its own role key so duplicate copies in other folders never replace it
    {
        std::wstring self_role;
        int self_pnum = (v_info.part_num >= 0) ? v_info.part_num : (has_loose ? loose_num : -1);
        if (is_matching_cand(fname, v_info, self_role)) {
            best_by_role[self_role] = {path_full(archive_path), -1, 3, v_info.kind, self_pnum, v_info.is_cont};
        } else if (is_exe_single) {
            best_by_role[L"main_exe"] = {path_full(archive_path), -1, 3, v_info.kind, -1, false};
        }
    }

    auto scan_tree = [&](const std::wstring& root, int max_depth, size_t max_dirs) {
        if (root.empty() || !dir_exists(root)) return;
        std::deque<std::pair<std::wstring, int>> q;
        q.emplace_back(path_full(root), 0);
        size_t dirs_seen = 0;
        while (!q.empty() && dirs_seen < max_dirs) {
            auto [cur_dir, depth] = std::move(q.front());
            q.pop_front();
            int rem_depth = max_depth - depth;
            std::wstring dkey = to_lower_win32(cur_dir);
            auto vit = visited_max_rem.find(dkey);
            if (vit != visited_max_rem.end() && vit->second >= rem_depth) continue;
            bool files_already_scanned = (vit != visited_max_rem.end());
            visited_max_rem[dkey] = rem_depth;
            ++dirs_seen;

            WIN32_FIND_DATAW ffd{};
            std::wstring pat = path_join(cur_dir, L"*");
            HANDLE hFind = FindFirstFileExW(to_win32_long_path(pat).c_str(), FindExInfoBasic, &ffd, FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH);
            if (hFind == INVALID_HANDLE_VALUE) continue;
            do {
                std::wstring_view name(ffd.cFileName);
                if (name == L"." || name == L"..") continue;
                if (ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                    if (depth < max_depth && (ffd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0 &&
                        !name.starts_with(L".auto_zip_stage_") && !iequals_ascii(name, L"__macosx")) {
                        q.emplace_back(path_join(cur_dir, name), depth + 1);
                    }
                } else if (!files_already_scanned) {
                    if (is_junk_filename(name)) continue;
                    std::wstring full_p = path_join(cur_dir, name);
                    if (to_lower_win32(full_p) == norm_self) continue;
                    VolumeInfo cvi = classify_volume(name);
                    std::wstring role;
                    if (!is_matching_cand(name, cvi, role)) continue;
                    int dist = dir_tree_distance(dir_path, cur_dir);
                    int prio = cvi.is_obfuscated ? 1 : 2;
                    int pnum = cvi.part_num;
                    if (pnum < 0 && has_loose) {
                        std::wstring cs;
                        int cn = -1;
                        if (parse_loose_part_name(name, cs, cn)) pnum = cn;
                    }
                    auto it = best_by_role.find(role);
                    if (it == best_by_role.end() ||
                        (it->second.prio < 3 && (dist < it->second.dist || (dist == it->second.dist && prio > it->second.prio)))) {
                        best_by_role[role] = {full_p, dist, prio, cvi.kind, pnum, cvi.is_cont};
                    }
                }
            } while (FindNextFileW(hFind, &ffd));
            FindClose(hFind);
        }
    };

    // 1. Always scan archive's own folder first
    scan_tree(dir_path, 0, 1);

    // 2. Scan scope_root if provided and encloses archive_path
    std::wstring effective_root = dir_path;
    if (!scope_root.empty() && is_path_within(dir_path, scope_root)) {
        effective_root = path_full(scope_root);
        scan_tree(effective_root, 6, 2000);
    }

    // Cache 7z start-header expected size & split ZIP EOCD disk count once per main part so we detect
    // missing trailing volumes even when e.g. test.mp4 contains BOTH 1.7z.001 + 1.7z.002 while root/ has 1.7z.003!
    std::wstring cached_7z_part1;
    bool cached_7z_valid = false;
    SevenZHeaderMeta cached_7z_meta{};
    std::wstring cached_szip_main;
    uint32_t cached_szip_expected_conts = 0;

    auto needs_more_siblings = [&]() -> bool {
        if (best_by_role.size() <= 1) return true;

        if (is_explicit_numbered_family(v_info.kind) || has_loose) {
            std::vector<std::pair<int, std::wstring>> parts;
            parts.reserve(best_by_role.size());
            for (const auto& kv : best_by_role) {
                if (kv.second.part_num >= 0) {
                    parts.emplace_back(kv.second.part_num, kv.second.path);
                }
            }
            if (parts.empty()) return true;
            std::sort(parts.begin(), parts.end(), [](const auto& a, const auto& b) { return a.first < b.first; });
            if (parts.front().first > 1) return true;  // Missing starting volume (#1)
            for (size_t i = 1; i < parts.size(); ++i) {
                if (parts[i].first > parts[i - 1].first + 1) return true;  // Gap in middle
            }
            // For raw-concatenated 7z splits (.7z.001 / .001), verify total size reaches 32 + NextHeaderOffset + NextHeaderSize
            if (v_info.kind == VolumeKind::DotNumExt || v_info.kind == VolumeKind::GenericNum) {
                const std::wstring& p1 = parts.front().second;
                uint64_t p1_off = (to_lower_win32(path_full(p1)) == norm_self) ? payload_offset : 0ULL;
                if (p1 != cached_7z_part1) {
                    cached_7z_part1 = p1;
                    cached_7z_valid = parse_7z_start_header(p1, p1_off, cached_7z_meta);
                }
                if (cached_7z_valid && cached_7z_meta.expected_total > 0) {
                    uint64_t total_sz = 0;
                    bool overflow = false;
                    for (size_t idx = 0; idx < parts.size(); ++idx) {
                        uint64_t fsz = 0;
                        if (get_file_size(parts[idx].second, fsz)) {
                            uint64_t part_off = (idx == 0) ? p1_off : 0ULL;
                            uint64_t eff_sz = (fsz > part_off) ? (fsz - part_off) : 0ULL;
                            if (!native::checked_add_u64(total_sz, eff_sz, total_sz)) {
                                overflow = true;
                                break;
                            }
                        }
                    }
                    if (!overflow && total_sz < cached_7z_meta.expected_total) return true;
                }
            }
            return false;
        }

        if (v_info.kind == VolumeKind::SplitZipCont || v_info.kind == VolumeKind::SplitZipxCont ||
            (v_info.kind == VolumeKind::Single &&
             (iequals_ascii(v_info.base_ext, L".zip") || iequals_ascii(v_info.base_ext, L".zipx")))) {
            std::wstring main_zip_path;
            std::vector<int> zparts;
            for (const auto& kv : best_by_role) {
                if (!kv.second.is_cont) main_zip_path = kv.second.path;
                else if (kv.second.part_num >= 1) zparts.push_back(kv.second.part_num);
            }
            if (main_zip_path.empty() || zparts.empty()) return true;
            std::sort(zparts.begin(), zparts.end());
            if (zparts.front() > 1) return true;
            for (size_t i = 1; i < zparts.size(); ++i) {
                if (zparts[i] > zparts[i - 1] + 1) return true;
            }
            if (main_zip_path != cached_szip_main) {
                cached_szip_main = main_zip_path;
                cached_szip_expected_conts = get_split_zip_expected_cont_count(main_zip_path);
            }
            if (cached_szip_expected_conts > 0 && zparts.size() < static_cast<size_t>(cached_szip_expected_conts)) {
                return true;
            }
            return false;
        }

        if (v_info.kind == VolumeKind::OldRarCont ||
            (v_info.kind == VolumeKind::Single && iequals_ascii(v_info.base_ext, L".rar")) ||
            is_exe_single) {
            bool has_main = false;
            std::vector<int> rparts;
            for (const auto& kv : best_by_role) {
                if (!kv.second.is_cont) has_main = true;
                else if (kv.second.part_num >= 0) rparts.push_back(kv.second.part_num);
            }
            if (!has_main || rparts.empty()) return true;
            std::sort(rparts.begin(), rparts.end());
            if (rparts.front() > 0) return true;
            for (size_t i = 1; i < rparts.size(); ++i) {
                if (rparts[i] > rparts[i - 1] + 1) return true;
            }
            return false;
        }

        return false;
    };

    // 3. For explicit split volumes, loose .part<N>., or header-confirmed multi-volume single files
    //    (e.g. split .zip with disk_num>0 or old-style .rar/.exe with VOLUME flag), safely climb from
    //    origin_dir (if nested inside extracted output) and up to 2 safe parent levels!
    bool can_parent_probe = allow_parent_probe &&
                            (v_info.is_explicit_volume || has_loose || is_declared_multivol_single(archive_path, v_info));
    if (can_parent_probe && needs_more_siblings()) {
        auto probe_parent_dir = [&](const std::wstring& root_dir, bool allow_broad_depth1) {
            if (!is_safe_auto_parent_root(root_dir)) return;
            // Always check direct files of root_dir first (~0.1ms, safe even on crowded Desktop/Downloads!)
            scan_tree(root_dir, 0, 1);
            if (!needs_more_siblings()) return;

            bool broad = is_broad_user_dir(root_dir);
            if (broad && !allow_broad_depth1) return;

            int subdirs = 0;
            WIN32_FIND_DATAW ffd{};
            HANDLE hFind = FindFirstFileExW(to_win32_long_path(path_join(root_dir, L"*")).c_str(), FindExInfoBasic, &ffd, FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH);
            if (hFind != INVALID_HANDLE_VALUE) {
                do {
                    std::wstring_view n(ffd.cFileName);
                    if (n == L"." || n == L"..") continue;
                    if (ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                        if (++subdirs > 64) break;
                    }
                } while (FindNextFileW(hFind, &ffd));
                FindClose(hFind);
            }
            if (broad) {
                // On broad user folders (Desktop/Downloads), only peek 1 level into immediate sibling folders
                // (never depth 2 into unrelated nested projects!).
                if (subdirs <= 32) {
                    scan_tree(root_dir, 1, 40);
                }
            } else if (subdirs <= 64) {
                scan_tree(root_dir, 4, 500);
            }
        };

        std::wstring climb_cur = effective_root;
        bool boundary_blocked = false;
        if (!origin_dir.empty() && is_path_within(dir_path, origin_dir) && !is_path_within(origin_dir, effective_root)) {
            std::wstring full_origin = path_full(origin_dir);
            if (!is_safe_auto_parent_root(full_origin)) {
                // Never climb PAST an unsafe origin_dir boundary (e.g. %TEMP% -> AppData\Local -> AppData)!
                boundary_blocked = true;
            } else {
                probe_parent_dir(full_origin, /*allow_broad_depth1=*/true);
                climb_cur = std::move(full_origin);
            }
        }

        // Also never climb upward out of an already-unsafe root boundary (e.g. file directly in %TEMP%!)
        if (!boundary_blocked && is_safe_auto_parent_root(climb_cur)) {
            for (int level = 0; level < 2 && needs_more_siblings(); ++level) {
                std::wstring parent_up = path_parent(climb_cur);
                if (parent_up.empty() || to_lower_win32(parent_up) == to_lower_win32(climb_cur) ||
                    !is_safe_auto_parent_root(parent_up)) {
                    break;
                }
                probe_parent_dir(parent_up, /*allow_broad_depth1=*/(level == 0));
                climb_cur = std::move(parent_up);
            }
        }
    }

    if (out_needs_more) *out_needs_more = needs_more_siblings();

    // Return all matched paths (including self, matching get_sibling_volumes contract)
    // Skip main_exe anchor if no OldRarCont was actually found
    if (is_exe_single && best_by_role.size() <= 1) {
        return result;
    }
    result.reserve(best_by_role.size());
    for (auto& kv : best_by_role) {
        result.push_back(std::move(kv.second.path));
    }
    std::sort(result.begin(), result.end(), [](const std::wstring& a, const std::wstring& b) {
        return to_lower_win32(a) < to_lower_win32(b);
    });
    return result;
}

std::vector<std::wstring> get_sibling_volumes(const std::wstring& archive_path) {
    return find_split_volumes_in_scope(archive_path, L"", /*allow_parent_probe=*/false);
}

std::wstring resolve_main_volume(
    const std::wstring& file_path, const std::wstring& scope_root = L"",
    const std::wstring& origin_dir = L"", bool allow_parent_probe = true
) {
    if (!file_exists(file_path)) return file_path;
    std::wstring fname = path_filename(file_path);
    VolumeInfo v_info = classify_volume(fname);
    std::wstring loose_stem;
    int loose_num = -1;
    bool has_loose = parse_loose_part_name(fname, loose_stem, loose_num);

    if (v_info.stem.empty() && !has_loose) return file_path;
    if (!v_info.is_cont &&
        v_info.kind != VolumeKind::DotNumExt &&
        v_info.kind != VolumeKind::GenericNum &&
        v_info.kind != VolumeKind::PartArchive &&
        !(has_loose && loose_num > 1)) {
        return file_path;
    }

    auto siblings = find_split_volumes_in_scope(file_path, scope_root, allow_parent_probe, origin_dir);

    if (v_info.kind == VolumeKind::DotNumExt || v_info.kind == VolumeKind::GenericNum || v_info.kind == VolumeKind::PartArchive) {
        int best_num = -1;
        std::wstring best_path;
        for (const auto& sib : siblings) {
            std::wstring sname = path_filename(sib);
            VolumeInfo si = classify_volume(sname);
            int pnum = -1;
            if (si.kind == v_info.kind && si.part_num >= 0) {
                pnum = si.part_num;
            } else if (v_info.kind == VolumeKind::PartArchive && has_loose) {
                std::wstring cs;
                int cn = -1;
                if (parse_loose_part_name(sname, cs, cn) && iequals_ascii(cs, loose_stem) && cn >= 0) {
                    pnum = cn;
                }
            }
            if (pnum >= 0 && (best_num < 0 || pnum < best_num)) {
                best_num = pnum;
                best_path = sib;
            }
        }
        if (!best_path.empty()) return best_path;
    } else if (has_loose) {
        int best_num = -1;
        std::wstring best_path;
        for (const auto& sib : siblings) {
            std::wstring cs;
            int cn = -1;
            if (parse_loose_part_name(path_filename(sib), cs, cn) && iequals_ascii(cs, loose_stem) && cn >= 0) {
                if (best_num < 0 || cn < best_num) {
                    best_num = cn;
                    best_path = sib;
                }
            }
        }
        if (!best_path.empty()) return best_path;
    } else if (v_info.kind == VolumeKind::OldRarCont ||
               v_info.kind == VolumeKind::SplitZipCont ||
               v_info.kind == VolumeKind::SplitZipxCont) {
        std::wstring best_plain;
        std::wstring best_obf;
        std::wstring best_exe;
        for (const auto& sib : siblings) {
            VolumeInfo si = classify_volume(path_filename(sib));
            if (!si.is_cont && si.kind == VolumeKind::Single) {
                if (v_info.kind == VolumeKind::OldRarCont && iequals_ascii(path_ext(si.canonical_name), L".exe")) {
                    if (best_exe.empty()) best_exe = sib;
                } else if (!si.is_obfuscated) {
                    if (best_plain.empty()) best_plain = sib;
                } else {
                    if (best_obf.empty()) best_obf = sib;
                }
            }
        }
        if (!best_plain.empty()) return best_plain;
        if (!best_obf.empty()) return best_obf;
        if (!best_exe.empty()) return best_exe;

        if (v_info.kind == VolumeKind::OldRarCont) {
            std::wstring r00_plain;
            std::wstring r00_obf;
            for (const auto& sib : siblings) {
                VolumeInfo si = classify_volume(path_filename(sib));
                if (si.kind == VolumeKind::OldRarCont && si.part_num == 0) {
                    if (!si.is_obfuscated) {
                        if (r00_plain.empty()) r00_plain = sib;
                    } else {
                        if (r00_obf.empty()) r00_obf = sib;
                    }
                }
            }
            if (!r00_plain.empty()) return r00_plain;
            if (!r00_obf.empty()) return r00_obf;
        }
    }

    return file_path;
}

std::vector<std::wstring> diagnose_split_volumes(
    const std::wstring& archive_path, const std::vector<std::wstring>& known_siblings = {}
) {
    std::vector<std::wstring> warnings;
    if (!file_exists(archive_path)) return warnings;

    VolumeInfo v_info = classify_volume(path_filename(archive_path));
    if (!v_info.can_have_siblings) return warnings;

    std::vector<int> explicit_parts;
    std::vector<int> split_zip_parts;
    bool has_zip_main = false;
    std::vector<int> old_rar_parts;
    bool has_rar_main = false;

    auto record_cand = [&](std::wstring_view fname) {
        VolumeInfo cand = classify_volume(fname);
        bool is_exe_old_main = (v_info.kind == VolumeKind::OldRarCont && cand.kind == VolumeKind::Single &&
                                iequals_ascii(path_ext(cand.canonical_name), L".exe") &&
                                iequals_ascii(path_stem(cand.canonical_name), v_info.stem));
        if (!is_volume_sibling(v_info, cand) && !is_exe_old_main) return;

        if (is_explicit_numbered_family(v_info.kind)) {
            if (cand.kind == v_info.kind && cand.part_num >= 0) {
                explicit_parts.push_back(cand.part_num);
            }
        } else if (v_info.kind == VolumeKind::SplitZipCont || v_info.kind == VolumeKind::SplitZipxCont ||
                   (v_info.kind == VolumeKind::Single &&
                    (iequals_ascii(v_info.base_ext, L".zip") || iequals_ascii(v_info.base_ext, L".zipx")))) {
            if (cand.kind == VolumeKind::SplitZipCont || cand.kind == VolumeKind::SplitZipxCont) {
                if (cand.part_num >= 0) split_zip_parts.push_back(cand.part_num);
            } else if (!cand.is_cont) {
                has_zip_main = true;
            }
        } else if (v_info.kind == VolumeKind::OldRarCont ||
                   (v_info.kind == VolumeKind::Single && iequals_ascii(v_info.base_ext, L".rar"))) {
            if (cand.kind == VolumeKind::OldRarCont) {
                if (cand.part_num >= 0) old_rar_parts.push_back(cand.part_num);
            } else if (!cand.is_cont) {
                has_rar_main = true;
            }
        }
    };

    // Check archive's own folder (also detects incomplete download siblings like .part2.rar.crdownload)
    std::unordered_set<std::wstring> seen_paths;
    std::wstring dir_path = path_parent(archive_path);
    WIN32_FIND_DATAW ffd{};
    std::wstring pat = path_join(dir_path, L"*");
    HANDLE hFind = FindFirstFileExW(to_win32_long_path(pat).c_str(), FindExInfoBasic, &ffd, FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH);
    if (hFind != INVALID_HANDLE_VALUE) {
        do {
            if (ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
            std::wstring_view fname(ffd.cFileName);
            if (fname == L"." || fname == L"..") continue;

            std::wstring_view stripped;
            if (strip_incomplete_download_suffix(fname, stripped)) {
                VolumeInfo svi = classify_volume(stripped);
                if (is_volume_sibling(v_info, svi)) {
                    warnings.push_back(L"Incomplete download sibling detected: " + std::wstring(fname));
                }
                continue;
            }
            seen_paths.insert(to_lower_win32(path_join(dir_path, fname)));
            record_cand(fname);
        } while (FindNextFileW(hFind, &ffd));
        FindClose(hFind);
    }

    // Also incorporate all cross-directory discovered siblings!
    for (const auto& sp : known_siblings) {
        if (seen_paths.insert(to_lower_win32(path_full(sp))).second) {
            record_cand(path_filename(sp));
        }
    }

    auto check_gaps = [&](std::vector<int>& parts, int expected_min) {
        if (parts.empty()) return;
        std::sort(parts.begin(), parts.end());
        parts.erase(std::unique(parts.begin(), parts.end()), parts.end());
        if (parts.front() > expected_min) {
            warnings.push_back(
                L"Split archive may be missing starting volume (lowest part found: #" +
                std::to_wstring(parts.front()) + L")"
            );
        }
        std::vector<int> missing;
        for (size_t idx = 1; idx < parts.size() && missing.size() < 11; ++idx) {
            for (int p = parts[idx - 1] + 1; p < parts[idx] && missing.size() < 11; ++p) {
                missing.push_back(p);
            }
        }
        if (!missing.empty()) {
            std::wstring mlist;
            size_t lim = std::min<size_t>(10, missing.size());
            for (size_t idx = 0; idx < lim; ++idx) {
                if (idx > 0) mlist.append(L", ");
                mlist.push_back(L'#');
                mlist.append(std::to_wstring(missing[idx]));
            }
            if (missing.size() > 10) mlist.append(L", ...");
            warnings.push_back(
                L"Missing split volume part(s): " + mlist + L" (present range #" +
                std::to_wstring(parts.front()) + L"..#" + std::to_wstring(parts.back()) + L")"
            );
        }
    };

    if (!explicit_parts.empty()) {
        check_gaps(explicit_parts, 1);
    }
    if (!split_zip_parts.empty()) {
        if (!has_zip_main) {
            warnings.push_back(L"Split ZIP archive is missing main volume (.zip/.zipx)");
        }
        check_gaps(split_zip_parts, 1);
    }
    if (!old_rar_parts.empty()) {
        if (!has_rar_main) {
            warnings.push_back(L"Old-style RAR split archive is missing main .rar volume");
        }
        check_gaps(old_rar_parts, 0);
    }

    return warnings;
}

class StagedArchiveContext {
public:
    StagedArchiveContext(
        const std::wstring& archive_path, uint64_t payload_offset, const std::wstring& payload_ext,
        const std::vector<std::wstring>& extra_siblings = {}, bool ordered_7z_volumes = false
    )
        : original_path_(archive_path), payload_offset_(payload_offset), payload_ext_(payload_ext),
          extra_siblings_(extra_siblings), ordered_7z_volumes_(ordered_7z_volumes),
          effective_path_(archive_path) {
        init();
    }

    ~StagedArchiveContext() {
        if (!stage_dir_.empty()) {
            remove_dir_recursive_retry(stage_dir_);
        }
        rollback_renames();
    }

    StagedArchiveContext(const StagedArchiveContext&) = delete;
    StagedArchiveContext& operator=(const StagedArchiveContext&) = delete;

    const std::wstring& effective_path() const { return effective_path_; }
    bool ok() const { return ok_; }

private:
    void rollback_renames() {
        for (auto it = temp_renames_.rbegin(); it != temp_renames_.rend(); ++it) {
            if (file_exists(it->first) && !file_exists(it->second)) {
                std::wstring lp_src = to_win32_long_path(it->first);
                std::wstring lp_dst = to_win32_long_path(it->second);
                for (int attempt = 0; attempt < 5; ++attempt) {
                    if (MoveFileW(lp_src.c_str(), lp_dst.c_str())) break;
                    Sleep(25);
                }
            }
        }
        temp_renames_.clear();
    }

    void init() {
        std::wstring parent_dir = path_parent(original_path_);
        if (payload_offset_ > 0) {
            stage_dir_ = make_temp_dir(parent_dir, L".auto_zip_stage_");
            if (stage_dir_.empty()) {
                stage_dir_ = make_temp_dir(get_temp_root(), L"auto_zip_stage_");
            }
            if (stage_dir_.empty()) { ok_ = false; return; }

            std::wstring ext = payload_ext_.empty() ? L".bin" : payload_ext_;
            bool is_split_7z_slice = (extra_siblings_.size() > 1 && (ordered_7z_volumes_ || iequals_ascii(ext, L".7z")));
            std::wstring sliced = path_join(stage_dir_, is_split_7z_slice ? L"payload.7z.001" : (L"payload" + ext));
            HANDLE hSrc = CreateFileW(to_win32_long_path(original_path_).c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                      nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
            if (hSrc == INVALID_HANDLE_VALUE) { ok_ = false; return; }
            HANDLE hDst = CreateFileW(to_win32_long_path(sliced).c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (hDst == INVALID_HANDLE_VALUE) {
                CloseHandle(hSrc);
                ok_ = false;
                return;
            }
            LARGE_INTEGER src_sz{};
            if (GetFileSizeEx(hSrc, &src_sz) && src_sz.QuadPart > static_cast<LONGLONG>(payload_offset_)) {
                LARGE_INTEGER alloc_sz{};
                alloc_sz.QuadPart = src_sz.QuadPart - static_cast<LONGLONG>(payload_offset_);
                LARGE_INTEGER zero_off{};
                if (SetFilePointerEx(hDst, alloc_sz, nullptr, FILE_BEGIN)) {
                    SetEndOfFile(hDst);
                    SetFilePointerEx(hDst, zero_off, nullptr, FILE_BEGIN);
                }
            }
            LARGE_INTEGER off{};
            off.QuadPart = static_cast<LONGLONG>(payload_offset_);
            bool copy_ok = false;
            if (SetFilePointerEx(hSrc, off, nullptr, FILE_BEGIN)) {
                constexpr DWORD CHUNK = 4 * 1024 * 1024;
                std::vector<uint8_t> buf(CHUNK);
                DWORD read_bytes = 0;
                uint64_t total_written = 0;
                bool io_err = false;
                while (true) {
                    if (g_cancel_requested.load(std::memory_order_relaxed)) {
                        io_err = true;
                        break;
                    }
                    if (!ReadFile(hSrc, buf.data(), CHUNK, &read_bytes, nullptr)) {
                        io_err = true;
                        break;
                    }
                    if (read_bytes == 0) break;
                    DWORD written = 0;
                    if (!WriteFile(hDst, buf.data(), read_bytes, &written, nullptr) || written != read_bytes) {
                        io_err = true;
                        break;
                    }
                    total_written += written;
                }
                copy_ok = (!io_err && total_written > 0);
            }
            CloseHandle(hDst);
            CloseHandle(hSrc);
            if (copy_ok) {
                if (is_split_7z_slice) {
                    std::wstring orig_norm = to_lower_win32(path_full(original_path_));
                    std::unordered_set<std::wstring> seen_sibs;
                    seen_sibs.insert(orig_norm);
                    std::vector<std::pair<int, std::wstring>> cont_list;
                    for (const auto& sib : extra_siblings_) {
                        std::wstring snorm = to_lower_win32(path_full(sib));
                        if (!seen_sibs.insert(snorm).second) continue;
                        VolumeInfo si = classify_volume(path_filename(sib));
                        cont_list.emplace_back(si.part_num, sib);
                    }
                    if (!ordered_7z_volumes_) {
                        std::stable_sort(cont_list.begin(), cont_list.end(), [](const auto& a, const auto& b) {
                            if (a.first >= 0 && b.first >= 0) return a.first < b.first;
                            return (a.first >= 0) && (b.first < 0);
                        });
                    }
                    int part_idx = 2;
                    for (const auto& item : cont_list) {
                        wchar_t num_buf[16]{};
                        swprintf_s(num_buf, L"%03d", part_idx++);
                        std::wstring dst = path_join(stage_dir_, std::wstring(L"payload.7z.") + num_buf);
                        if (!CreateHardLinkW(to_win32_long_path(dst).c_str(), to_win32_long_path(item.second).c_str(), nullptr)) {
                            // Cross-volume fallback: copy continuation part into stage_dir_ (never move user files!)
                            if (!CopyFileW(to_win32_long_path(item.second).c_str(), to_win32_long_path(dst).c_str(), FALSE)) {
                                copy_ok = false;
                                break;
                            }
                        }
                    }
                }
                if (copy_ok) {
                    effective_path_ = sliced;
                } else {
                    ok_ = false;
                }
            } else {
                DeleteFileW(to_win32_long_path(sliced).c_str());
                ok_ = false;
            }
            return;
        }

        // Offset-0 ordered multi-volume 7z with mismatched/disguised volume 1 name (e.g. CRC-paired test.mp4 + 1.7z.002/.003):
        // stage cleanly into stage_dir_ as payload.7z.001, payload.7z.002, ... without moving any user files!
        if (ordered_7z_volumes_ && extra_siblings_.size() > 1) {
            stage_dir_ = make_temp_dir(parent_dir, L".auto_zip_stage_");
            if (stage_dir_.empty()) stage_dir_ = make_temp_dir(get_temp_root(), L"auto_zip_stage_");
            if (stage_dir_.empty()) { ok_ = false; return; }
            std::unordered_set<std::wstring> seen_sibs;
            bool all_ok = true;
            std::wstring staged_first;
            int part_idx = 1;
            for (const auto& sib : extra_siblings_) {
                std::wstring snorm = to_lower_win32(path_full(sib));
                if (!seen_sibs.insert(snorm).second) continue;
                wchar_t num_buf[16]{};
                swprintf_s(num_buf, L"%03d", part_idx++);
                std::wstring dst = path_join(stage_dir_, std::wstring(L"payload.7z.") + num_buf);
                if (!CreateHardLinkW(to_win32_long_path(dst).c_str(), to_win32_long_path(sib).c_str(), nullptr)) {
                    if (!CopyFileW(to_win32_long_path(sib).c_str(), to_win32_long_path(dst).c_str(), FALSE)) {
                        all_ok = false;
                        break;
                    }
                }
                if (staged_first.empty()) staged_first = dst;
            }
            if (all_ok && !staged_first.empty()) {
                effective_path_ = staged_first;
            } else {
                ok_ = false;
            }
            return;
        }

        VolumeInfo v_info = classify_volume(path_filename(original_path_));
        auto siblings = extra_siblings_.empty() ? get_sibling_volumes(original_path_) : extra_siblings_;
        std::wstring norm_parent = to_lower_win32(path_full(parent_dir));
        bool any_obfuscated = v_info.is_obfuscated;
        bool any_scattered = false;
        bool can_shift_zero = (v_info.kind == VolumeKind::DotNumExt || v_info.kind == VolumeKind::GenericNum) &&
                              v_info.part_num == 0;
        bool has_nonzero_part = false;
        for (const auto& sib : siblings) {
            VolumeInfo si = classify_volume(path_filename(sib));
            if (si.is_obfuscated) any_obfuscated = true;
            if (to_lower_win32(path_full(path_parent(sib))) != norm_parent) any_scattered = true;
            if (can_shift_zero && si.kind == v_info.kind && si.part_num >= 1) {
                has_nonzero_part = true;
            }
        }
        bool shift_zero_based = (can_shift_zero && has_nonzero_part);
        if (!any_obfuscated && !shift_zero_based && !any_scattered) return;

        struct PartChoice {
            std::wstring path;
            std::wstring canonical_name;
            bool is_obfuscated = false;
            int priority = 0;
            VolumeKind kind = VolumeKind::Single;
            int part_num = -1;
        };
        std::vector<PartChoice> chosen_parts;
        std::unordered_map<std::wstring, size_t> canon_idx;
        std::unordered_set<std::wstring> seen_paths;

        auto consider_part = [&](const std::wstring& p, int prio) {
            std::wstring pkey = to_lower_win32(p);
            if (!seen_paths.insert(pkey).second) return;
            VolumeInfo pi = classify_volume(path_filename(p));
            std::wstring ckey = to_lower_win32(pi.canonical_name);
            auto it = canon_idx.find(ckey);
            if (it == canon_idx.end()) {
                canon_idx[ckey] = chosen_parts.size();
                chosen_parts.push_back({p, pi.canonical_name, pi.is_obfuscated, prio, pi.kind, pi.part_num});
            } else if (prio > chosen_parts[it->second].priority) {
                chosen_parts[it->second] = {p, pi.canonical_name, pi.is_obfuscated, prio, pi.kind, pi.part_num};
            }
        };

        consider_part(original_path_, 3);
        for (const auto& sib : siblings) {
            bool obf = classify_volume(path_filename(sib)).is_obfuscated;
            consider_part(sib, obf ? 1 : 2);
        }

        if (shift_zero_based) {
            for (auto& part : chosen_parts) {
                if (part.kind == v_info.kind && part.part_num >= 0) {
                    size_t dot = part.canonical_name.find_last_of(L'.');
                    if (dot != std::wstring::npos && dot + 1 < part.canonical_name.size()) {
                        size_t width = std::max<size_t>(3, part.canonical_name.size() - dot - 1);
                        std::wstring num_str = std::to_wstring(part.part_num + 1);
                        if (num_str.size() < width) {
                            num_str.insert(0, width - num_str.size(), L'0');
                        }
                        part.canonical_name = part.canonical_name.substr(0, dot + 1) + num_str;
                    }
                }
            }
        }

        stage_dir_ = make_temp_dir(parent_dir, L".auto_zip_stage_");
        if (!stage_dir_.empty()) {
            bool all_ok = true;
            std::wstring staged_main;
            std::wstring orig_norm = to_lower_win32(original_path_);
            for (const auto& part : chosen_parts) {
                std::wstring dst = path_join(stage_dir_, part.canonical_name);
                if (!CreateHardLinkW(to_win32_long_path(dst).c_str(), to_win32_long_path(part.path).c_str(), nullptr)) {
                    all_ok = false;
                    break;
                }
                if (to_lower_win32(part.path) == orig_norm) {
                    staged_main = dst;
                }
            }
            if (all_ok && !staged_main.empty()) {
                effective_path_ = staged_main;
                return;
            }
            remove_dir_recursive(stage_dir_);
            stage_dir_.clear();
        }

        // Fallback if hardlinks aren't supported (FAT32/exFAT/network share): reversible rename
        if (shift_zero_based) {
            std::sort(chosen_parts.begin(), chosen_parts.end(), [](const PartChoice& a, const PartChoice& b) {
                return a.part_num > b.part_num;
            });
        }
        std::wstring orig_norm = to_lower_win32(original_path_);
        bool rename_all_ok = true;
        for (const auto& part : chosen_parts) {
            if (!part.is_obfuscated && !shift_zero_based && !any_scattered) continue;
            std::wstring target = path_join(parent_dir, part.canonical_name);
            if (to_lower_win32(target) == to_lower_win32(part.path)) continue;
            if (!path_exists(target) && MoveFileW(to_win32_long_path(part.path).c_str(), to_win32_long_path(target).c_str())) {
                temp_renames_.emplace_back(target, part.path);
                if (to_lower_win32(part.path) == orig_norm) {
                    effective_path_ = target;
                }
            } else {
                rename_all_ok = false;
                break;
            }
        }
        if (!rename_all_ok) {
            rollback_renames();
            effective_path_ = original_path_;
            ok_ = false;
        }
    }

    std::wstring original_path_;
    uint64_t payload_offset_;
    std::wstring payload_ext_;
    std::vector<std::wstring> extra_siblings_;
    bool ordered_7z_volumes_ = false;
    std::wstring stage_dir_;
    std::vector<std::pair<std::wstring, std::wstring>> temp_renames_;
    std::wstring effective_path_;
    bool ok_ = true;
};

// ====================================================================
// Subsystem 2: Fast Binary Search, CRC32 & 5-Layer Archive Detector
// ====================================================================
inline uint16_t read_le16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

inline uint32_t read_le32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

inline uint16_t read_be16(const uint8_t* p) {
    return (static_cast<uint16_t>(p[0]) << 8) | static_cast<uint16_t>(p[1]);
}

inline uint32_t read_be32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}

inline uint64_t read_be64(const uint8_t* p) {
    return (static_cast<uint64_t>(read_be32(p)) << 32) | static_cast<uint64_t>(read_be32(p + 4));
}

inline uint64_t read_le64(const uint8_t* p) {
    return static_cast<uint64_t>(read_le32(p)) | (static_cast<uint64_t>(read_le32(p + 4)) << 32);
}

size_t find_bytes(const uint8_t* hay, size_t hay_len, const uint8_t* needle, size_t needle_len, size_t start = 0) {
    if (needle_len == 0 || hay_len < needle_len || start > hay_len - needle_len) {
        return std::string::npos;
    }
    size_t pos = start;
    size_t limit = hay_len - needle_len;
    while (pos <= limit) {
        const void* hit = std::memchr(hay + pos, needle[0], limit - pos + 1);
        if (!hit) return std::string::npos;
        size_t off = static_cast<const uint8_t*>(hit) - hay;
        if (needle_len == 1 || std::memcmp(hay + off + 1, needle + 1, needle_len - 1) == 0) {
            return off;
        }
        pos = off + 1;
    }
    return std::string::npos;
}

const std::array<uint32_t, 256>& crc32_table() {
    static const std::array<uint32_t, 256> tbl = [] {
        std::array<uint32_t, 256> t{};
        for (size_t i = 0; i < t.size(); ++i) {
            uint32_t c = static_cast<uint32_t>(i);
            for (int k = 0; k < 8; ++k) {
                c = (c & 1) ? (0xEDB88320U ^ (c >> 1)) : (c >> 1);
            }
            if (i < t.size()) t.data()[i] = c;
        }
        return t;
    }();
    return tbl;
}

uint32_t crc32_bytes(const uint8_t* data, size_t len) {
    const auto& t = crc32_table();
    uint32_t c = 0xFFFFFFFFU;
    for (size_t i = 0; i < len; ++i) {
        c = t[(c ^ data[i]) & 0xFFU] ^ (c >> 8);
    }
    return c ^ 0xFFFFFFFFU;
}

bool is_valid_7z_header(const uint8_t* hdr, size_t len) {
    if (len < 32 || std::memcmp(hdr, SIG_7Z, 6) != 0) return false;
    return read_le32(hdr + 8) == crc32_bytes(hdr + 12, 20);
}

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

bool is_valid_rar4_header(const uint8_t* hdr, size_t len, bool* out_header_encrypted = nullptr) {
    if (out_header_encrypted) *out_header_encrypted = false;
    if (len < 14 || std::memcmp(hdr, SIG_RAR4, 7) != 0 || hdr[9] != 0x73) return false;
    uint16_t head_crc = read_le16(hdr + 7);
    uint16_t head_flags = read_le16(hdr + 10);
    uint16_t head_size = read_le16(hdr + 12);
    if (head_size < 13 || 7ULL + head_size > len) return false;
    if ((crc32_bytes(hdr + 9, static_cast<size_t>(head_size) - 2) & 0xFFFFU) != head_crc) return false;
    if (out_header_encrypted) *out_header_encrypted = ((head_flags & 0x0080U) != 0);
    return true;
}

bool is_valid_rar5_header(const uint8_t* hdr, size_t len, bool* out_header_encrypted = nullptr) {
    if (out_header_encrypted) *out_header_encrypted = false;
    if (len < 16 || std::memcmp(hdr, SIG_RAR5, 8) != 0) return false;
    uint32_t hcrc = read_le32(hdr + 8);
    uint64_t hdr_size = 0;
    size_t sz_w = 0;
    if (!read_rar5_vint(hdr + 12, len - 12, hdr_size, sz_w)) return false;
    if (hdr_size == 0 || sz_w > len - 12 || hdr_size > (len - 12 - sz_w)) return false;
    if (crc32_bytes(hdr + 12, sz_w + static_cast<size_t>(hdr_size)) != hcrc) return false;
    uint64_t hdr_type = 0;
    size_t ty_w = 0;
    if (!read_rar5_vint(hdr + 12 + sz_w, static_cast<size_t>(hdr_size), hdr_type, ty_w)) return false;
    if (hdr_type < 1 || hdr_type > 5) return false;
    if (out_header_encrypted) *out_header_encrypted = (hdr_type == 4);
    return true;
}

bool is_valid_tar_header(const uint8_t* buf, size_t n) {
    if (n < 512 || buf[0] < 0x20U) return false;
    if (buf[156] != 0 && (buf[156] < 0x20U || buf[156] > 0x7EU)) return false;
    uint32_t stored = 0;
    bool saw_digit = false;
    for (size_t i = 148; i < 156; ++i) {
        uint8_t c = buf[i];
        if (c >= '0' && c <= '7') {
            stored = (stored << 3) | static_cast<uint32_t>(c - '0');
            saw_digit = true;
        } else if (c == ' ' || c == '\0') {
            if (saw_digit) break;
        } else {
            return false;
        }
    }
    if (!saw_digit) return false;
    uint32_t usum = 0;
    int32_t ssum = 0;
    for (size_t i = 0; i < 512; ++i) {
        uint8_t v = (i >= 148 && i < 156) ? static_cast<uint8_t>(' ') : buf[i];
        usum += v;
        ssum += static_cast<int8_t>(v);
    }
    if (usum < 256) return false;
    return stored == usum || (ssum >= 0 && stored == static_cast<uint32_t>(ssum));
}

struct MagicMatch {
    const char* fmt = "";
    const wchar_t* ext = L"";
};

bool is_plausible_zip_lfh(const uint8_t* buf, size_t n) {
    if (n < 30 || std::memcmp(buf, SIG_ZIP_LOCAL, 4) != 0) return false;
    uint8_t ver_need = buf[4];
    uint8_t host_os = buf[5];
    uint16_t method = read_le16(buf + 8);
    uint16_t fn_len = read_le16(buf + 26);
    bool valid_method = (method <= 19) || (method >= 93 && method <= 99);
    return ver_need <= 63 && host_os <= 20 && valid_method && fn_len >= 1 && fn_len <= 4096;
}

bool is_strong_zip_lfh_no_eocd(const uint8_t* buf, size_t n, uint64_t rem_bytes) {
    size_t off = 0;
    if (n >= 34 && std::memcmp(buf, "PK00", 4) == 0 && std::memcmp(buf + 4, SIG_ZIP_LOCAL, 4) == 0) {
        off = 4;
    }
    if (n < off + 30 || rem_bytes < off + 30) return false;
    const uint8_t* p = buf + off;
    size_t pn = n - off;
    if (!is_plausible_zip_lfh(p, pn)) return false;
    uint16_t fn_len = read_le16(p + 26);
    uint16_t ex_len = read_le16(p + 28);
    if (static_cast<uint64_t>(off) + 30ULL + fn_len + ex_len > rem_bytes) return false;
    size_t check_fn = std::min<size_t>(fn_len, pn - 30);
    for (size_t k = 0; k < check_fn; ++k) {
        if (p[30 + k] < 0x20) return false;
    }
    return true;
}

bool detect_magic_at(const uint8_t* buf, size_t n, MagicMatch& out, bool strict_embedded = false) {
    if (n < 4) return false;
    if (strict_embedded) {
        if (is_plausible_zip_lfh(buf, n) ||
            (n >= 8 && std::memcmp(buf, "PK00", 4) == 0 && is_plausible_zip_lfh(buf + 4, n - 4))) {
            out = {"zip", L".zip"};
            return true;
        }
    } else {
        if (std::memcmp(buf, SIG_ZIP_LOCAL, 4) == 0 || std::memcmp(buf, SIG_ZIP_EOCD, 4) == 0 ||
            std::memcmp(buf, SIG_ZIP_SPANNED, 4) == 0) {
            out = {"zip", L".zip"};
            return true;
        }
        if (n >= 8 && std::memcmp(buf, "PK00", 4) == 0 && std::memcmp(buf + 4, SIG_ZIP_LOCAL, 4) == 0) {
            out = {"zip", L".zip"};
            return true;
        }
    }
    if (n >= 6 && std::memcmp(buf, SIG_7Z, 6) == 0) {
        if (n >= 32) {
            if (!is_valid_7z_header(buf, n)) return false;
        } else if (strict_embedded) {
            return false;
        }
        out = {"7z", L".7z"};
        return true;
    }
    if ((n >= 7 && std::memcmp(buf, SIG_RAR4, 7) == 0) || (n >= 8 && std::memcmp(buf, SIG_RAR5, 8) == 0)) {
        if (strict_embedded && n >= 20) {
            if (!is_valid_rar4_header(buf, n) && !is_valid_rar5_header(buf, n)) return false;
        }
        out = {"rar", L".rar"};
        return true;
    }
    if (n >= 6 && std::memcmp(buf, "\xFD" "7zXZ\x00", 6) == 0) {
        out = {"xz", L".xz"};
        return true;
    }
    if (n >= 8 && std::memcmp(buf, "MSWIM\x00\x00\x00", 8) == 0) {
        out = {"wim", L".wim"};
        return true;
    }
    if (strict_embedded) return false;

    if (buf[0] == 0x1F && buf[1] == 0x8B && buf[2] == 0x08 && (buf[3] & 0xE0) == 0) {
        out = {"gzip", L".gz"};
        return true;
    }
    if (buf[0] == 'B' && buf[1] == 'Z' && buf[2] == 'h' && buf[3] >= '1' && buf[3] <= '9') {
        out = {"bzip2", L".bz2"};
        return true;
    }
    if (std::memcmp(buf, "\x28\xB5\x2F\xFD", 4) == 0) {
        out = {"zstd", L".zst"};
        return true;
    }
    if (std::memcmp(buf, "\x04\x22\x4D\x18", 4) == 0) {
        out = {"lz4", L".lz4"};
        return true;
    }
    if (std::memcmp(buf, "MSCF", 4) == 0) {
        out = {"cab", L".cab"};
        return true;
    }
    if (std::memcmp(buf, "xar!", 4) == 0) {
        out = {"xar", L".xar"};
        return true;
    }
    if (std::memcmp(buf, "ALZ\x01", 4) == 0) {
        out = {"alz", L".alz"};
        return true;
    }
    if (std::memcmp(buf, "EGGA", 4) == 0) {
        out = {"egg", L".egg"};
        return true;
    }
    if (n >= 14 && std::memcmp(buf + 7, "**ACE**", 7) == 0) {
        out = {"ace", L".ace"};
        return true;
    }
    if (n >= 8 && std::memcmp(buf, "vhdxfile", 8) == 0) {
        out = {"vhdx", L".vhdx"};
        return true;
    }
    if (n >= 7 && buf[0] >= 21 && buf[2] == '-' && buf[3] == 'l' && (buf[4] == 'h' || buf[4] == 'z') &&
        ((buf[5] >= '0' && buf[5] <= '7') || buf[5] == 'd' || buf[5] == 's' || buf[5] == 'k' || buf[5] == 'm') &&
        buf[6] == '-') {
        out = {"lzh", L".lzh"};
        return true;
    }
    if (n >= 8 && std::memcmp(buf, "!<arch>\n", 8) == 0) {
        out = {"ar", L".deb"};
        return true;
    }
    if (std::memcmp(buf, "\xED\xAB\xEE\xDB", 4) == 0) {
        out = {"rpm", L".rpm"};
        return true;
    }
    if (n >= 6 && (std::memcmp(buf, "070701", 6) == 0 || std::memcmp(buf, "070702", 6) == 0)) {
        out = {"cpio", L".cpio"};
        return true;
    }
    if ((n >= 262 && std::memcmp(buf + 257, "ustar", 5) == 0) || is_valid_tar_header(buf, n)) {
        out = {"tar", L".tar"};
        return true;
    }
    return false;
}

bool is_strong_container_tail_magic(const uint8_t* buf, size_t n, uint64_t rem_bytes, MagicMatch& out) {
    if (detect_magic_at(buf, n, out, /*strict_embedded=*/true)) return true;
    if (n >= 10 && buf[0] == 'B' && buf[1] == 'Z' && buf[2] == 'h' && buf[3] >= '1' && buf[3] <= '9') {
        if (std::memcmp(buf + 4, "\x31\x41\x59\x26\x53\x59", 6) == 0 ||
            std::memcmp(buf + 4, "\x17\x72\x45\x38\x50\x90", 6) == 0) {
            out = {"bzip2", L".bz2"};
            return true;
        }
    }
    if (n >= 16 && std::memcmp(buf, "MSCF", 4) == 0 && read_le32(buf + 4) == 0 && read_le32(buf + 12) == 0) {
        uint32_t cab_sz = read_le32(buf + 8);
        if (cab_sz >= 36 && cab_sz <= rem_bytes) {
            out = {"cab", L".cab"};
            return true;
        }
    }
    if (n >= 4 && std::memcmp(buf, "\x28\xB5\x2F\xFD", 4) == 0) {
        out = {"zstd", L".zst"};
        return true;
    }
    if (n >= 10 && buf[0] == 0x1F && buf[1] == 0x8B && buf[2] == 0x08 && (buf[3] & 0xE0) == 0) {
        out = {"gzip", L".gz"};
        return true;
    }
    if (n >= 512 && is_valid_tar_header(buf, n)) {
        out = {"tar", L".tar"};
        return true;
    }
    return false;
}

bool read_at(HANDLE hFile, uint64_t offset, uint8_t* dst, DWORD want, DWORD& got) {
    got = 0;
    LARGE_INTEGER li{};
    li.QuadPart = static_cast<LONGLONG>(offset);
    if (!SetFilePointerEx(hFile, li, nullptr, FILE_BEGIN)) return false;
    return ReadFile(hFile, dst, want, &got, nullptr) != 0;
}

struct ZipCdInfo {
    uint64_t cd_offset = 0;
    uint64_t cd_size = 0;
    uint64_t declared_cd_offset = 0;
    std::string comment_raw;
};

bool locate_zip_cd(
    HANDLE hFile, uint64_t file_size, ZipCdInfo& out,
    const uint8_t* pre_tail = nullptr, size_t pre_tail_len = 0
) {
    out = {};
    if (file_size < 22) return false;

    uint64_t tail_len = std::min<uint64_t>(file_size, ZIP_TAIL_SCAN_BYTES);
    uint64_t tail_off = file_size - tail_len;
    const uint8_t* tail_ptr = nullptr;
    std::vector<uint8_t> tail_alloc;
    DWORD got = 0;
    if (pre_tail != nullptr && static_cast<uint64_t>(pre_tail_len) >= tail_len) {
        tail_ptr = pre_tail + (pre_tail_len - static_cast<size_t>(tail_len));
        got = static_cast<DWORD>(tail_len);
    } else {
        tail_alloc.resize(static_cast<size_t>(tail_len));
        if (!read_at(hFile, tail_off, tail_alloc.data(), static_cast<DWORD>(tail_len), got) || got < 22) return false;
        tail_ptr = tail_alloc.data();
    }

    auto try_eocd_at = [&](size_t eocd_pos) -> bool {
        uint16_t clen = read_le16(tail_ptr + eocd_pos + 20);
        uint64_t eocd_abs = tail_off + eocd_pos;
        uint64_t cd_size = read_le32(tail_ptr + eocd_pos + 12);
        uint64_t cd_offset = read_le32(tail_ptr + eocd_pos + 16);
        uint64_t anchor_abs = eocd_abs;
        bool must_z64 = (cd_offset == 0xFFFFFFFFULL || cd_size == 0xFFFFFFFFULL);

        uint8_t loc_buf[20]{};
        bool has_loc = false;
        if (eocd_pos >= 20) {
            std::memcpy(loc_buf, tail_ptr + eocd_pos - 20, 20);
            has_loc = (std::memcmp(loc_buf, SIG_ZIP64_LOC, 4) == 0);
        } else if (eocd_abs >= 20) {
            DWORD lgot = 0;
            has_loc = read_at(hFile, eocd_abs - 20ULL, loc_buf, 20, lgot) && lgot == 20 &&
                      std::memcmp(loc_buf, SIG_ZIP64_LOC, 4) == 0;
        }

        if (has_loc) {
            uint64_t z64_off = read_le64(loc_buf + 8);
            uint64_t z64_actual = 0;
            uint8_t z64[56]{};
            DWORD zgot = 0;
            bool z64_ok = false;
            uint64_t z64_end = 0;
            if (native::checked_add_u64(z64_off, 56ULL, z64_end) && z64_end <= eocd_abs - 20ULL &&
                read_at(hFile, z64_off, z64, 56, zgot) && zgot == 56 &&
                std::memcmp(z64, "\x50\x4B\x06\x06", 4) == 0) {
                z64_ok = true;
                z64_actual = z64_off;
            } else if (eocd_abs >= 76) {
                uint64_t shifted_z64 = eocd_abs - 76ULL;
                if (read_at(hFile, shifted_z64, z64, 56, zgot) && zgot == 56 &&
                    std::memcmp(z64, "\x50\x4B\x06\x06", 4) == 0) {
                    z64_ok = true;
                    z64_actual = shifted_z64;
                }
            }
            if (z64_ok) {
                uint64_t z_cd_size = read_le64(z64 + 40);
                uint64_t z_cd_offset = read_le64(z64 + 48);
                if (z_cd_size == 0 || z_cd_size > z64_actual) return false;
                cd_size = z_cd_size;
                cd_offset = z_cd_offset;
                anchor_abs = z64_actual;
            } else if (must_z64) {
                return false;
            }
        } else if (must_z64) {
            return false;
        }

        if (cd_size == 0 || cd_size > anchor_abs) return false;

        uint8_t sig[4]{};
        DWORD sgot = 0;
        uint64_t cd_sig_end = 0;
        uint64_t found_cd_off = 0;
        bool cd_ok = false;
        if (native::checked_add_u64(cd_offset, 4ULL, cd_sig_end) && cd_sig_end <= anchor_abs &&
            read_at(hFile, cd_offset, sig, 4, sgot) && sgot == 4 &&
            std::memcmp(sig, SIG_ZIP_CD, 4) == 0) {
            found_cd_off = cd_offset;
            cd_ok = true;
        } else {
            uint64_t expected_cd_off = anchor_abs - cd_size;
            if (expected_cd_off + 4 <= anchor_abs && read_at(hFile, expected_cd_off, sig, 4, sgot) && sgot == 4 &&
                std::memcmp(sig, SIG_ZIP_CD, 4) == 0) {
                found_cd_off = expected_cd_off;
                cd_ok = true;
            }
        }
        if (!cd_ok) return false;

        out.cd_offset = found_cd_off;
        out.cd_size = cd_size;
        out.declared_cd_offset = cd_offset;
        if (clen > 0 && eocd_pos + 22 + clen <= got) {
            out.comment_raw.assign(reinterpret_cast<const char*>(tail_ptr + eocd_pos + 22), clen);
        } else {
            out.comment_raw.clear();
        }
        return true;
    };

    // Pass 1: exact-EOF EOCD
    for (size_t i = got - 22; ; --i) {
        if (std::memcmp(tail_ptr + i, SIG_ZIP_EOCD, 4) == 0) {
            uint16_t clen = read_le16(tail_ptr + i + 20);
            if (i + 22 + clen == got && try_eocd_at(i)) return true;
        }
        if (i == 0) break;
    }
    // Pass 2: tolerant EOCD with trailing data / MP4 moov / anti-censor bytes after EOCD
    int tried = 0;
    for (size_t i = got - 22; ; --i) {
        if (std::memcmp(tail_ptr + i, SIG_ZIP_EOCD, 4) == 0) {
            if (try_eocd_at(i)) return true;
            if (++tried >= 12) break;
        }
        if (i == 0) break;
    }

    return false;
}

// Native zero-decompression ZIP Central Directory inspection (~0.02ms)
bool is_office_or_app_zip_container(
    const std::wstring& path, HANDLE hFile, uint64_t file_size,
    const uint8_t* pre_tail = nullptr, size_t pre_tail_len = 0
) {
    std::wstring ext = path_ext(path);
    if (ext.empty() || !zip_container_extensions().contains(ext)) return false;

    ZipCdInfo info;
    if (!locate_zip_cd(hFile, file_size, info, pre_tail, pre_tail_len)) return false;

    uint64_t cd_read = std::min<uint64_t>({info.cd_size, file_size - info.cd_offset, 524288ULL});
    std::vector<uint8_t> cd(static_cast<size_t>(cd_read));
    DWORD cd_got = 0;
    if (!read_at(hFile, info.cd_offset, cd.data(), static_cast<DWORD>(cd_read), cd_got) || cd_got < 46) return false;

    static constexpr const char* markers[] = {
        "[content_types].xml", "androidmanifest.xml", "classes.dex", "resources.arsc",
        "extension.vsixmanifest", "meta-inf/manifest.mf", "mimetype",
        "word/document.xml", "xl/workbook.xml", "ppt/presentation.xml"
    };

    size_t pos = 0;
    for (int entries = 0; entries < 4096 && pos + 46 <= cd_got; ++entries) {
        if (std::memcmp(cd.data() + pos, SIG_ZIP_CD, 4) != 0) break;
        uint16_t fn_len = read_le16(cd.data() + pos + 28);
        uint16_t ex_len = read_le16(cd.data() + pos + 30);
        uint16_t cm_len = read_le16(cd.data() + pos + 32);
        if (pos + 46 + fn_len > cd_got) break;

        std::string name(reinterpret_cast<const char*>(cd.data() + pos + 46), fn_len);
        for (char& ch : name) {
            if (ch == '\\') ch = '/';
            else if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch + 32);
        }
        for (const char* m : markers) {
            if (name == m) return true;
        }
        pos += 46ULL + fn_len + ex_len + cm_len;
    }
    return false;
}

class MappedView {
public:
    MappedView(HANDLE hFile, uint64_t bytes_to_map) {
        if (bytes_to_map == 0) return;
        h_map_ = CreateFileMappingW(hFile, nullptr, PAGE_READONLY, 0, 0, nullptr);
        if (!h_map_) return;
        ptr_ = static_cast<const uint8_t*>(MapViewOfFile(h_map_, FILE_MAP_READ, 0, 0, static_cast<SIZE_T>(bytes_to_map)));
        if (ptr_) size_ = static_cast<size_t>(bytes_to_map);
    }

    ~MappedView() {
        if (ptr_) UnmapViewOfFile(ptr_);
        if (h_map_) CloseHandle(h_map_);
    }

    MappedView(const MappedView&) = delete;
    MappedView& operator=(const MappedView&) = delete;

    const uint8_t* data() const { return ptr_; }
    size_t size() const { return size_; }

private:
    HANDLE h_map_ = nullptr;
    const uint8_t* ptr_ = nullptr;
    size_t size_ = 0;
};

class FileSliceReader {
public:
    FileSliceReader(HANDLE hFile, uint64_t file_size, uint64_t max_map = MMAP_DEEP_SCAN_BYTES)
        : h_file_(hFile), file_size_(file_size), mv_(hFile, std::min<uint64_t>(file_size, max_map)) {}

    bool read_some(uint64_t pos, uint8_t* dst, size_t want, size_t& got_sz) const {
        got_sz = 0;
        if (pos >= file_size_ || want == 0) return false;
        size_t clamped = static_cast<size_t>(std::min<uint64_t>(want, file_size_ - pos));
        const uint8_t* ptr = mv_.data();
        size_t mv_sz = mv_.size();
        if (ptr && pos <= mv_sz && clamped <= mv_sz - static_cast<size_t>(pos)) {
            std::memcpy(dst, ptr + static_cast<size_t>(pos), clamped);
            got_sz = clamped;
            return true;
        }
        DWORD dgot = 0;
        bool ok = read_at(h_file_, pos, dst, static_cast<DWORD>(clamped), dgot);
        got_sz = dgot;
        return ok && dgot > 0;
    }

    bool read_exact(uint64_t pos, uint8_t* dst, size_t want) const {
        size_t got = 0;
        return read_some(pos, dst, want, got) && got == want;
    }

    bool read_byte(uint64_t pos, uint8_t& b) const {
        if (pos >= file_size_) return false;
        const uint8_t* ptr = mv_.data();
        if (ptr && pos < mv_.size()) {
            b = ptr[static_cast<size_t>(pos)];
            return true;
        }
        DWORD dgot = 0;
        return read_at(h_file_, pos, &b, 1, dgot) && dgot == 1;
    }

private:
    HANDLE h_file_ = INVALID_HANDLE_VALUE;
    uint64_t file_size_ = 0;
    MappedView mv_;
};

bool scan_trailer_followed_by_magic(
    HANDLE hFile, uint64_t start_pos, uint64_t max_scan, uint64_t file_size,
    const uint8_t* marker, size_t marker_len, bool skip_ws, uint64_t& out_offset
) {
    uint64_t scan_end = std::min<uint64_t>({file_size, start_pos + max_scan, 64ULL * 1024 * 1024});
    if (scan_end <= start_pos || scan_end - start_pos < marker_len + 8) return false;

    MappedView mv(hFile, scan_end);
    if (!mv.data()) return false;

    size_t idx = static_cast<size_t>(start_pos);
    size_t end_sz = mv.size();
    while (idx < end_sz) {
        size_t pos = find_bytes(mv.data(), end_sz, marker, marker_len, idx);
        if (pos == std::string::npos) break;
        size_t after = pos + marker_len;
        if (skip_ws) {
            while (after < end_sz && (mv.data()[after] == '\r' || mv.data()[after] == '\n' ||
                                      mv.data()[after] == ' ' || mv.data()[after] == '\t')) {
                ++after;
            }
        }
        if (after + 8 <= end_sz) {
            MagicMatch mm{};
            if (detect_magic_at(mv.data() + after, std::min<size_t>(512, end_sz - after), mm, true)) {
                out_offset = after;
                return true;
            }
        }
        idx = pos + marker_len;
    }
    return false;
}

enum class ContainerCheckStatus {
    NotContainer,
    IntactExactEnd,
    HasTrailingPayload
};

ContainerCheckStatus find_gif_end_offset(HANDLE hFile, uint64_t file_size, const uint8_t* head, size_t head_len, uint64_t& out_offset) {
    if (file_size < 14 || head_len < 13) return ContainerCheckStatus::NotContainer;
    FileSliceReader reader(hFile, file_size);

    auto skip_subblocks = [&](uint64_t& pos) -> bool {
        for (int sb_iter = 0; sb_iter < 1048576 && pos < file_size; ++sb_iter) {
            uint8_t sb_len = 0;
            if (!reader.read_byte(pos, sb_len)) return false;
            ++pos;
            if (sb_len == 0) return true;
            if (sb_len > file_size - pos) return false;
            pos += sb_len;
        }
        return false;
    };

    uint64_t pos = 13;
    uint8_t packed = head[10];
    if (packed & 0x80) {
        uint64_t gct_bytes = 3ULL * (1ULL << ((packed & 0x07) + 1));
        if (gct_bytes > file_size - pos) return ContainerCheckStatus::NotContainer;
        pos += gct_bytes;
    }

    for (int block = 0; block < 65536 && pos < file_size; ++block) {
        uint8_t intro = 0;
        if (!reader.read_byte(pos, intro)) return ContainerCheckStatus::NotContainer;
        ++pos;

        if (intro == 0x3B) {
            if (pos <= file_size - 32) {
                out_offset = pos;
                return ContainerCheckStatus::HasTrailingPayload;
            }
            return ContainerCheckStatus::IntactExactEnd;
        } else if (intro == 0x21) {
            uint8_t label = 0;
            if (!reader.read_byte(pos, label)) return ContainerCheckStatus::NotContainer;
            ++pos;
            if (!skip_subblocks(pos)) return ContainerCheckStatus::NotContainer;
        } else if (intro == 0x2C) {
            if (pos + 9 > file_size) return ContainerCheckStatus::NotContainer;
            uint8_t ipacked = 0;
            if (!reader.read_byte(pos + 8, ipacked)) return ContainerCheckStatus::NotContainer;
            pos += 9;
            if (ipacked & 0x80) {
                uint64_t lct_bytes = 3ULL * (1ULL << ((ipacked & 0x07) + 1));
                if (lct_bytes > file_size - pos) return ContainerCheckStatus::NotContainer;
                pos += lct_bytes;
            }
            uint8_t lzw_min = 0;
            if (!reader.read_byte(pos, lzw_min)) return ContainerCheckStatus::NotContainer;
            ++pos;
            if (!skip_subblocks(pos)) return ContainerCheckStatus::NotContainer;
        } else {
            return ContainerCheckStatus::NotContainer;
        }
    }
    return ContainerCheckStatus::NotContainer;
}

bool read_ebml_vint(const uint8_t* p, size_t avail, bool mask_marker, uint64_t& val, size_t& width, bool& is_unknown) {
    if (avail == 0) return false;
    uint8_t b0 = p[0];
    if (b0 == 0) return false;
    size_t len = 1;
    uint8_t mask = 0x80;
    while ((b0 & mask) == 0) {
        mask >>= 1;
        ++len;
    }
    if (len > avail) return false;
    uint64_t v = mask_marker ? static_cast<uint64_t>(b0 & (mask - 1)) : static_cast<uint64_t>(b0);
    uint64_t all_ones = static_cast<uint64_t>(mask - 1);
    for (size_t k = 1; k < len; ++k) {
        v = (v << 8) | p[k];
        all_ones = (all_ones << 8) | 0xFFULL;
    }
    width = len;
    val = v;
    is_unknown = mask_marker && (v == all_ones);
    return true;
}

ContainerCheckStatus find_mkv_end_offset(HANDLE hFile, uint64_t file_size, uint64_t& out_offset) {
    FileSliceReader reader(hFile, file_size);
    uint64_t pos = 0;
    int top_elems = 0;
    for (int iter = 0; iter < 1024 && pos + 2 <= file_size; ++iter) {
        uint8_t buf[32]{};
        size_t got = 0;
        if (!reader.read_some(pos, buf, sizeof(buf), got) || got < 2) break;
        if (iter == 0) {
            if (got < 4 || buf[0] != 0x1A || buf[1] != 0x45 || buf[2] != 0xDF || buf[3] != 0xA3) {
                return ContainerCheckStatus::NotContainer;
            }
        } else {
            MagicMatch mm{};
            if (top_elems >= 2 && detect_magic_at(buf, got, mm)) break;
        }

        uint64_t elem_id = 0;
        size_t id_w = 0;
        bool id_unk = false;
        if (!read_ebml_vint(buf, got, false, elem_id, id_w, id_unk) || id_w > 4) break;
        if (got <= id_w) break;

        uint64_t elem_sz = 0;
        size_t sz_w = 0;
        bool sz_unk = false;
        if (!read_ebml_vint(buf + id_w, got - id_w, true, elem_sz, sz_w, sz_unk) || sz_unk) {
            if (iter <= 1) return ContainerCheckStatus::NotContainer;
            break;
        }
        if (elem_sz > file_size - (pos + id_w + sz_w)) break;
        pos += id_w + sz_w + elem_sz;
        ++top_elems;
    }
    if (top_elems >= 2 && pos >= 32 && pos <= file_size) {
        if (pos <= file_size - 32) {
            out_offset = pos;
            return ContainerCheckStatus::HasTrailingPayload;
        }
        return ContainerCheckStatus::IntactExactEnd;
    }
    return ContainerCheckStatus::NotContainer;
}

ContainerCheckStatus find_flv_end_offset(HANDLE hFile, uint64_t file_size, const uint8_t* head, size_t head_len, uint64_t& out_offset) {
    if (head_len < 9 || head[0] != 'F' || head[1] != 'L' || head[2] != 'V' || head[3] != 0x01 || (head[4] & 0xFA) != 0) {
        return ContainerCheckStatus::NotContainer;
    }
    uint64_t data_offset = read_be32(head + 5);
    if (data_offset < 9 || data_offset + 4 > file_size) return ContainerCheckStatus::NotContainer;

    FileSliceReader reader(hFile, file_size);

    uint64_t pos = data_offset;
    int tags = 0;
    for (int iter = 0; iter < 131072 && pos + 4 <= file_size; ++iter) {
        uint64_t after_pts = pos + 4;
        if (after_pts >= file_size) {
            pos = after_pts;
            break;
        }
        uint8_t thdr[32]{};
        size_t got = 0;
        if (!reader.read_some(after_pts, thdr, sizeof(thdr), got)) {
            pos = after_pts;
            break;
        }
        if (tags >= 1) {
            MagicMatch mm{};
            if (detect_magic_at(thdr, got, mm)) {
                pos = after_pts;
                break;
            }
        }
        if (got < 11) {
            pos = after_pts;
            break;
        }
        uint8_t tag_type = thdr[0];
        if ((tag_type != 8 && tag_type != 9 && tag_type != 18) || thdr[8] != 0 || thdr[9] != 0 || thdr[10] != 0) {
            pos = after_pts;
            break;
        }
        uint32_t data_sz = (static_cast<uint32_t>(thdr[1]) << 16) | (static_cast<uint32_t>(thdr[2]) << 8) | thdr[3];
        if (11ULL + data_sz > file_size - after_pts) {
            pos = after_pts;
            break;
        }
        pos = after_pts + 11ULL + data_sz;
        ++tags;
    }

    if (tags >= 1 && pos >= 20 && pos <= file_size) {
        if (pos <= file_size - 32) {
            out_offset = pos;
            return ContainerCheckStatus::HasTrailingPayload;
        }
        return ContainerCheckStatus::IntactExactEnd;
    }
    return ContainerCheckStatus::NotContainer;
}

ContainerCheckStatus find_container_end_offset(
    HANDLE hFile, uint64_t file_size, const uint8_t* head, size_t head_len,
    std::string& out_ctype, uint64_t& out_offset
) {
    // 1. MP4 / MOV / M4V (ISO BMFF box walker)
    if (head_len >= 12 && (std::memcmp(head + 4, "ftyp", 4) == 0 || std::memcmp(head + 4, "moov", 4) == 0 ||
                           std::memcmp(head + 4, "mdat", 4) == 0 || std::memcmp(head + 4, "wide", 4) == 0 ||
                           std::memcmp(head + 4, "free", 4) == 0)) {
        FileSliceReader reader(hFile, file_size);
        uint64_t pos = 0;
        int valid_boxes = 0;
        for (int box = 0; box < 65536 && pos + 8 <= file_size; ++box) {
            uint8_t hdr[16]{};
            size_t got = 0;
            if (!reader.read_some(pos, hdr, 16, got) || got < 8) break;
            MagicMatch mm{};
            if (detect_magic_at(hdr, got, mm)) break;
            bool printable = true;
            for (int i = 4; i < 8; ++i) {
                if (hdr[i] < 32 || hdr[i] > 126) { printable = false; break; }
            }
            if (!printable) break;

            uint64_t raw_size = read_be32(hdr);
            uint64_t hdr_len = 8ULL;
            uint64_t box_size = raw_size;
            if (raw_size == 1) {
                if (got < 16) break;
                box_size = read_be64(hdr + 8);
                hdr_len = 16ULL;
                if (box_size < 16) break;
            } else if (raw_size == 0) {
                box_size = file_size - pos;
            } else if (raw_size < 8) {
                break;
            }
            if (box_size > file_size - pos) break;

            // Detect archives legally wrapped inside MP4 free/skip/uuid/mdat boxes (common cloud-drive disguise)
            bool is_payload_box = (std::memcmp(hdr + 4, "free", 4) == 0 ||
                                   std::memcmp(hdr + 4, "skip", 4) == 0 ||
                                   std::memcmp(hdr + 4, "uuid", 4) == 0 ||
                                   std::memcmp(hdr + 4, "mdat", 4) == 0);
            if (is_payload_box) {
                uint64_t extra_hdr = (std::memcmp(hdr + 4, "uuid", 4) == 0) ? 16ULL : 0ULL;
                if (box_size >= hdr_len + extra_hdr + 64ULL) {
                    uint64_t inner_off = pos + hdr_len + extra_hdr;
                    uint8_t peek[128]{};
                    size_t pgot = 0;
                    if (reader.read_some(inner_off, peek, sizeof(peek), pgot) && pgot >= 32) {
                        MagicMatch inner_mm{};
                        if (detect_magic_at(peek, pgot, inner_mm, /*strict_embedded=*/true)) {
                            bool ok_inner = true;
                            if (std::strcmp(inner_mm.fmt, "zip") == 0) {
                                ok_inner = is_strong_zip_lfh_no_eocd(peek, pgot, file_size - inner_off);
                            }
                            if (ok_inner) {
                                out_ctype = "mp4_box";
                                out_offset = inner_off;
                                return ContainerCheckStatus::HasTrailingPayload;
                            }
                        }
                    }
                }
            }
            if (raw_size == 0) {
                return ContainerCheckStatus::NotContainer;
            }
            pos += box_size;
            ++valid_boxes;
        }
        if (pos >= 32 && pos <= file_size - 32) {
            out_ctype = "mp4";
            out_offset = pos;
            return ContainerCheckStatus::HasTrailingPayload;
        }
        if (valid_boxes >= 2 && pos >= 32 && pos <= file_size && (file_size - pos) < 32) {
            out_ctype = "mp4";
            return ContainerCheckStatus::IntactExactEnd;
        }
        return ContainerCheckStatus::NotContainer;
    }

    // 2. PNG chunk walker -> jumps directly past IEND
    if (head_len >= 8 && std::memcmp(head, "\x89PNG\r\n\x1a\n", 8) == 0) {
        FileSliceReader reader(hFile, file_size);
        uint64_t pos = 8;
        for (int c = 0; c < 32768 && pos + 12 <= file_size; ++c) {
            uint8_t chdr[8]{};
            if (!reader.read_exact(pos, chdr, 8)) break;
            uint32_t clen = read_be32(chdr);
            uint64_t adv = 12ULL + clen;
            if (adv > file_size - pos) break;
            pos += adv;
            if (std::memcmp(chdr + 4, "IEND", 4) == 0) {
                if (pos <= file_size - 32) {
                    out_ctype = "png";
                    out_offset = pos;
                    return ContainerCheckStatus::HasTrailingPayload;
                }
                return ContainerCheckStatus::IntactExactEnd;
            }
        }
        return ContainerCheckStatus::NotContainer;
    }

    // 3. RIFF (.webp, .avi, .wav + chained OpenDML RIFF AVIX chunks)
    if (head_len >= 12 && std::memcmp(head, "RIFF", 4) == 0) {
        FileSliceReader reader(hFile, file_size);
        uint64_t pos = 0;
        int valid_chunks = 0;
        for (int chunk = 0; chunk < 64 && pos + 12 <= file_size; ++chunk) {
            uint8_t rhdr[12]{};
            if (!reader.read_exact(pos, rhdr, 12)) break;
            if (std::memcmp(rhdr, "RIFF", 4) != 0) break;
            bool printable = true;
            for (int i = 8; i < 12; ++i) {
                if (rhdr[i] < 32 || rhdr[i] > 126) { printable = false; break; }
            }
            if (!printable) break;
            uint64_t rsz = read_le32(rhdr + 4);
            uint64_t adv = 8ULL + rsz;
            if (adv < 12 || adv > file_size - pos) break;
            pos += adv;
            ++valid_chunks;
            if ((rsz & 1ULL) != 0 && pos + 5 <= file_size) {
                uint8_t pad_peek[5]{};
                if (reader.read_exact(pos, pad_peek, 5) &&
                    pad_peek[0] == 0 && std::memcmp(pad_peek + 1, "RIFF", 4) == 0) {
                    ++pos;
                }
            }
        }
        if (valid_chunks >= 1 && pos >= 32 && pos <= file_size) {
            if (pos <= file_size - 32) {
                out_ctype = "riff";
                out_offset = pos;
                return ContainerCheckStatus::HasTrailingPayload;
            }
            return ContainerCheckStatus::IntactExactEnd;
        }
        return ContainerCheckStatus::NotContainer;
    }

    // 4. BMP image
    if (head_len >= 14 && head[0] == 'B' && head[1] == 'M' && read_le32(head + 6) == 0) {
        uint64_t bmp_end = read_le32(head + 2);
        if (bmp_end >= 54 && bmp_end <= file_size) {
            if (bmp_end <= file_size - 32) {
                out_ctype = "bmp";
                out_offset = bmp_end;
                return ContainerCheckStatus::HasTrailingPayload;
            }
            return ContainerCheckStatus::IntactExactEnd;
        }
        return ContainerCheckStatus::NotContainer;
    }

    // 5. JPEG marker walker -> SOS -> FF D9 + archive magic
    if (head_len >= 3 && head[0] == 0xFF && head[1] == 0xD8 && head[2] == 0xFF) {
        uint64_t pos = 2;
        bool found_sos = false;
        {
            FileSliceReader reader(hFile, file_size);
            while (pos + 4 <= file_size) {
                uint8_t mhdr[4]{};
                if (!reader.read_exact(pos, mhdr, 4) || mhdr[0] != 0xFF) break;
                uint8_t marker = mhdr[1];
                if (marker == 0xFF) {
                    pos += 1;
                    continue;
                }
                if (marker == 0xD9) {
                    uint64_t end = pos + 2;
                    if (end <= file_size - 32) {
                        out_ctype = "jpg";
                        out_offset = end;
                        return ContainerCheckStatus::HasTrailingPayload;
                    }
                    return ContainerCheckStatus::IntactExactEnd;
                }
                if (marker == 0xD8 || marker == 0x01 || (marker >= 0xD0 && marker <= 0xD7)) {
                    pos += 2;
                    continue;
                }
                uint16_t seg_len = read_be16(mhdr + 2);
                if (seg_len < 2) break;
                pos += 2ULL + seg_len;
                if (marker == 0xDA) {
                    found_sos = true;
                    break;
                }
            }
        }
        if (found_sos) {
            static constexpr uint8_t eoi[2] = {0xFF, 0xD9};
            if (scan_trailer_followed_by_magic(hFile, pos, 32ULL * 1024 * 1024, file_size, eoi, 2, false, out_offset)) {
                out_ctype = "jpg";
                return ContainerCheckStatus::HasTrailingPayload;
            }
            if (file_size <= 32ULL * 1024 * 1024) {
                uint8_t tail2[2]{};
                DWORD tgot = 0;
                if (read_at(hFile, file_size - 2, tail2, 2, tgot) && tgot == 2 && tail2[0] == 0xFF && tail2[1] == 0xD9) {
                    return ContainerCheckStatus::IntactExactEnd;
                }
            }
        }
        return ContainerCheckStatus::NotContainer;
    }

    // 6. GIF image (structured block & sub-block walker)
    if (head_len >= 13 && (std::memcmp(head, "GIF87a", 6) == 0 || std::memcmp(head, "GIF89a", 6) == 0)) {
        ContainerCheckStatus st = find_gif_end_offset(hFile, file_size, head, head_len, out_offset);
        if (st == ContainerCheckStatus::HasTrailingPayload) out_ctype = "gif";
        return st;
    }

    // 7. PDF document
    if (head_len >= 5 && std::memcmp(head, "%PDF-", 5) == 0) {
        static constexpr uint8_t eof_mark[5] = {'%', '%', 'E', 'O', 'F'};
        uint64_t pdf_tlen = std::min<uint64_t>(file_size, 64ULL);
        uint8_t pdf_tail[64]{};
        DWORD pdf_got = 0;
        if (pdf_tlen >= 5 && read_at(hFile, file_size - pdf_tlen, pdf_tail, static_cast<DWORD>(pdf_tlen), pdf_got) && pdf_got >= 5) {
            size_t last_eof = std::string::npos;
            for (size_t k = pdf_got - 5; ; --k) {
                if (std::memcmp(pdf_tail + k, eof_mark, 5) == 0) {
                    last_eof = k;
                    break;
                }
                if (k == 0) break;
            }
            if (last_eof != std::string::npos) {
                bool only_ws = true;
                for (size_t k = last_eof + 5; k < pdf_got; ++k) {
                    uint8_t ch = pdf_tail[k];
                    if (ch != '\r' && ch != '\n' && ch != ' ' && ch != '\t' && ch != '\0') {
                        only_ws = false;
                        break;
                    }
                }
                if (only_ws) {
                    return ContainerCheckStatus::IntactExactEnd;
                }
            }
        }
        if (scan_trailer_followed_by_magic(hFile, 5, 16ULL * 1024 * 1024, file_size, eof_mark, 5, true, out_offset)) {
            out_ctype = "pdf";
            return ContainerCheckStatus::HasTrailingPayload;
        }
        return ContainerCheckStatus::NotContainer;
    }

    // 8. MKV / WebM (EBML top-level walker)
    if (head_len >= 4 && head[0] == 0x1A && head[1] == 0x45 && head[2] == 0xDF && head[3] == 0xA3) {
        ContainerCheckStatus st = find_mkv_end_offset(hFile, file_size, out_offset);
        if (st == ContainerCheckStatus::HasTrailingPayload) out_ctype = "mkv";
        return st;
    }

    // 9. FLV video container
    if (head_len >= 9 && head[0] == 'F' && head[1] == 'L' && head[2] == 'V' && head[3] == 0x01) {
        ContainerCheckStatus st = find_flv_end_offset(hFile, file_size, head, head_len, out_offset);
        if (st == ContainerCheckStatus::HasTrailingPayload) out_ctype = "flv";
        return st;
    }

    return ContainerCheckStatus::NotContainer;
}

// ====================================================================
// Subsystem 6 (early decl): Bandizip Runner & Probing
// ====================================================================
HANDLE get_child_job_object() {
    static HANDLE hJob = []() -> HANDLE {
        HANDLE j = CreateJobObjectW(nullptr, nullptr);
        if (j) {
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli{};
            jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if (!SetInformationJobObject(j, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli))) {
                CloseHandle(j);
                j = nullptr;
            }
        }
        return j;
    }();
    return hJob;
}

bool spawn_bz_process(std::wstring& cmd, STARTUPINFOW& si, BOOL inherit_handles, PROCESS_INFORMATION& pi) {
    if (!CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, inherit_handles,
                        CREATE_NO_WINDOW | CREATE_SUSPENDED, nullptr, nullptr, &si, &pi)) {
        return false;
    }
    if (HANDLE hJob = get_child_job_object(); hJob != nullptr) {
        AssignProcessToJobObject(hJob, pi.hProcess);
    }
    ResumeThread(pi.hThread);
    return true;
}
struct BzResult {
    int exit_code = -1;
    std::wstring output;

    bool success() const { return exit_code == 0; }

    bool needs_pwd() const {
        if (exit_code == 14 || exit_code == 15) return true;
        std::string u8 = wide_to_utf8(output);
        return icontains_ascii(u8, "password") || icontains_ascii(u8, "0xa0000020") || icontains_ascii(u8, "0xa0000021");
    }

    bool is_header_encrypted() const {
        if (exit_code != 15) return false;
        std::string u8 = wide_to_utf8(output);
        return icontains_ascii(u8, "error:") && icontains_ascii(u8, "password required");
    }

    std::wstring first_encrypted_entry() const {
        std::string u8 = wide_to_utf8(output);
        std::string low = to_lower_ascii(u8);
        size_t pos = low.find("0xa0000020: password is needed");
        if (pos == std::string::npos) return {};
        size_t line_start = low.rfind('\n', pos);
        line_start = (line_start == std::string::npos) ? 0 : line_start + 1;
        size_t err_pos = low.find("error - ", line_start);
        if (err_pos == std::string::npos || err_pos > pos) return {};
        size_t entry_start = err_pos + 8;
        size_t paren = low.rfind('(', pos);
        if (paren == std::string::npos || paren <= entry_start) return {};
        std::string entry = u8.substr(entry_start, paren - entry_start);
        while (!entry.empty() && (entry.back() == ' ' || entry.back() == '\t')) entry.pop_back();
        while (!entry.empty() && (entry.front() == ' ' || entry.front() == '\t')) entry.erase(entry.begin());
        return utf8_to_wide(entry);
    }
};

std::wstring format_win32_arg(std::wstring_view arg) {
    if (arg.empty()) return L"\"\"";
    bool need_quotes = false;
    for (wchar_t ch : arg) {
        if (ch == L' ' || ch == L'\t' || ch == L'\n' || ch == L'\v' || ch == L'"') {
            need_quotes = true;
            break;
        }
    }
    if (!need_quotes) return std::wstring(arg);

    std::wstring out;
    out.reserve(arg.size() + 8);
    out.push_back(L'"');
    size_t bs = 0;
    for (wchar_t ch : arg) {
        if (ch == L'\\') {
            ++bs;
        } else if (ch == L'"') {
            out.append(bs * 2 + 1, L'\\');
            out.push_back(L'"');
            bs = 0;
        } else {
            if (bs > 0) {
                out.append(bs, L'\\');
                bs = 0;
            }
            out.push_back(ch);
        }
    }
    if (bs > 0) out.append(bs * 2, L'\\');
    out.push_back(L'"');
    return out;
}

std::wstring build_cmd_line(const std::wstring& exe, const std::vector<std::wstring>& args) {
    std::wstring cmd = format_win32_arg(exe);
    for (const auto& a : args) {
        cmd.push_back(L' ');
        cmd.append(format_win32_arg(a));
    }
    return cmd;
}

BzResult run_bz(const std::wstring& bz_path, const std::vector<std::wstring>& args, DWORD timeout_ms = INFINITE) {
    BzResult res;
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE hNul = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, nullptr);
    HANDLE hRead = nullptr;
    HANDLE hWrite = nullptr;
    if (!CreatePipe(&hRead, &hWrite, &sa, 262144)) {
        if (hNul != INVALID_HANDLE_VALUE) CloseHandle(hNul);
        res.output = L"ERROR: CreatePipe failed";
        return res;
    }
    SetHandleInformation(hRead, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdInput = (hNul != INVALID_HANDLE_VALUE) ? hNul : nullptr;
    si.hStdOutput = hWrite;
    si.hStdError = hWrite;

    PROCESS_INFORMATION pi{};
    std::wstring cmd = build_cmd_line(bz_path, args);
    bool ok = spawn_bz_process(cmd, si, TRUE, pi);

    CloseHandle(hWrite);
    if (hNul != INVALID_HANDLE_VALUE) CloseHandle(hNul);

    if (!ok || !pi.hProcess || !pi.hThread) {
        if (pi.hThread) CloseHandle(pi.hThread);
        if (pi.hProcess) CloseHandle(pi.hProcess);
        CloseHandle(hRead);
        res.output = L"ERROR: CreateProcessW failed";
        return res;
    }

    constexpr size_t MAX_BZ_OUTPUT_BYTES = 16ULL * 1024 * 1024;
    std::string raw;
    uint8_t buf[8192];
    auto start_tp = std::chrono::steady_clock::now();
    bool timed_out = false;

    auto append_capped = [&](DWORD got) {
        if (raw.size() < MAX_BZ_OUTPUT_BYTES && got > 0) {
            size_t take = std::min<size_t>(got, MAX_BZ_OUTPUT_BYTES - raw.size());
            raw.append(reinterpret_cast<const char*>(buf), take);
        }
    };

    bool cancelled = false;
    while (true) {
        DWORD avail = 0;
        while (PeekNamedPipe(hRead, nullptr, 0, nullptr, &avail, nullptr) && avail > 0) {
            DWORD to_read = std::min<DWORD>(avail, sizeof(buf));
            DWORD got = 0;
            if (ReadFile(hRead, buf, to_read, &got, nullptr) && got > 0) {
                append_capped(got);
            } else {
                break;
            }
        }

        if (g_cancel_requested.load(std::memory_order_relaxed)) {
            TerminateProcess(pi.hProcess, 1);
            WaitForSingleObject(pi.hProcess, 1000);
            cancelled = true;
            break;
        }

        DWORD w = WaitForSingleObject(pi.hProcess, 15);
        if (w == WAIT_OBJECT_0) {
            DWORD got = 0;
            while (ReadFile(hRead, buf, sizeof(buf), &got, nullptr) && got > 0) {
                append_capped(got);
            }
            break;
        }
        if (timeout_ms != INFINITE) {
            auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start_tp).count();
            if (elapsed >= static_cast<long long>(timeout_ms)) {
                TerminateProcess(pi.hProcess, 1);
                WaitForSingleObject(pi.hProcess, 1000);
                timed_out = true;
                break;
            }
        }
    }

    DWORD code = 1;
    if (cancelled) {
        res.exit_code = -3;
        res.output = L"ERROR: Interrupted by user";
    } else if (!timed_out) {
        GetExitCodeProcess(pi.hProcess, &code);
        res.exit_code = static_cast<int>(code);
        res.output = bytes_to_wide_auto(raw);
    } else {
        res.exit_code = -2;
        res.output = L"ERROR: Bandizip process timed out";
    }

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(hRead);
    return res;
}

std::wstring probe_with_bandizip(const std::wstring& bz_path, const std::wstring& file_path) {
    if (bz_path.empty()) return {};
    BzResult res = run_bz(bz_path, {L"l", L"-y", L"-", file_path}, 15000);
    std::string u8 = wide_to_utf8(res.output);
    std::string low = to_lower_ascii(u8);
    size_t pos = low.find("archive format:");
    if (pos != std::string::npos) {
        size_t val_start = pos + 15;
        size_t line_end = u8.find_first_of("\r\n", val_start);
        std::string fmt = u8.substr(val_start, (line_end == std::string::npos) ? std::string::npos : line_end - val_start);
        while (!fmt.empty() && (fmt.front() == ' ' || fmt.front() == '\t')) fmt.erase(fmt.begin());
        while (!fmt.empty() && (fmt.back() == ' ' || fmt.back() == '\t')) fmt.pop_back();
        std::string fmt_low = to_lower_ascii(fmt);
        if (fmt_low.starts_with("pe") || fmt_low.starts_with("elf") || fmt_low.starts_with("mach-o") ||
            fmt_low.starts_with("nsis") || fmt_low.starts_with("inno")) {
            return {};
        }
        return utf8_to_wide(fmt);
    }
    if (res.needs_pwd()) return L"encrypted";
    return {};
}

struct ArchiveHit {
    std::wstring path;
    std::wstring reason;
    uint64_t payload_offset = 0;
    std::wstring payload_ext;
};

struct EmbeddedHit {
    const char* fmt = "";
    uint64_t offset = 0;
    const wchar_t* ext = L"";
};

bool scan_embedded_signatures(HANDLE hFile, uint64_t file_size, EmbeddedHit& out_hit) {
    uint64_t deep_len = std::min<uint64_t>(file_size, MMAP_DEEP_SCAN_BYTES);
    if (deep_len < 64) return false;

    MappedView mv(hFile, deep_len);
    if (!mv.data()) return false;

    const uint8_t* data = mv.data();
    size_t len = mv.size();

    auto check_pos = [&](size_t pos) -> bool {
        if (data[pos] == 0x37) {
            if (pos + 32 <= len && is_valid_7z_header(data + pos, len - pos)) {
                out_hit = {"7z", pos, L".7z"};
                return true;
            }
        } else {
            if (pos + 16 <= len && is_valid_rar5_header(data + pos, len - pos)) {
                out_hit = {"rar5", pos, L".rar"};
                return true;
            }
            if (pos + 14 <= len && is_valid_rar4_header(data + pos, len - pos)) {
                out_hit = {"rar4", pos, L".rar"};
                return true;
            }
        }
        return false;
    };

    const __m128i v_7z_0 = _mm_set1_epi8(0x37);
    const __m128i v_7z_1 = _mm_set1_epi8(0x7A);
    const __m128i v_r_0 = _mm_set1_epi8(0x52);
    const __m128i v_r_1 = _mm_set1_epi8(0x61);

    size_t i = 1;
    while (i + 17 <= len) {
        __m128i c0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(data + i));
        __m128i c1 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(data + i + 1));

        __m128i eq_7z = _mm_and_si128(_mm_cmpeq_epi8(c0, v_7z_0), _mm_cmpeq_epi8(c1, v_7z_1));
        __m128i eq_r = _mm_and_si128(_mm_cmpeq_epi8(c0, v_r_0), _mm_cmpeq_epi8(c1, v_r_1));
        uint32_t mask = static_cast<uint32_t>(_mm_movemask_epi8(_mm_or_si128(eq_7z, eq_r)));

        while (mask != 0) {
            unsigned long bit = 0;
            _BitScanForward(&bit, mask);
            mask &= (mask - 1);
            if (check_pos(i + static_cast<size_t>(bit))) return true;
        }
        i += 16;
    }

    for (; i + 14 <= len; ++i) {
        if ((data[i] == 0x37 && data[i + 1] == 0x7A) || (data[i] == 0x52 && data[i + 1] == 0x61)) {
            if (check_pos(i)) return true;
        }
    }
    return false;
}

// Validate that an embedded RAR/7z signature inside an .exe sits genuinely in the PE Overlay
// (not inside .rsrc/.rdata or an NSIS/Inno installer) and that 7z NextHeader bounds fit inside the file.
bool is_valid_exe_sfx_overlay(HANDLE hFile, uint64_t file_size, uint64_t emb_offset, const char* emb_fmt) {
    if (emb_offset >= file_size) return false;
    uint8_t dos[64]{};
    DWORD got = 0;
    if (read_at(hFile, 0, dos, sizeof(dos), got) && got == sizeof(dos) && dos[0] == 'M' && dos[1] == 'Z') {
        uint32_t pe_off = read_le32(dos + 60);
        if (pe_off >= 64 && static_cast<uint64_t>(pe_off) + 24ULL <= file_size) {
            uint8_t pe_hdr[24]{};
            if (read_at(hFile, pe_off, pe_hdr, sizeof(pe_hdr), got) && got == sizeof(pe_hdr) &&
                std::memcmp(pe_hdr, "PE\0\0", 4) == 0) {
                uint16_t num_sec = read_le16(pe_hdr + 6);
                uint16_t opt_sz = read_le16(pe_hdr + 20);
                uint64_t sec_off = static_cast<uint64_t>(pe_off) + 24ULL + static_cast<uint64_t>(opt_sz);
                if (num_sec > 0 && num_sec <= 96 && sec_off + static_cast<uint64_t>(num_sec) * 40ULL <= file_size) {
                    std::vector<uint8_t> secs(static_cast<size_t>(num_sec) * 40ULL);
                    if (read_at(hFile, sec_off, secs.data(), static_cast<DWORD>(secs.size()), got) && got == secs.size()) {
                        uint64_t pe_end = sec_off + secs.size();
                        for (uint16_t s = 0; s < num_sec; ++s) {
                            uint32_t raw_sz = read_le32(secs.data() + s * 40 + 16);
                            uint32_t raw_ptr = read_le32(secs.data() + s * 40 + 20);
                            if (raw_sz > 0) {
                                uint64_t end = static_cast<uint64_t>(raw_ptr) + static_cast<uint64_t>(raw_sz);
                                if (end > pe_end) pe_end = end;
                            }
                        }
                        if (emb_offset < pe_end) return false;
                        // Reject NSIS & Inno Setup overlays that merely embed an internal 7z/RAR resource
                        uint8_t ov[64]{};
                        if (pe_end < file_size && read_at(hFile, pe_end, ov, sizeof(ov), got) && got >= 20) {
                            if (find_bytes(ov, got, reinterpret_cast<const uint8_t*>("NullsoftInst"), 12) != std::string::npos ||
                                find_bytes(ov, got, reinterpret_cast<const uint8_t*>("Inno Setup"), 10) != std::string::npos ||
                                std::memcmp(ov, "zlb\x1A", 4) == 0) {
                                return false;
                            }
                        }
                    }
                }
            }
        }
    }
    if (std::strcmp(emb_fmt, "7z") == 0) {
        uint8_t h7[32]{};
        if (file_size - emb_offset < 32ULL || !read_at(hFile, emb_offset, h7, 32, got) || got != 32) return false;
        uint64_t next_off = read_le64(h7 + 12);
        uint64_t next_sz = read_le64(h7 + 20);
        uint64_t nh_abs = 0;
        uint64_t nh_end = 0;
        if (!native::checked_add_u64(emb_offset + 32ULL, next_off, nh_abs) ||
            !native::checked_add_u64(nh_abs, next_sz, nh_end) || nh_end > file_size) {
            return false;
        }
    }
    return true;
}

bool parse_7z_start_header(const std::wstring& path, uint64_t payload_offset, SevenZHeaderMeta& out) {
    out = {};
    uint64_t fsz = 0;
    if (!get_file_size(path, fsz) || fsz <= payload_offset || fsz - payload_offset < 32ULL) return false;
    HANDLE hFile = CreateFileW(to_win32_long_path(path).c_str(), GENERIC_READ,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) return false;
    uint8_t hdr[32]{};
    DWORD got = 0;
    bool ok = read_at(hFile, payload_offset, hdr, 32, got) && got == 32 && is_valid_7z_header(hdr, 32);
    CloseHandle(hFile);
    if (!ok) return false;

    uint64_t next_off = read_le64(hdr + 12);
    uint64_t next_sz = read_le64(hdr + 20);
    uint32_t next_crc = read_le32(hdr + 28);
    if (next_sz == 0) return false;
    uint64_t nh_abs = 0;
    uint64_t nh_end = 0;
    if (!native::checked_add_u64(32ULL, next_off, nh_abs) ||
        !native::checked_add_u64(nh_abs, next_sz, nh_end)) {
        return false;
    }
    out.expected_total = nh_end;
    out.next_off = next_off;
    out.next_sz = next_sz;
    out.next_crc = next_crc;
    return true;
}

bool is_rar_header_multivol(const uint8_t* hdr, size_t len) {
    if (is_valid_rar4_header(hdr, len)) {
        uint16_t head_flags = read_le16(hdr + 10);
        return (head_flags & 0x0001U) != 0;  // MHD_VOLUME
    }
    if (is_valid_rar5_header(hdr, len)) {
        uint64_t hdr_size = 0;
        size_t sz_w = 0;
        if (!read_rar5_vint(hdr + 12, len - 12, hdr_size, sz_w)) return false;
        size_t pos = 12 + sz_w;
        size_t end = std::min<size_t>(len, pos + static_cast<size_t>(hdr_size));
        uint64_t hdr_type = 0, hdr_flags = 0;
        size_t w = 0;
        if (!read_rar5_vint(hdr + pos, end - pos, hdr_type, w)) return false;
        pos += w;
        if (hdr_type != 1ULL) return false;  // HEAD_MAIN
        if (!read_rar5_vint(hdr + pos, end - pos, hdr_flags, w)) return false;
        pos += w;
        if ((hdr_flags & 0x0001ULL) != 0) {  // HFL_EXTRA
            uint64_t ex_sz = 0;
            if (!read_rar5_vint(hdr + pos, end - pos, ex_sz, w)) return false;
            pos += w;
        }
        if ((hdr_flags & 0x0002ULL) != 0) {  // HFL_DATA
            uint64_t dt_sz = 0;
            if (!read_rar5_vint(hdr + pos, end - pos, dt_sz, w)) return false;
            pos += w;
        }
        uint64_t arc_flags = 0;
        if (!read_rar5_vint(hdr + pos, end - pos, arc_flags, w)) return false;
        return (arc_flags & 0x0001ULL) != 0;  // MHFL_VOLUME
    }
    return false;
}

uint32_t get_split_zip_expected_cont_count(const std::wstring& path) {
    uint64_t fsz = 0;
    if (!get_file_size(path, fsz) || fsz < 22ULL) return 0;
    HANDLE hFile = CreateFileW(to_win32_long_path(path).c_str(), GENERIC_READ,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               nullptr, OPEN_EXISTING, FILE_FLAG_RANDOM_ACCESS, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) return 0;

    uint32_t expected_conts = 0;
    uint64_t tail_len = std::min<uint64_t>(fsz, ZIP_TAIL_SCAN_BYTES);
    uint64_t tail_off = fsz - tail_len;
    std::vector<uint8_t> tail(static_cast<size_t>(tail_len));
    DWORD got = 0;
    if (read_at(hFile, tail_off, tail.data(), static_cast<DWORD>(tail_len), got) && got >= 22) {
        for (size_t i = got - 22; ; --i) {
            if (std::memcmp(tail.data() + i, SIG_ZIP_EOCD, 4) == 0) {
                uint16_t clen = read_le16(tail.data() + i + 20);
                if (i + 22 + clen <= got) {
                    uint16_t disk_num = read_le16(tail.data() + i + 4);
                    uint16_t cd_disk = read_le16(tail.data() + i + 6);
                    uint32_t cd_size = read_le32(tail.data() + i + 12);
                    if (disk_num == 0xFFFFU) {
                        uint8_t loc[20]{};
                        bool has_loc = false;
                        if (i >= 20) {
                            std::memcpy(loc, tail.data() + i - 20, 20);
                            has_loc = (std::memcmp(loc, SIG_ZIP64_LOC, 4) == 0);
                        } else if (tail_off + i >= 20) {
                            DWORD lgot = 0;
                            has_loc = read_at(hFile, tail_off + i - 20ULL, loc, 20, lgot) && lgot == 20 &&
                                      std::memcmp(loc, SIG_ZIP64_LOC, 4) == 0;
                        }
                        if (has_loc) {
                            uint32_t tot_disks = read_le32(loc + 16);
                            if (tot_disks > 1) {
                                expected_conts = tot_disks - 1U;
                                break;
                            }
                        }
                    } else if (disk_num > 0 && cd_disk <= disk_num && cd_size > 0) {
                        expected_conts = disk_num;
                        break;
                    }
                    if (i + 22 + clen == got) break;
                }
            }
            if (i == 0) break;
        }
    }
    CloseHandle(hFile);
    return expected_conts;
}

bool is_declared_multivol_single(const std::wstring& path, const VolumeInfo& v_info) {
    if (v_info.kind != VolumeKind::Single) return false;
    bool is_zip = (iequals_ascii(v_info.base_ext, L".zip") || iequals_ascii(v_info.base_ext, L".zipx"));
    bool is_rar = iequals_ascii(v_info.base_ext, L".rar");
    bool is_exe = iequals_ascii(path_ext(v_info.canonical_name), L".exe");
    if (!is_zip && !is_rar && !is_exe) return false;

    if (is_zip) {
        return get_split_zip_expected_cont_count(path) > 0;
    }

    uint64_t fsz = 0;
    if (!get_file_size(path, fsz) || fsz < 22ULL) return false;
    HANDLE hFile = CreateFileW(to_win32_long_path(path).c_str(), GENERIC_READ,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               nullptr, OPEN_EXISTING, FILE_FLAG_RANDOM_ACCESS, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) return false;

    bool multi = false;
    if (is_rar) {
        uint8_t hdr[512]{};
        DWORD got = 0;
        if (read_at(hFile, 0, hdr, sizeof(hdr), got) && got >= 14) {
            multi = is_rar_header_multivol(hdr, got);
        }
    } else if (is_exe) {
        EmbeddedHit emb{};
        if (scan_embedded_signatures(hFile, std::min<uint64_t>(fsz, BZ_HEADER_WINDOW_BYTES), emb) &&
            emb.fmt && (std::strcmp(emb.fmt, "rar4") == 0 || std::strcmp(emb.fmt, "rar5") == 0) &&
            is_valid_exe_sfx_overlay(hFile, fsz, emb.offset, emb.fmt)) {
            uint8_t hdr[512]{};
            DWORD got = 0;
            if (read_at(hFile, emb.offset, hdr, sizeof(hdr), got) && got >= 14) {
                multi = is_rar_header_multivol(hdr, got);
            }
        }
    }

    CloseHandle(hFile);
    return multi;
}

// Cryptographic-grade (32-bit NextHeaderCRC) pairing for a disguised/renamed 7z Volume 1
// (e.g. root/001/test.mp4 = raw 1.7z.001 or [MP4 cover]+[1.7z.001]) against orphan .002/.003...
// continuation volumes in the surrounding safe scope. Zero file moves, zero false positives!
bool find_crc_verified_7z_continuations(
    const std::wstring& archive_path,
    uint64_t payload_offset,
    const std::wstring& scope_root,
    const std::wstring& origin_dir,
    const std::unordered_set<std::wstring>& done_set,
    bool allow_parent_probe,
    std::vector<std::wstring>& out_continuations,
    bool* out_is_truncated_7z = nullptr
) {
    out_continuations.clear();
    if (out_is_truncated_7z) *out_is_truncated_7z = false;
    SevenZHeaderMeta meta{};
    if (!parse_7z_start_header(archive_path, payload_offset, meta)) return false;
    if (meta.next_sz == 0 || meta.next_sz > 64ULL * 1024 * 1024) return false;

    uint64_t cur_fsz = 0;
    if (!get_file_size(archive_path, cur_fsz) || cur_fsz <= payload_offset) return false;
    uint64_t payload_sz = cur_fsz - payload_offset;
    // Fast exit: complete standalone 7z file already contains its full End Header!
    if (payload_sz >= meta.expected_total) return false;
    if (out_is_truncated_7z) *out_is_truncated_7z = true;

    std::wstring full_self = path_full(archive_path);
    std::wstring dir_path = path_parent(full_self);
    std::wstring norm_self = to_lower_win32(full_self);

    struct CandPart {
        std::wstring path;
        std::wstring parent_dir;
        uint64_t size = 0;
        int dist = 9999;
        int prio = 0;
    };
    struct OrphanGroup {
        int min_dist = 9999;
        bool has_live_start_vol = false;
        std::unordered_map<int, CandPart> by_part;
    };
    // Keep both same-folder groups (key = dir|gkey) and cross-folder closest-distance groups (key = gkey)
    std::unordered_map<std::wstring, OrphanGroup> dir_groups;
    std::unordered_map<std::wstring, OrphanGroup> cross_groups;
    std::unordered_map<std::wstring, int> visited_max_rem;

    auto scan_tree = [&](const std::wstring& root, int max_depth, size_t max_dirs) {
        if (root.empty() || !dir_exists(root)) return;
        std::deque<std::pair<std::wstring, int>> q;
        q.emplace_back(path_full(root), 0);
        size_t dirs_seen = 0;
        while (!q.empty() && dirs_seen < max_dirs) {
            auto [cur_dir, depth] = std::move(q.front());
            q.pop_front();
            int rem_depth = max_depth - depth;
            std::wstring dkey = to_lower_win32(cur_dir);
            auto vit = visited_max_rem.find(dkey);
            if (vit != visited_max_rem.end() && vit->second >= rem_depth) continue;
            bool files_already_scanned = (vit != visited_max_rem.end());
            visited_max_rem[dkey] = rem_depth;
            ++dirs_seen;

            WIN32_FIND_DATAW ffd{};
            HANDLE hFind = FindFirstFileExW(to_win32_long_path(path_join(cur_dir, L"*")).c_str(), FindExInfoBasic, &ffd, FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH);
            if (hFind == INVALID_HANDLE_VALUE) continue;
            do {
                std::wstring_view name(ffd.cFileName);
                if (name == L"." || name == L"..") continue;
                if (ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                    if (depth < max_depth && (ffd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0 &&
                        !name.starts_with(L".auto_zip_stage_") && !iequals_ascii(name, L"__macosx")) {
                        q.emplace_back(path_join(cur_dir, name), depth + 1);
                    }
                } else if (!files_already_scanned) {
                    if (is_junk_filename(name)) continue;
                    std::wstring full_p = path_join(cur_dir, name);
                    std::wstring norm_p = to_lower_win32(full_p);
                    if (norm_p == norm_self || done_set.contains(norm_p)) continue;
                    VolumeInfo cvi = classify_volume(name);
                    if ((cvi.kind != VolumeKind::DotNumExt && cvi.kind != VolumeKind::GenericNum) || cvi.part_num < 0) {
                        continue;
                    }
                    std::wstring gkey = volume_group_key(cvi);
                    std::wstring dgkey = dkey + L"|" + gkey;
                    if (cvi.part_num <= 1) {
                        dir_groups[dgkey].has_live_start_vol = true;
                        continue;
                    }
                    uint64_t fsz = (static_cast<uint64_t>(ffd.nFileSizeHigh) << 32) | ffd.nFileSizeLow;
                    int dist = dir_tree_distance(dir_path, cur_dir);
                    int prio = cvi.is_obfuscated ? 1 : 2;

                    auto record = [&](std::unordered_map<std::wstring, OrphanGroup>& map, const std::wstring& k) {
                        OrphanGroup& grp = map[k];
                        if (dist < grp.min_dist) grp.min_dist = dist;
                        auto it = grp.by_part.find(cvi.part_num);
                        if (it == grp.by_part.end() || dist < it->second.dist || (dist == it->second.dist && prio > it->second.prio)) {
                            grp.by_part[cvi.part_num] = {full_p, cur_dir, fsz, dist, prio};
                        }
                    };
                    record(dir_groups, dgkey);
                    record(cross_groups, gkey);
                }
            } while (FindNextFileW(hFind, &ffd));
            FindClose(hFind);
        }
    };

    auto verify_virtual_next_header_crc = [&](const std::vector<const CandPart*>& chain) -> bool {
        struct VPart {
            const std::wstring* path = nullptr;
            uint64_t base_off = 0;
            uint64_t vstart = 0;
            uint64_t vlen = 0;
        };
        std::vector<VPart> vparts;
        vparts.reserve(chain.size() + 1);
        vparts.push_back({&archive_path, payload_offset, 0ULL, payload_sz});
        uint64_t cursor = payload_sz;
        for (const CandPart* cp : chain) {
            uint64_t next_cur = 0;
            if (!native::checked_add_u64(cursor, cp->size, next_cur)) return false;
            vparts.push_back({&cp->path, 0ULL, cursor, cp->size});
            cursor = next_cur;
        }
        uint64_t vpos = 32ULL + meta.next_off;
        uint64_t rem = meta.next_sz;
        if (vpos > cursor || rem > cursor - vpos) return false;

        const auto& tbl = crc32_table();
        uint32_t crc = 0xFFFFFFFFU;
        std::vector<uint8_t> chunk(static_cast<size_t>(std::min<uint64_t>(rem, 65536ULL)));

        for (const auto& vp : vparts) {
            if (rem == 0) break;
            if (vpos >= vp.vstart + vp.vlen) continue;
            if (vpos < vp.vstart) return false;
            uint64_t local_off = vp.base_off + (vpos - vp.vstart);
            uint64_t take = std::min<uint64_t>(rem, vp.vlen - (vpos - vp.vstart));
            HANDLE h = CreateFileW(to_win32_long_path(*vp.path).c_str(), GENERIC_READ,
                                   FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                   nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
            if (h == INVALID_HANDLE_VALUE) return false;
            LARGE_INTEGER li{};
            li.QuadPart = static_cast<LONGLONG>(local_off);
            if (!SetFilePointerEx(h, li, nullptr, FILE_BEGIN)) {
                CloseHandle(h);
                return false;
            }
            bool io_ok = true;
            while (take > 0) {
                DWORD want = static_cast<DWORD>(std::min<uint64_t>(take, chunk.size()));
                DWORD got = 0;
                if (!ReadFile(h, chunk.data(), want, &got, nullptr) || got == 0) {
                    io_ok = false;
                    break;
                }
                for (DWORD i = 0; i < got; ++i) {
                    crc = tbl[(crc ^ chunk[i]) & 0xFFU] ^ (crc >> 8);
                }
                vpos += got;
                rem -= got;
                take -= got;
            }
            CloseHandle(h);
            if (!io_ok) return false;
        }
        return (rem == 0) && ((crc ^ 0xFFFFFFFFU) == meta.next_crc);
    };

    std::unordered_set<std::wstring> tested_chains;
    auto try_match_now = [&]() -> bool {
        auto check_map = [&](const std::unordered_map<std::wstring, OrphanGroup>& map, bool skip_non_orphan) -> bool {
            std::vector<const OrphanGroup*> ordered;
            ordered.reserve(map.size());
            for (const auto& kv : map) {
                if (skip_non_orphan && kv.second.has_live_start_vol) continue;
                if (kv.second.by_part.contains(2)) ordered.push_back(&kv.second);
            }
            std::sort(ordered.begin(), ordered.end(), [](const OrphanGroup* a, const OrphanGroup* b) {
                if (a->has_live_start_vol != b->has_live_start_vol) return !a->has_live_start_vol;
                return a->min_dist < b->min_dist;
            });
            for (const OrphanGroup* grp : ordered) {
                std::vector<const CandPart*> chain;
                std::wstring chain_sig;
                uint64_t total = payload_sz;
                for (int p = 2; ; ++p) {
                    auto it = grp->by_part.find(p);
                    if (it == grp->by_part.end()) break;
                    uint64_t next_total = 0;
                    if (!native::checked_add_u64(total, it->second.size, next_total)) break;
                    total = next_total;
                    chain.push_back(&it->second);
                    chain_sig.append(to_lower_win32(it->second.path));
                    chain_sig.push_back(L'|');
                    if (total >= meta.expected_total) {
                        if (total - meta.expected_total <= 65536ULL &&
                            tested_chains.insert(chain_sig).second &&
                            verify_virtual_next_header_crc(chain)) {
                            out_continuations.reserve(chain.size());
                            for (const CandPart* cp : chain) out_continuations.push_back(cp->path);
                            return true;
                        }
                        break;
                    }
                }
            }
            return false;
        };
        // Prefer true orphan continuation groups (folders without an active .001) before cross-folder chains
        return check_map(dir_groups, /*skip_non_orphan=*/true) || check_map(cross_groups, /*skip_non_orphan=*/false);
    };

    auto probe_parent = [&](const std::wstring& root_dir, bool allow_broad_depth1) -> bool {
        if (!is_safe_auto_parent_root(root_dir)) return false;
        scan_tree(root_dir, 0, 1);
        if (try_match_now()) return true;
        bool broad = is_broad_user_dir(root_dir);
        if (broad && !allow_broad_depth1) return false;
        int subdirs = 0;
        WIN32_FIND_DATAW ffd{};
        HANDLE hFind = FindFirstFileExW(to_win32_long_path(path_join(root_dir, L"*")).c_str(), FindExInfoBasic, &ffd, FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH);
        if (hFind != INVALID_HANDLE_VALUE) {
            do {
                std::wstring_view n(ffd.cFileName);
                if (n == L"." || n == L"..") continue;
                if (ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                    if (++subdirs > 64) break;
                }
            } while (FindNextFileW(hFind, &ffd));
            FindClose(hFind);
        }
        if (broad) {
            if (subdirs <= 32) scan_tree(root_dir, 1, 40);
        } else if (subdirs <= 64) {
            scan_tree(root_dir, 4, 500);
        }
        return try_match_now();
    };

    scan_tree(dir_path, 0, 1);
    if (try_match_now()) return true;

    std::wstring effective_root = dir_path;
    if (!scope_root.empty() && is_path_within(dir_path, scope_root)) {
        effective_root = path_full(scope_root);
        scan_tree(effective_root, 6, 2000);
        if (try_match_now()) return true;
    }

    if (!allow_parent_probe) return false;

    std::wstring climb_cur = effective_root;
    bool boundary_blocked = false;
    if (!origin_dir.empty() && is_path_within(dir_path, origin_dir) && !is_path_within(origin_dir, effective_root)) {
        std::wstring full_origin = path_full(origin_dir);
        if (!is_safe_auto_parent_root(full_origin)) {
            boundary_blocked = true;
        } else {
            if (probe_parent(full_origin, /*allow_broad_depth1=*/true)) return true;
            climb_cur = std::move(full_origin);
        }
    }

    if (!boundary_blocked && is_safe_auto_parent_root(climb_cur)) {
        for (int level = 0; level < 2; ++level) {
            std::wstring parent_up = path_parent(climb_cur);
            if (parent_up.empty() || to_lower_win32(parent_up) == to_lower_win32(climb_cur) ||
                !is_safe_auto_parent_root(parent_up)) {
                break;
            }
            if (probe_parent(parent_up, /*allow_broad_depth1=*/(level == 0))) return true;
            climb_cur = std::move(parent_up);
        }
    }
    return false;
}

bool detect_archive(
    const std::wstring& path, const std::wstring& bz_path, const VolumeInfo& v_info,
    ArchiveHit& out_hit, bool* out_skipped_office = nullptr, bool header_only = false
) {
    if (out_skipped_office) *out_skipped_office = false;
    uint64_t file_size = 0;
    if (!get_file_size(path, file_size) || file_size < MIN_MAGIC_ARCHIVE_BYTES) return false;

    std::wstring ext = path_ext(path);
    HANDLE hFile = CreateFileW(to_win32_long_path(path).c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               nullptr, OPEN_EXISTING, FILE_FLAG_RANDOM_ACCESS, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) return false;

    bool zip_eocd_checked = false;
    bool zip_eocd_result = false;
    bool cached_tail_ok = false;
    std::vector<uint8_t> cached_tail_buf;
    auto has_zip_tail_eocd = [&]() {
        if (!zip_eocd_checked) {
            zip_eocd_checked = true;
            uint64_t tail_len = std::min<uint64_t>(file_size, ZIP_TAIL_SCAN_BYTES);
            cached_tail_buf.resize(static_cast<size_t>(tail_len));
            DWORD tg = 0;
            if (read_at(hFile, file_size - tail_len, cached_tail_buf.data(), static_cast<DWORD>(tail_len), tg) && tg > 0) {
                if (tg == tail_len) cached_tail_ok = true;
                zip_eocd_result = (find_bytes(cached_tail_buf.data(), tg, SIG_ZIP_EOCD, 4) != std::string::npos ||
                                   find_bytes(cached_tail_buf.data(), tg, SIG_ZIP64_LOC, 4) != std::string::npos);
            }
        }
        return zip_eocd_result;
    };

    bool is_office_checked = false;
    bool is_office_result = false;
    auto check_office = [&]() {
        if (!is_office_checked) {
            is_office_checked = true;
            is_office_result = is_office_or_app_zip_container(
                path, hFile, file_size,
                cached_tail_ok ? cached_tail_buf.data() : nullptr,
                cached_tail_ok ? cached_tail_buf.size() : 0
            );
        }
        return is_office_result;
    };

    uint8_t head[512]{};
    DWORD head_got = 0;
    if (read_at(hFile, 0, head, sizeof(head), head_got) && head_got >= 4) {
        // Layer 1: Direct Offset-0 Archive Magic
        MagicMatch mm{};
        if (detect_magic_at(head, head_got, mm)) {
            if (std::strcmp(mm.fmt, "zip") == 0 && check_office()) {
                if (out_skipped_office) *out_skipped_office = true;
                CloseHandle(hFile);
                return false;
            }
            out_hit = {path, L"direct:" + utf8_to_wide(mm.fmt), 0, mm.ext};
            CloseHandle(hFile);
            return true;
        }

        if (header_only) {
            CloseHandle(hFile);
            return false;
        }

        // ISO 9660 / UDF at standard sector offsets (0x8001, 0x8801, 0x9001)
        for (uint64_t iso_off : {32769ULL, 34817ULL, 36865ULL}) {
            if (file_size >= iso_off + 5) {
                uint8_t iso_sig[5]{};
                DWORD iso_got = 0;
                if (read_at(hFile, iso_off, iso_sig, 5, iso_got) && iso_got == 5 &&
                    (std::memcmp(iso_sig, "CD001", 5) == 0 || std::memcmp(iso_sig, "BEA01", 5) == 0)) {
                    out_hit = {path, L"direct:iso", 0, L".iso"};
                    CloseHandle(hFile);
                    return true;
                }
            }
        }

        // Archive trailer footers (Apple DMG UDIF 'koly', Microsoft VHD 'conectix')
        if (file_size >= 1024) {
            uint8_t ftr[512]{};
            DWORD fgot = 0;
            if (read_at(hFile, file_size - 512, ftr, sizeof(ftr), fgot) && fgot == 512) {
                if (std::memcmp(ftr, "koly", 4) == 0 && read_be32(ftr + 4) == 4 && read_be32(ftr + 8) == 512) {
                    out_hit = {path, L"direct:dmg", 0, L".dmg"};
                    CloseHandle(hFile);
                    return true;
                }
                if (std::memcmp(ftr, "conectix", 8) == 0) {
                    out_hit = {path, L"direct:vhd", 0, L".vhd"};
                    CloseHandle(hFile);
                    return true;
                }
            }
        }

        // Layer 2: Container-End Offset Jump
        std::string ctype;
        uint64_t end_off = 0;
        ContainerCheckStatus cstat = find_container_end_offset(hFile, file_size, head, head_got, ctype, end_off);
        if (cstat == ContainerCheckStatus::IntactExactEnd) {
            // Even when MP4 boxes reach exact EOF, tools sometimes enlarge mdat/free box_size to
            // absorb an appended archive after real video frames.
            if (ctype == "mp4") {
                if (has_zip_tail_eocd()) {
                    ZipCdInfo zinfo;
                    if (locate_zip_cd(hFile, file_size, zinfo,
                                      cached_tail_ok ? cached_tail_buf.data() : nullptr,
                                      cached_tail_ok ? cached_tail_buf.size() : 0) &&
                        zinfo.cd_offset >= zinfo.declared_cd_offset) {
                        uint64_t zip_start = zinfo.cd_offset - zinfo.declared_cd_offset;
                        uint8_t lfh_peek[128]{};
                        DWORD lgot = 0;
                        if (zip_start > 0 && zip_start < zinfo.cd_offset &&
                            read_at(hFile, zip_start, lfh_peek, sizeof(lfh_peek), lgot) &&
                            is_strong_zip_lfh_no_eocd(lfh_peek, lgot, file_size - zip_start)) {
                            out_hit = {
                                path,
                                L"container_tail:mp4_in_box->zip@" + std::to_wstring(zip_start),
                                zip_start,
                                L".zip"
                            };
                            CloseHandle(hFile);
                            return true;
                        }
                    }
                }
                // Also catch CRC-validated 7z/RAR4/RAR5 hidden inside an enlarged MP4 mdat box (capped to 4 MiB)
                EmbeddedHit mp4_emb{};
                if (scan_embedded_signatures(hFile, std::min<uint64_t>(file_size, BZ_HEADER_WINDOW_BYTES), mp4_emb) &&
                    mp4_emb.fmt && mp4_emb.ext) {
                    out_hit = {
                        path,
                        L"container_tail:mp4_in_box->" + utf8_to_wide(mp4_emb.fmt) + L"@" + std::to_wstring(mp4_emb.offset),
                        mp4_emb.offset,
                        mp4_emb.ext
                    };
                    CloseHandle(hFile);
                    return true;
                }
            }
            CloseHandle(hFile);
            return false;
        }
        if (cstat == ContainerCheckStatus::HasTrailingPayload) {
            uint8_t tail_hdr[512]{};
            DWORD tail_got = 0;
            MagicMatch tail_mm{};
            if (read_at(hFile, end_off, tail_hdr, sizeof(tail_hdr), tail_got)) {
                uint64_t rem_bytes = (end_off < file_size) ? (file_size - end_off) : 0;
                bool strict_hit = is_strong_container_tail_magic(tail_hdr, tail_got, rem_bytes, tail_mm);
                if (strict_hit && std::strcmp(tail_mm.fmt, "zip") == 0 && !has_zip_tail_eocd()) {
                    // Allow strong plausible ZIP LFH (including PK00 prefix) at exact container end even if
                    // trailing MP4 moov or anti-censor bytes push EOCD beyond the 128 KiB tail scan window!
                    if (!is_strong_zip_lfh_no_eocd(tail_hdr, tail_got, rem_bytes)) {
                        strict_hit = false;
                    }
                }
                if (strict_hit) {
                    bool is_native_tail = (std::strcmp(tail_mm.fmt, "zip") == 0 ||
                                           std::strcmp(tail_mm.fmt, "7z") == 0 ||
                                           std::strcmp(tail_mm.fmt, "rar") == 0 ||
                                           std::strcmp(tail_mm.fmt, "bzip2") == 0 ||
                                           std::strcmp(tail_mm.fmt, "gzip") == 0 ||
                                           std::strcmp(tail_mm.fmt, "xz") == 0 ||
                                           std::strcmp(tail_mm.fmt, "zstd") == 0 ||
                                           std::strcmp(tail_mm.fmt, "tar") == 0);
                    if (is_native_tail || (end_off >= BZ_HEADER_WINDOW_BYTES && std::strcmp(tail_mm.fmt, "zip") != 0)) {
                        out_hit = {
                            path,
                            L"container_tail:" + utf8_to_wide(ctype) + L"->" + utf8_to_wide(tail_mm.fmt) + L"@" + std::to_wstring(end_off),
                            end_off,
                            tail_mm.ext
                        };
                        CloseHandle(hFile);
                        return true;
                    }
                    CloseHandle(hFile);
                    std::wstring bz_fmt = probe_with_bandizip(bz_path, path);
                    if (!bz_fmt.empty()) {
                        out_hit = {
                            path,
                            L"disguised:" + utf8_to_wide(ctype) + L"->" + bz_fmt + L"@" + std::to_wstring(end_off),
                            0,
                            L""
                        };
                        return true;
                    }
                    out_hit = {
                        path,
                        L"container_slice:" + utf8_to_wide(ctype) + L"->" + utf8_to_wide(tail_mm.fmt) + L"@" + std::to_wstring(end_off),
                        end_off,
                        tail_mm.ext
                    };
                    return true;
                }

                MagicMatch weak_mm{};
                if (end_off < BZ_HEADER_WINDOW_BYTES && detect_magic_at(tail_hdr, tail_got, weak_mm, /*strict_embedded=*/false)) {
                    CloseHandle(hFile);
                    std::wstring bz_fmt = probe_with_bandizip(bz_path, path);
                    if (!bz_fmt.empty()) {
                        out_hit = {
                            path,
                            L"disguised:" + utf8_to_wide(ctype) + L"->" + bz_fmt + L"@" + std::to_wstring(end_off),
                            0,
                            L""
                        };
                        return true;
                    }
                    return false;
                }
            }
        }

        // Layer 3: Memory-mapped embedded signature & tail ZIP EOCD scan
        EmbeddedHit emb{};
        if (scan_embedded_signatures(hFile, file_size, emb)) {
            bool is_exe = iequals_ascii(ext, L".exe");
            bool might_be_zip_sfx = is_exe ? has_zip_tail_eocd() : false;
            bool valid_exe_sfx = false;
            if (is_exe && emb.offset < BZ_HEADER_WINDOW_BYTES && emb.fmt && emb.ext &&
                (std::strcmp(emb.fmt, "rar4") == 0 || std::strcmp(emb.fmt, "rar5") == 0 ||
                 std::strcmp(emb.fmt, "7z") == 0)) {
                valid_exe_sfx = is_valid_exe_sfx_overlay(hFile, file_size, emb.offset, emb.fmt);
            }
            CloseHandle(hFile);
            if (!is_exe && emb.fmt && emb.ext) {
                out_hit = {
                    path,
                    L"embedded_slice:" + utf8_to_wide(emb.fmt) + L"@" + std::to_wstring(emb.offset),
                    emb.offset,
                    emb.ext
                };
                return true;
            }
            if (valid_exe_sfx) {
                // CRC & PE-Overlay validated RAR4/RAR5 or 7z SFX inside .exe (e.g. test.part1.exe) works natively even with --no-bz!
                out_hit = {
                    path,
                    L"sfx_embedded:" + utf8_to_wide(emb.fmt) + L"@" + std::to_wstring(emb.offset),
                    emb.offset,
                    emb.ext
                };
                return true;
            }
            if (is_exe && (emb.offset < BZ_HEADER_WINDOW_BYTES || might_be_zip_sfx)) {
                std::wstring bz_fmt = probe_with_bandizip(bz_path, path);
                if (!bz_fmt.empty()) {
                    std::wstring tag = (emb.offset < BZ_HEADER_WINDOW_BYTES)
                        ? (L"embedded:" + bz_fmt + L"@" + std::to_wstring(emb.offset))
                        : (L"tail_zip:" + bz_fmt);
                    out_hit = {path, std::move(tag), 0, L""};
                    return true;
                }
            }
            return false;
        }

        if (has_zip_tail_eocd()) {
            bool office = check_office();
            if (office) {
                CloseHandle(hFile);
                if (out_skipped_office) *out_skipped_office = true;
                return false;
            }
            ZipCdInfo zinfo;
            uint64_t slice_off = 0;
            bool cd_valid = locate_zip_cd(hFile, file_size, zinfo,
                                          cached_tail_ok ? cached_tail_buf.data() : nullptr,
                                          cached_tail_ok ? cached_tail_buf.size() : 0);
            if (cd_valid && zinfo.cd_offset > zinfo.declared_cd_offset) {
                uint64_t cand_off = zinfo.cd_offset - zinfo.declared_cd_offset;
                uint8_t lfh[32]{};
                DWORD lgot = 0;
                if (cand_off + 30 < file_size && read_at(hFile, cand_off, lfh, sizeof(lfh), lgot) &&
                    lgot >= 30 && is_plausible_zip_lfh(lfh, lgot)) {
                    slice_off = cand_off;
                }
            }
            CloseHandle(hFile);
            std::wstring bz_fmt = probe_with_bandizip(bz_path, path);
            if (!bz_fmt.empty()) {
                out_hit = {path, L"tail_zip:" + bz_fmt, 0, L""};
                return true;
            }
            if (!iequals_ascii(ext, L".exe") || v_info.is_explicit_volume) {
                if (slice_off > 0) {
                    out_hit = {path, L"tail_zip_slice@" + std::to_wstring(slice_off), slice_off, L".zip"};
                    return true;
                }
                if (cd_valid) {
                    out_hit = {path, L"tail_zip:native", 0, L".zip"};
                    return true;
                }
            }
            return false;
        }
    }
    CloseHandle(hFile);
    if (header_only) return false;

    // Layer 4: Bandizip fallback probe
    bool is_archive_like = (!ext.empty() && archive_extensions().contains(ext)) ||
                           v_info.is_explicit_volume || v_info.is_obfuscated ||
                           (ext.empty() || (!media_extensions().contains(ext) &&
                                            !plain_text_extensions().contains(ext) &&
                                            !zip_container_extensions().contains(ext)));
    if (is_archive_like && !iequals_ascii(ext, L".exe")) {
        std::wstring bz_fmt = probe_with_bandizip(bz_path, path);
        if (!bz_fmt.empty()) {
            out_hit = {path, L"bz_probe:" + bz_fmt, 0, L""};
            return true;
        }
    }

    return false;
}

// ====================================================================
// Subsystem 3: Smart Two-Tier Directory Scanner
// ====================================================================
struct FileEntry {
    std::wstring path;
    std::wstring parent;
    std::wstring name;
    uint64_t size = 0;
    VolumeInfo v_info;
};

struct ScanResult {
    int logical_count = 0;
    int media_count = 0;
    bool photo_album_fast_skip = false;
    int skipped_small = 0;
    int skipped_office = 0;
    std::vector<std::wstring> gathered;
    std::vector<ArchiveHit> archives;
};

bool ends_with_extracted_suffix(std::wstring_view name) {
    // Matches *_extracted or *_extracted_<digits>
    size_t pos = name.rfind(L'_');
    if (pos != std::wstring_view::npos && is_all_ascii_digits(name.substr(pos + 1))) {
        name = name.substr(0, pos);
    }
    return iends_with_ascii(name, L"_extracted");
}

ScanResult scan_directory(
    const std::wstring& directory,
    int max_files,
    uint64_t min_archive_size,
    const std::wstring& bz_path,
    bool skip_extracted_dirs = false
) {
    ScanResult result;
    std::vector<FileEntry> all_files;

    std::deque<std::wstring> walk_q;
    walk_q.push_back(directory);
    while (!walk_q.empty()) {
        std::wstring cur_dir = std::move(walk_q.front());
        walk_q.pop_front();

        WIN32_FIND_DATAW ffd{};
        std::wstring pat = path_join(cur_dir, L"*");
        HANDLE hFind = FindFirstFileExW(to_win32_long_path(pat).c_str(), FindExInfoBasic, &ffd, FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH);
        if (hFind == INVALID_HANDLE_VALUE) continue;

        do {
            std::wstring_view name(ffd.cFileName);
            if (name == L"." || name == L"..") continue;
            if (ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                if ((ffd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) continue;
                if (iequals_ascii(name, L"__macosx")) continue;
                if (name.starts_with(L".auto_zip_stage_")) continue;
                if (skip_extracted_dirs && ends_with_extracted_suffix(name)) continue;
                walk_q.push_back(path_join(cur_dir, name));
            } else {
                if (is_junk_filename(name)) continue;
                uint64_t sz = (static_cast<uint64_t>(ffd.nFileSizeHigh) << 32) | ffd.nFileSizeLow;
                FileEntry fe;
                fe.path = path_join(cur_dir, name);
                fe.parent = cur_dir;
                fe.name = std::wstring(name);
                fe.size = sz;
                fe.v_info = classify_volume(name);
                all_files.push_back(std::move(fe));
            }
        } while (FindNextFileW(hFind, &ffd));
        FindClose(hFind);
    }

    struct VolGroup {
        std::vector<FileEntry> mains;
        std::vector<FileEntry> conts;
        uint64_t total_size = 0;
        bool is_explicit = false;
    };

    std::unordered_map<std::wstring, VolGroup> vol_map;
    std::vector<std::wstring> vol_keys;

    for (auto& fe : all_files) {
        std::wstring gkey = volume_group_key(fe.v_info);
        auto it = vol_map.find(gkey);
        if (it == vol_map.end()) {
            vol_keys.push_back(gkey);
            it = vol_map.emplace(gkey, VolGroup{}).first;
        }
        VolGroup& vg = it->second;
        vg.total_size += fe.size;
        if (fe.v_info.is_explicit_volume || fe.v_info.is_obfuscated) vg.is_explicit = true;
        if (fe.v_info.is_cont) {
            vg.conts.push_back(fe);
        } else {
            vg.mains.push_back(fe);
        }
    }

    // Pair old-style RAR SFX (<stem>.exe in one dir + <stem>.r00/.r01 in another dir)
    for (const auto& gkey : vol_keys) {
        if (!gkey.starts_with(L"rar|")) continue;
        VolGroup& vg = vol_map[gkey];
        if (!vg.mains.empty() || vg.conts.empty()) continue;
        std::wstring stem_low = to_lower_win32(vg.conts[0].v_info.stem);
        if (stem_low.empty()) continue;
        std::wstring exe_key = L"single|" + stem_low + L".exe|";
        auto eit = vol_map.find(exe_key);
        if (eit != vol_map.end() && eit->second.mains.size() == 1) {
            vg.mains.push_back(std::move(eit->second.mains[0]));
            vg.total_size += vg.mains.back().size;
            vg.is_explicit = true;
            eit->second.mains.clear();
        }
    }

    std::unordered_set<std::wstring> seen_logical;
    std::vector<std::pair<FileEntry, std::wstring>> candidates;

    for (const auto& gkey : vol_keys) {
        VolGroup& vg = vol_map[gkey];

        // Normalize .000-indexed or lowest-part splits within each directory
        if (vg.mains.size() > 1) {
            std::unordered_map<std::wstring, int> min_by_dir;
            for (const auto& m : vg.mains) {
                if (m.v_info.part_num >= 0) {
                    std::wstring dkey = to_lower_win32(m.parent);
                    auto mit = min_by_dir.find(dkey);
                    if (mit == min_by_dir.end() || m.v_info.part_num < mit->second) {
                        min_by_dir[dkey] = m.v_info.part_num;
                    }
                }
            }
            std::vector<FileEntry> kept_mains;
            for (auto& m : vg.mains) {
                std::wstring dkey = to_lower_win32(m.parent);
                auto mit = min_by_dir.find(dkey);
                if (m.v_info.part_num >= 0 && mit != min_by_dir.end() && m.v_info.part_num > mit->second) {
                    vg.conts.push_back(std::move(m));
                } else {
                    kept_mains.push_back(std::move(m));
                }
            }
            vg.mains = std::move(kept_mains);

            // Cross-directory .000/.001 or .part0/.part1 normalization when all part numbers are strictly distinct
            if (vg.mains.size() > 1) {
                std::unordered_set<int> pnums;
                bool all_distinct = true;
                int global_min = INT_MAX;
                for (const auto& m : vg.mains) {
                    if (m.v_info.part_num < 0 || !is_explicit_numbered_family(m.v_info.kind) ||
                        !pnums.insert(m.v_info.part_num).second) {
                        all_distinct = false;
                        break;
                    }
                    if (m.v_info.part_num < global_min) global_min = m.v_info.part_num;
                }
                if (all_distinct && global_min != INT_MAX) {
                    std::vector<FileEntry> kept2;
                    for (auto& m : vg.mains) {
                        if (m.v_info.part_num > global_min) {
                            vg.conts.push_back(std::move(m));
                        } else {
                            kept2.push_back(std::move(m));
                        }
                    }
                    vg.mains = std::move(kept2);
                }
            }
        }

        // Promote orphan .r00 to main if .rar doesn't exist
        if (vg.mains.empty() && !vg.conts.empty()) {
            for (size_t i = 0; i < vg.conts.size(); ++i) {
                if (iends_with_ascii(vg.conts[i].v_info.canonical_name, L".r00")) {
                    vg.mains.push_back(vg.conts[i]);
                    vg.conts.erase(vg.conts.begin() + static_cast<ptrdiff_t>(i));
                    break;
                }
            }
        }

        for (const auto& m : vg.mains) {
            std::wstring skey = to_lower_win32(m.parent) + L"|" + gkey;
            if (m.v_info.kind == VolumeKind::Single && !m.v_info.disguise_suffix.empty() && vg.conts.empty()) {
                skey.push_back(L'|');
                skey.append(to_lower_win32(m.v_info.disguise_suffix));
            }
            if (seen_logical.insert(skey).second) {
                ++result.logical_count;
                std::wstring ext = path_ext(m.name);
                if (!ext.empty() && media_extensions().contains(ext) &&
                    !m.v_info.is_explicit_volume && !m.v_info.is_obfuscated) {
                    ++result.media_count;
                }
            }
            candidates.emplace_back(m, gkey);
        }
    }

    // Read-only cross-directory split-volume pairing log (NEVER moves user files!)
    for (const auto& gkey : vol_keys) {
        VolGroup& vg = vol_map[gkey];
        if (vg.mains.size() != 1 || vg.conts.empty()) continue;
        std::wstring norm_main = to_lower_win32(vg.mains[0].parent);
        for (const auto& c : vg.conts) {
            if (to_lower_win32(c.parent) != norm_main) {
                bool is_exe_old_pair = (c.v_info.kind == VolumeKind::OldRarCont &&
                                        vg.mains[0].v_info.kind == VolumeKind::Single &&
                                        iequals_ascii(path_ext(vg.mains[0].v_info.canonical_name), L".exe"));
                if (is_volume_sibling(vg.mains[0].v_info, c.v_info) || is_exe_old_pair) {
                    result.gathered.push_back(c.path);
                }
            }
        }
    }

    bool is_media_heavy = (result.media_count >= max_files);

    struct DetectJob {
        size_t cand_idx = 0;
        bool is_known_arc_ext = false;
        bool header_only = false;
        uint64_t effective_size = 0;
    };
    struct DetectJobResult {
        bool hit_ok = false;
        ArchiveHit hit;
        bool skipped_office = false;
        bool count_skipped_small = false;
    };

    std::vector<DetectJob> jobs;
    jobs.reserve(candidates.size());

    for (size_t idx = 0; idx < candidates.size(); ++idx) {
        const auto& [fe, gkey] = candidates[idx];
        const VolGroup& vg = vol_map[gkey];
        bool is_multi_vol = vg.is_explicit || !vg.conts.empty();
        uint64_t effective_size = fe.size;
        if (is_multi_vol && vg.mains.size() == 1) {
            effective_size = vg.total_size;
        } else if (is_multi_vol) {
            std::wstring norm_p = to_lower_win32(fe.parent);
            for (const auto& c : vg.conts) {
                if (to_lower_win32(c.parent) == norm_p) effective_size += c.size;
            }
        }

        std::wstring ext = path_ext(fe.name);
        std::wstring can_ext = path_ext(fe.v_info.canonical_name);
        bool is_known_arc_ext = (!ext.empty() && archive_extensions().contains(ext)) ||
                                (!can_ext.empty() && archive_extensions().contains(can_ext)) ||
                                is_multi_vol;

        bool header_only = false;
        if (!is_known_arc_ext) {
            if (is_media_heavy && effective_size < min_archive_size) {
                if (candidates.size() <= 200) {
                    header_only = true;
                } else {
                    ++result.skipped_small;
                    continue;
                }
            } else if (!ext.empty() && plain_text_extensions().contains(ext) &&
                       effective_size < min_archive_size && fe.size < 65536ULL) {
                header_only = true;
            }
        }

        jobs.push_back({idx, is_known_arc_ext, header_only, effective_size});
    }

    if (!jobs.empty()) {
        std::vector<DetectJobResult> job_res(jobs.size());
        auto run_job = [&](size_t j) {
            const DetectJob& job = jobs[j];
            const FileEntry& fe = candidates[job.cand_idx].first;
            ArchiveHit hit;
            bool sk_off = false;
            if (detect_archive(fe.path, bz_path, fe.v_info, hit, &sk_off, job.header_only)) {
                job_res[j].hit_ok = true;
                job_res[j].hit = std::move(hit);
            } else if (sk_off) {
                job_res[j].skipped_office = true;
            } else if (job.effective_size < min_archive_size && !job.is_known_arc_ext) {
                job_res[j].count_skipped_small = true;
            }
        };

        if (jobs.size() >= 4) {
            unsigned int hw = std::thread::hardware_concurrency();
            size_t num_threads = std::min<size_t>(jobs.size(), std::clamp<size_t>(hw ? hw : 4, 2, 8));
            std::atomic<size_t> next_job{0};
            std::vector<std::thread> pool;
            pool.reserve(num_threads);
            for (size_t t = 0; t < num_threads; ++t) {
                pool.emplace_back([&]() {
                    while (!g_cancel_requested.load(std::memory_order_relaxed)) {
                        size_t j = next_job.fetch_add(1, std::memory_order_relaxed);
                        if (j >= jobs.size()) break;
                        run_job(j);
                    }
                });
            }
            for (auto& th : pool) th.join();
        } else {
            for (size_t j = 0; j < jobs.size(); ++j) {
                run_job(j);
            }
        }

        for (size_t j = 0; j < jobs.size(); ++j) {
            if (job_res[j].hit_ok) {
                result.archives.push_back(std::move(job_res[j].hit));
            } else if (job_res[j].skipped_office) {
                ++result.skipped_office;
            } else if (job_res[j].count_skipped_small) {
                ++result.skipped_small;
            }
        }
    }

    if (is_media_heavy && result.archives.empty()) {
        result.photo_album_fast_skip = true;
    }

    return result;
}

// ====================================================================
// Subsystem 4: Parallel Kernel-Event Password Prober
// ====================================================================
struct NativeEncInfo {
    bool known_encrypted = false;
    bool is_header_encrypted = false;
    std::wstring probe_entry;
};

bool is_safe_probe_zip_name(std::string_view raw_name, bool is_utf8, std::wstring& out_wname) {
    out_wname.clear();
    if (raw_name.empty() || raw_name.back() == '/' || raw_name.back() == '\\') return false;
    for (char c : raw_name) {
        unsigned char uc = static_cast<unsigned char>(c);
        if (uc < 0x20 || c == '*' || c == '?') return false;
        if (!is_utf8 && uc > 0x7E) return false;
    }
    out_wname = utf8_to_wide(raw_name, /*strict_utf8=*/true);
    return !out_wname.empty();
}

bool read_7z_uint64(const uint8_t* p, size_t len, size_t& pos, uint64_t& val) {
    if (pos >= len) return false;
    uint8_t first = p[pos++];
    uint8_t mask = 0x80U;
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) {
        if ((first & mask) == 0) {
            val = v | (static_cast<uint64_t>(first & (mask - 1U)) << (8 * i));
            return true;
        }
        if (pos >= len) return false;
        v |= static_cast<uint64_t>(p[pos++]) << (8 * i);
        mask >>= 1;
    }
    val = v;
    return true;
}

bool is_7z_header_encrypted(HANDLE hFile, uint64_t file_size, const uint8_t* hdr, size_t hdr_len, uint64_t base_offset = 0) {
    if (file_size < base_offset + 40ULL || !is_valid_7z_header(hdr, hdr_len)) return false;
    uint64_t avail = file_size - base_offset;
    uint64_t next_off = read_le64(hdr + 12);
    uint64_t next_sz = read_le64(hdr + 20);
    uint32_t next_crc = read_le32(hdr + 28);
    if (next_off > avail - 32ULL) return false;
    if (next_sz < 8ULL || next_sz > 16384ULL || next_sz > avail - (32ULL + next_off)) return false;

    std::vector<uint8_t> nh(static_cast<size_t>(next_sz));
    DWORD got = 0;
    if (!read_at(hFile, base_offset + 32ULL + next_off, nh.data(), static_cast<DWORD>(next_sz), got) || got != next_sz) {
        return false;
    }
    if (crc32_bytes(nh.data(), nh.size()) != next_crc) return false;
    if (nh[0] != 0x17U) return false;

    size_t pos = 1;
    if (pos < nh.size() && nh[pos] == 0x06U) {
        ++pos;
        uint64_t pack_pos = 0;
        uint64_t num_pack = 0;
        if (!read_7z_uint64(nh.data(), nh.size(), pos, pack_pos) ||
            !read_7z_uint64(nh.data(), nh.size(), pos, num_pack) || num_pack > 64ULL) {
            return false;
        }
        (void)pack_pos;
        while (pos < nh.size()) {
            uint8_t prop = nh[pos++];
            if (prop == 0x00U) break;
            if (prop == 0x09U) {
                for (uint64_t k = 0; k < num_pack; ++k) {
                    uint64_t sz = 0;
                    if (!read_7z_uint64(nh.data(), nh.size(), pos, sz)) return false;
                }
            } else if (prop == 0x0AU) {
                if (pos >= nh.size()) return false;
                uint8_t all_def = nh[pos++];
                uint64_t def_cnt = 0;
                if (all_def != 0) {
                    def_cnt = num_pack;
                } else {
                    size_t bits_bytes = static_cast<size_t>((num_pack + 7ULL) / 8ULL);
                    if (pos + bits_bytes > nh.size()) return false;
                    for (uint64_t k = 0; k < num_pack; ++k) {
                        if ((nh[pos + static_cast<size_t>(k >> 3)] & (0x80U >> (k & 7))) != 0) ++def_cnt;
                    }
                    pos += bits_bytes;
                }
                if (def_cnt * 4ULL > nh.size() - pos) return false;
                pos += static_cast<size_t>(def_cnt * 4ULL);
            } else {
                return false;
            }
        }
    }

    if (pos < nh.size() && nh[pos] == 0x07U) {
        ++pos;
        if (pos >= nh.size() || nh[pos++] != 0x0BU) return false;
        uint64_t num_folders = 0;
        if (!read_7z_uint64(nh.data(), nh.size(), pos, num_folders) || num_folders == 0 || num_folders > 64ULL) {
            return false;
        }
        if (pos >= nh.size() || nh[pos++] != 0x00U) return false;
        for (uint64_t f = 0; f < num_folders; ++f) {
            uint64_t num_coders = 0;
            if (!read_7z_uint64(nh.data(), nh.size(), pos, num_coders) || num_coders == 0 || num_coders > 16ULL) {
                return false;
            }
            uint64_t total_in = 0;
            uint64_t total_out = 0;
            for (uint64_t c = 0; c < num_coders; ++c) {
                if (pos >= nh.size()) return false;
                uint8_t flags = nh[pos++];
                uint8_t id_size = flags & 0x0FU;
                bool is_complex = (flags & 0x10U) != 0;
                bool has_attrs = (flags & 0x20U) != 0;
                if (id_size > nh.size() - pos) return false;
                if (id_size == 4 && std::memcmp(nh.data() + pos, "\x06\xF1\x07\x01", 4) == 0) {
                    return true;
                }
                pos += id_size;
                uint64_t cin = 1;
                uint64_t cout = 1;
                if (is_complex) {
                    if (!read_7z_uint64(nh.data(), nh.size(), pos, cin) ||
                        !read_7z_uint64(nh.data(), nh.size(), pos, cout)) {
                        return false;
                    }
                }
                if (cin > 64ULL || cout > 64ULL) return false;
                total_in += cin;
                total_out += cout;
                if (total_in > 64ULL || total_out > 64ULL) return false;
                if (has_attrs) {
                    uint64_t props_sz = 0;
                    if (!read_7z_uint64(nh.data(), nh.size(), pos, props_sz) || props_sz > nh.size() - pos) {
                        return false;
                    }
                    pos += static_cast<size_t>(props_sz);
                }
            }
            if (total_out == 0 || total_in < total_out - 1ULL) return false;
            uint64_t num_binds = total_out - 1ULL;
            for (uint64_t b = 0; b < num_binds; ++b) {
                uint64_t idx_in = 0;
                uint64_t idx_out = 0;
                if (!read_7z_uint64(nh.data(), nh.size(), pos, idx_in) ||
                    !read_7z_uint64(nh.data(), nh.size(), pos, idx_out)) {
                    return false;
                }
            }
            uint64_t num_packed = total_in - num_binds;
            if (num_packed > 1ULL) {
                for (uint64_t p = 0; p < num_packed; ++p) {
                    uint64_t pi = 0;
                    if (!read_7z_uint64(nh.data(), nh.size(), pos, pi)) return false;
                }
            }
        }
    }
    return false;
}

NativeEncInfo inspect_native_encryption(const std::wstring& archive_path, uint64_t base_offset = 0) {
    NativeEncInfo out;
    uint64_t file_size = 0;
    if (!get_file_size(archive_path, file_size) || file_size < base_offset + 16ULL) return out;

    HANDLE hFile = CreateFileW(to_win32_long_path(archive_path).c_str(), GENERIC_READ,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               nullptr, OPEN_EXISTING, FILE_FLAG_RANDOM_ACCESS, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) return out;

    uint8_t hdr[256]{};
    DWORD hdr_got = 0;
    if (read_at(hFile, base_offset, hdr, sizeof(hdr), hdr_got)) {
        bool enc = false;
        if ((is_valid_rar4_header(hdr, hdr_got, &enc) && enc) ||
            (is_valid_rar5_header(hdr, hdr_got, &enc) && enc) ||
            is_7z_header_encrypted(hFile, file_size, hdr, hdr_got, base_offset)) {
            CloseHandle(hFile);
            out.known_encrypted = true;
            out.is_header_encrypted = true;
            return out;
        }
    }

    // 3. ZIP / ZIP64 Central Directory inspection
    ZipCdInfo info;
    if (file_size >= 22 && locate_zip_cd(hFile, file_size, info)) {
        uint64_t cd_read = std::min<uint64_t>({info.cd_size, file_size - info.cd_offset, 524288ULL});
        std::vector<uint8_t> cd(static_cast<size_t>(cd_read));
        DWORD cd_got = 0;
        bool cd_ok = read_at(hFile, info.cd_offset, cd.data(), static_cast<DWORD>(cd_read), cd_got);
        CloseHandle(hFile);
        hFile = INVALID_HANDLE_VALUE;
        if (cd_ok && cd_got >= 46 && std::memcmp(cd.data(), SIG_ZIP_CD, 4) == 0) {
            int encrypted_files = 0;
            std::wstring best_name;
            uint64_t best_size = UINT64_MAX;
            bool best_top_level = false;

            size_t pos = 0;
            for (int entries = 0; entries < 8192 && pos + 46 <= cd_got; ++entries) {
                if (std::memcmp(cd.data() + pos, SIG_ZIP_CD, 4) != 0) break;
                uint16_t flags = read_le16(cd.data() + pos + 8);
                uint32_t uncomp_size32 = read_le32(cd.data() + pos + 24);
                uint16_t fn_len = read_le16(cd.data() + pos + 28);
                uint16_t ex_len = read_le16(cd.data() + pos + 30);
                uint16_t cm_len = read_le16(cd.data() + pos + 32);
                if (pos + 46 + fn_len > cd_got) break;

                uint64_t entry_size = uncomp_size32;
                bool size_valid = (uncomp_size32 != 0xFFFFFFFFU);
                if (!size_valid && pos + 46 + fn_len + ex_len <= cd_got) {
                    const uint8_t* ef = cd.data() + pos + 46 + fn_len;
                    size_t ep = 0;
                    while (ep + 4 <= ex_len) {
                        uint16_t eid = read_le16(ef + ep);
                        uint16_t esz = read_le16(ef + ep + 2);
                        if (ep + 4 + esz > ex_len) break;
                        if (eid == 0x0001U && esz >= 8) {
                            entry_size = read_le64(ef + ep + 4);
                            size_valid = true;
                            break;
                        }
                        ep += 4 + esz;
                    }
                }

                if ((flags & 0x0001U) != 0 && fn_len > 0) {
                    std::string_view raw_name(reinterpret_cast<const char*>(cd.data() + pos + 46), fn_len);
                    if (raw_name.back() != '/' && raw_name.back() != '\\') {
                        ++encrypted_files;
                        if (size_valid && entry_size > 0 && entry_size <= PROBE_ENTRY_MAX_BYTES) {
                            std::wstring wname;
                            if (is_safe_probe_zip_name(raw_name, (flags & 0x0800U) != 0, wname)) {
                                bool top_level = (raw_name.find('/') == std::string_view::npos &&
                                                  raw_name.find('\\') == std::string_view::npos);
                                if (entry_size < best_size || (entry_size == best_size && top_level && !best_top_level)) {
                                    best_size = entry_size;
                                    best_top_level = top_level;
                                    best_name = std::move(wname);
                                }
                            }
                        }
                    }
                }
                pos += 46ULL + fn_len + ex_len + cm_len;
            }
            if (encrypted_files > 0) {
                out.known_encrypted = true;
                out.probe_entry = std::move(best_name);
            }
        }
    }

    if (hFile != INVALID_HANDLE_VALUE) CloseHandle(hFile);
    return out;
}

std::wstring find_smallest_encrypted_zip_entry_native(const std::wstring& archive_path) {
    return inspect_native_encryption(archive_path).probe_entry;
}

std::wstring find_small_encrypted_probe_entry(
    const std::wstring& bz_path, const std::wstring& archive_path, const std::wstring& first_enc_entry
) {
    if (std::wstring native_entry = find_smallest_encrypted_zip_entry_native(archive_path); !native_entry.empty()) {
        return native_entry;
    }

    BzResult res = run_bz(bz_path, {L"l", L"-y", L"-", archive_path}, 20000);
    if (!res.success()) return {};

    bool is_zip = icontains_ascii(wide_to_utf8(res.output), "archive format: zip");

    struct Entry {
        std::wstring name;
        uint64_t size;
    };
    std::vector<Entry> small_entries;

    size_t start = 0;
    while (start < res.output.size()) {
        size_t nl = res.output.find(L'\n', start);
        std::wstring_view line = (nl == std::wstring::npos)
            ? std::wstring_view(res.output).substr(start)
            : std::wstring_view(res.output).substr(start, nl - start);
        if (!line.empty() && line.back() == L'\r') line.remove_suffix(1);
        start = (nl == std::wstring::npos) ? res.output.size() : nl + 1;

        // Format: YYYY-MM-DD HH:MM:SS Attr Size CompSize Name...
        if (line.size() < 26 || line[4] != L'-' || line[7] != L'-' || line[10] != L' ' || line[13] != L':' || line[16] != L':') {
            continue;
        }
        size_t pos = 19;
        while (pos < line.size() && line[pos] == L' ') ++pos;
        size_t attr_start = pos;
        while (pos < line.size() && line[pos] != L' ') ++pos;
        std::wstring_view attr = line.substr(attr_start, pos - attr_start);
        if (attr.find(L'D') != std::wstring_view::npos || attr.find(L'd') != std::wstring_view::npos) continue;

        while (pos < line.size() && line[pos] == L' ') ++pos;
        size_t sz_start = pos;
        while (pos < line.size() && line[pos] != L' ') ++pos;
        std::wstring_view sz_sv = line.substr(sz_start, pos - sz_start);
        if (!is_all_ascii_digits(sz_sv)) continue;
        uint64_t size = 0;
        for (wchar_t c : sz_sv) size = size * 10 + (c - L'0');
        if (size == 0 || size > PROBE_ENTRY_MAX_BYTES) continue;

        while (pos < line.size() && line[pos] == L' ') ++pos;
        while (pos < line.size() && line[pos] != L' ') ++pos;  // skip CompSize
        while (pos < line.size() && line[pos] == L' ') ++pos;
        if (pos >= line.size()) continue;
        std::wstring name(line.substr(pos));
        while (!name.empty() && (name.back() == L' ' || name.back() == L'\t')) name.pop_back();
        if (!name.empty() && name.find(L'*') == std::wstring::npos && name.find(L'?') == std::wstring::npos) {
            small_entries.push_back({std::move(name), size});
        }
    }

    if (small_entries.empty()) return {};

    if (!first_enc_entry.empty()) {
        for (const auto& e : small_entries) {
            if (iequals_ascii(e.name, first_enc_entry)) return e.name;
        }
    }

    if (is_zip) {
        std::sort(small_entries.begin(), small_entries.end(), [](const Entry& a, const Entry& b) {
            return a.size < b.size;
        });
        std::wstring probe_dir = make_temp_dir(get_temp_root(), L"auto_zip_probe_");
        if (!probe_dir.empty()) {
            size_t lim = std::min<size_t>(3, small_entries.size());
            for (size_t i = 0; i < lim; ++i) {
                BzResult pr = run_bz(bz_path, {L"e", L"-y", L"-o:" + probe_dir, L"-", archive_path, small_entries[i].name}, 10000);
                if (!pr.success() && pr.needs_pwd()) {
                    remove_dir_recursive_retry(probe_dir);
                    return small_entries[i].name;
                }
            }
            remove_dir_recursive_retry(probe_dir);
        }
    }

    return {};
}

std::wstring find_password_parallel(
    const std::wstring& bz_path,
    const std::wstring& archive_path,
    const std::vector<std::wstring>& candidates,
    bool is_header_encrypted,
    const std::wstring& probe_entry,
    int max_workers
) {
    if (candidates.empty() || (!is_header_encrypted && probe_entry.empty())) return {};

    SYSTEM_INFO sys_info{};
    GetSystemInfo(&sys_info);
    int hw_cores = std::max<int>(1, static_cast<int>(sys_info.dwNumberOfProcessors));
    int max_allowed = std::min<int>(hw_cores, static_cast<int>(MAXIMUM_WAIT_OBJECTS));
    int workers = std::clamp(max_workers, 1, std::max<int>(1, max_allowed));

    std::wstring probe_root;
    std::vector<int> free_slots;
    if (!is_header_encrypted) {
        probe_root = make_temp_dir(get_temp_root(), L"auto_zip_par_");
        if (probe_root.empty()) return {};
        free_slots.reserve(static_cast<size_t>(workers));
        for (int s = workers - 1; s >= 0; --s) {
            free_slots.push_back(s);
        }
    }

    struct Worker {
        HANDLE hProcess = nullptr;
        HANDLE hThread = nullptr;
        std::wstring pwd;
        std::chrono::steady_clock::time_point started;
        int slot = -1;
    };
    std::vector<Worker> running;
    running.reserve(static_cast<size_t>(workers));

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    HANDLE hNul = CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, nullptr);
    bool inherit_nul = (hNul != INVALID_HANDLE_VALUE);

    size_t idx = 0;
    std::wstring found;

    while (!g_cancel_requested.load(std::memory_order_relaxed) && found.empty() && (idx < candidates.size() || !running.empty())) {
        while (!g_cancel_requested.load(std::memory_order_relaxed) && found.empty() &&
               idx < candidates.size() && static_cast<int>(running.size()) < workers) {
            const std::wstring& pw = candidates[idx];
            int slot = -1;
            std::vector<std::wstring> args;
            if (is_header_encrypted) {
                args = {L"l", L"-y", L"-p:" + pw, L"-", archive_path};
            } else {
                if (free_slots.empty()) break;
                slot = free_slots.back();
                free_slots.pop_back();
                std::wstring wdir = path_join(probe_root, L"slot_" + std::to_wstring(slot));
                args = {L"e", L"-y", L"-o:" + wdir, L"-p:" + pw, L"-", archive_path, probe_entry};
            }
            ++idx;

            STARTUPINFOW si{};
            si.cb = sizeof(si);
            si.dwFlags = STARTF_USESHOWWINDOW;
            si.wShowWindow = SW_HIDE;
            if (inherit_nul) {
                si.dwFlags |= STARTF_USESTDHANDLES;
                si.hStdInput = hNul;
                si.hStdOutput = hNul;
                si.hStdError = hNul;
            }

            PROCESS_INFORMATION pi{};
            std::wstring cmd = build_cmd_line(bz_path, args);
            if (spawn_bz_process(cmd, si, inherit_nul ? TRUE : FALSE, pi) && pi.hProcess && pi.hThread) {
                running.push_back({pi.hProcess, pi.hThread, pw, std::chrono::steady_clock::now(), slot});
            } else {
                if (pi.hThread) CloseHandle(pi.hThread);
                if (pi.hProcess) CloseHandle(pi.hProcess);
                if (slot >= 0) free_slots.push_back(slot);
            }
        }

        if (running.empty()) break;

        HANDLE wait_handles[MAXIMUM_WAIT_OBJECTS]{};
        DWORD count = static_cast<DWORD>(running.size());
        for (DWORD i = 0; i < count; ++i) wait_handles[i] = running[i].hProcess;

        // Pure kernel WaitForMultipleObjects (zero polling sleep!)
        WaitForMultipleObjects(count, wait_handles, FALSE, 500);

        auto now = std::chrono::steady_clock::now();
        for (size_t i = running.size(); i > 0; --i) {
            Worker& w = running[i - 1];
            bool finished = false;
            if (WaitForSingleObject(w.hProcess, 0) == WAIT_OBJECT_0) {
                DWORD rc = 1;
                GetExitCodeProcess(w.hProcess, &rc);
                if (rc == 0 && found.empty()) {
                    found = w.pwd;
                }
                finished = true;
            } else if (std::chrono::duration_cast<std::chrono::seconds>(now - w.started).count() > 15) {
                TerminateProcess(w.hProcess, 1);
                WaitForSingleObject(w.hProcess, 500);
                finished = true;
            }
            if (finished) {
                CloseHandle(w.hThread);
                CloseHandle(w.hProcess);
                if (w.slot >= 0) {
                    remove_dir_recursive_retry(path_join(probe_root, L"slot_" + std::to_wstring(w.slot)));
                    free_slots.push_back(w.slot);
                }
                running.erase(running.begin() + static_cast<ptrdiff_t>(i - 1));
            }
        }
    }

    for (auto& w : running) {
        TerminateProcess(w.hProcess, 1);
        WaitForSingleObject(w.hProcess, 500);
        CloseHandle(w.hThread);
        CloseHandle(w.hProcess);
    }
    if (hNul != INVALID_HANDLE_VALUE) CloseHandle(hNul);
    if (!probe_root.empty()) remove_dir_recursive_retry(probe_root);

    return found;
}

// ====================================================================
// Subsystem 5: Password Store & Filename Hints
// ====================================================================
std::wstring decode_text_bytes_auto(std::string_view raw) {
    if (raw.size() >= 3 && static_cast<uint8_t>(raw[0]) == 0xEF &&
        static_cast<uint8_t>(raw[1]) == 0xBB && static_cast<uint8_t>(raw[2]) == 0xBF) {
        return utf8_to_wide(raw.substr(3));
    }
    if (raw.size() >= 2 && static_cast<uint8_t>(raw[0]) == 0xFF && static_cast<uint8_t>(raw[1]) == 0xFE) {
        size_t wlen = (raw.size() - 2) / 2;
        std::wstring out(wlen, L'\0');
        if (wlen > 0) std::memcpy(out.data(), raw.data() + 2, wlen * 2);
        return out;
    }
    if (raw.size() >= 2 && static_cast<uint8_t>(raw[0]) == 0xFE && static_cast<uint8_t>(raw[1]) == 0xFF) {
        size_t wlen = (raw.size() - 2) / 2;
        std::wstring out(wlen, L'\0');
        for (size_t i = 0; i < wlen; ++i) {
            uint8_t hi = static_cast<uint8_t>(raw[2 + i * 2]);
            uint8_t lo = static_cast<uint8_t>(raw[2 + i * 2 + 1]);
            out[i] = static_cast<wchar_t>((static_cast<uint16_t>(hi) << 8) | lo);
        }
        return out;
    }
    return bytes_to_wide_auto(raw);
}

class PasswordStore {
public:
    explicit PasswordStore(std::wstring pwd_file) : pwd_file_(std::move(pwd_file)) {}

    const std::wstring& path() const { return pwd_file_; }
    bool exists() const { return file_exists(pwd_file_); }

    std::vector<std::wstring> get_candidates(const std::wstring& exclude = L"") {
        WIN32_FILE_ATTRIBUTE_DATA fad{};
        if (!GetFileAttributesExW(to_win32_long_path(pwd_file_).c_str(), GetFileExInfoStandard, &fad) ||
            (fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            raw_lines_.clear();
            cache_.clear();
            loaded_ = false;
            return {};
        }
        uint64_t fsize = (static_cast<uint64_t>(fad.nFileSizeHigh) << 32) | fad.nFileSizeLow;
        if (!loaded_ || CompareFileTime(&fad.ftLastWriteTime, &mtime_) != 0 || fsize != file_size_) {
            load(fad.ftLastWriteTime, fsize);
        }
        std::vector<std::wstring> out;
        out.reserve(cache_.size());
        for (const auto& p : cache_) {
            if (p != exclude) out.push_back(p);
        }
        return out;
    }

    void remember(const std::wstring& matched_pwd) {
        if (matched_pwd.empty()) return;
        // Refresh cache if file changed on disk; persist ONLY user raw lines (not synthesized trim variants)
        (void)get_candidates();
        if (!raw_lines_.empty() && raw_lines_[0] == matched_pwd) return;

        std::vector<std::wstring> updated_raw;
        updated_raw.reserve(raw_lines_.size() + 1);
        updated_raw.push_back(matched_pwd);
        for (const auto& line : raw_lines_) {
            if (line != matched_pwd) updated_raw.push_back(line);
        }

        std::string u8;
        for (const auto& line : updated_raw) {
            u8.append(wide_to_utf8(line));
            u8.push_back('\n');
        }

        std::wstring pwd_parent = path_parent(pwd_file_);
        if (!pwd_parent.empty()) ensure_dir_recursive(pwd_parent);
        std::wstring tmp_path = pwd_file_ + L"." + random_hex_8() + L".tmp";
        std::wstring lp_tmp = to_win32_long_path(tmp_path);
        std::wstring lp_dst = to_win32_long_path(pwd_file_);
        HANDLE hFile = CreateFileW(lp_tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hFile != INVALID_HANDLE_VALUE) {
            DWORD written = 0;
            bool write_ok = u8.empty() || (WriteFile(hFile, u8.data(), static_cast<DWORD>(u8.size()), &written, nullptr) && written == u8.size());
            if (write_ok) FlushFileBuffers(hFile);
            CloseHandle(hFile);
            if (write_ok && MoveFileExW(lp_tmp.c_str(), lp_dst.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
                WIN32_FILE_ATTRIBUTE_DATA fad{};
                if (GetFileAttributesExW(lp_dst.c_str(), GetFileExInfoStandard, &fad)) {
                    mtime_ = fad.ftLastWriteTime;
                    file_size_ = (static_cast<uint64_t>(fad.nFileSizeHigh) << 32) | fad.nFileSizeLow;
                } else {
                    file_size_ = u8.size();
                }
                raw_lines_ = std::move(updated_raw);
                rebuild_candidates_from_raw();
                loaded_ = true;
            } else {
                DeleteFileW(lp_tmp.c_str());
            }
        }
    }

private:
    void rebuild_candidates_from_raw() {
        cache_.clear();
        std::unordered_set<std::wstring> seen;
        auto is_trim = [](wchar_t ch) {
            return ch == L' ' || ch == L'\t' || ch == 0xFEFF || ch == 0x200B;
        };
        for (const auto& exact : raw_lines_) {
            if (seen.insert(exact).second) cache_.push_back(exact);
            std::wstring_view clean(exact);
            while (!clean.empty() && is_trim(clean.front())) clean.remove_prefix(1);
            while (!clean.empty() && is_trim(clean.back())) clean.remove_suffix(1);
            if (!clean.empty()) {
                std::wstring cs(clean);
                if (seen.insert(cs).second) cache_.push_back(cs);
            }
        }
    }

    void load(FILETIME ft, uint64_t fsize) {
        HANDLE hFile = CreateFileW(to_win32_long_path(pwd_file_).c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                   nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hFile == INVALID_HANDLE_VALUE) return;  // Keep loaded_ unchanged so next call can retry
        LARGE_INTEGER fsz{};
        std::string raw;
        bool read_ok = false;
        if (GetFileSizeEx(hFile, &fsz)) {
            if (fsz.QuadPart == 0) {
                read_ok = true;
            } else if (fsz.QuadPart > 0 && fsz.QuadPart < 32 * 1024 * 1024) {
                raw.resize(static_cast<size_t>(fsz.QuadPart));
                DWORD got = 0;
                if (ReadFile(hFile, raw.data(), static_cast<DWORD>(raw.size()), &got, nullptr)) {
                    raw.resize(got);
                    read_ok = true;
                }
            }
        }
        CloseHandle(hFile);
        if (!read_ok) return;

        raw_lines_.clear();
        cache_.clear();
        loaded_ = true;
        mtime_ = ft;
        file_size_ = fsize;
        if (raw.empty()) return;

        std::wstring text = decode_text_bytes_auto(raw);

        std::unordered_set<std::wstring> seen_raw;
        size_t pos = 0;
        while (pos < text.size()) {
            size_t nl = text.find(L'\n', pos);
            std::wstring_view line = (nl == std::wstring::npos)
                ? std::wstring_view(text).substr(pos)
                : std::wstring_view(text).substr(pos, nl - pos);
            if (!line.empty() && line.back() == L'\r') line.remove_suffix(1);
            pos = (nl == std::wstring::npos) ? text.size() : nl + 1;
            if (line.empty()) continue;

            std::wstring exact(line);
            if (seen_raw.insert(exact).second) raw_lines_.push_back(std::move(exact));
        }
        rebuild_candidates_from_raw();
    }

    std::wstring pwd_file_;
    std::vector<std::wstring> raw_lines_;
    std::vector<std::wstring> cache_;
    FILETIME mtime_{};
    uint64_t file_size_ = 0;
    bool loaded_ = false;
};

std::wstring get_archive_base_name(std::wstring_view filename) {
    VolumeInfo v_info = classify_volume(filename);
    std::wstring base_name = path_stem(v_info.canonical_name);

    // Strip .part01 / .part1
    size_t dot = base_name.find_last_of(L'.');
    if (dot != std::wstring::npos && istarts_with_ascii(std::wstring_view(base_name).substr(dot + 1), L"part") &&
        is_all_ascii_digits(std::wstring_view(base_name).substr(dot + 5))) {
        base_name.resize(dot);
    }

    // Strip archive ext before .001 (e.g. pack.7z from pack.7z.001)
    size_t cdot = v_info.canonical_name.find_last_of(L'.');
    if (cdot != std::wstring::npos) {
        std::wstring_view cext = std::wstring_view(v_info.canonical_name).substr(cdot + 1);
        if (cext.size() >= 2 && cext.size() <= 4 && is_all_ascii_digits(cext) && ends_with_dot_num_ext_stem(base_name)) {
            size_t ad = base_name.find_last_of(L'.');
            if (ad != std::wstring::npos) base_name.resize(ad);
        }
    }

    // Strip inner .tar for compound extensions (.tar.gz, .tar.bz2, .tar.xz, .tar.zst, .tar.lz4)
    static constexpr const wchar_t* double_tar_exts[] = {
        L".tar.gz", L".tar.bz2", L".tar.xz", L".tar.zst", L".tar.lz4"
    };
    for (const wchar_t* de : double_tar_exts) {
        if (iends_with_ascii(v_info.canonical_name, de) && iends_with_ascii(base_name, L".tar") && base_name.size() > 4) {
            base_name.resize(base_name.size() - 4);
            break;
        }
    }

    return base_name;
}

bool is_hint_stop_char(wchar_t ch) {
    if (ch == 0x3000 || std::iswspace(ch)) return true;
    switch (ch) {
        case L'[': case L']': case L'(': case L')':
        case L'（': case L'）': case L'【': case L'】':
        case L'《': case L'》': case L',': case L'，':
        case L';': case L'；':
        case L'。': case L'、': case L'！': case L'？':
        case L'」': case L'』': case L'”': case L'’':
            return true;
        default:
            return false;
    }
}

void scan_text_for_hints(std::wstring_view text, std::vector<std::wstring>& hints, std::unordered_set<std::wstring>& seen) {
    static constexpr const wchar_t* cjk_labels[] = {
        L"解壓密碼", L"解压密码", L"壓縮密碼", L"压缩密码", L"文件密碼", L"文件密码",
        L"解壓碼", L"解压码", L"提取碼", L"提取码", L"訪問碼", L"访问码",
        L"密碼", L"密码", L"暗號", L"暗号", L"口令"
    };
    static constexpr const wchar_t* cjk_explicit_labels[] = {
        L"解壓", L"解压", L"密"
    };
    static constexpr const wchar_t* eng_labels[] = {
        L"password", L"passwd", L"pwd", L"pass", L"pw"
    };

    auto is_sep = [](wchar_t ch) {
        return ch == L':' || ch == L'：' || ch == L'=' || ch == L'_' || ch == L'-' ||
               ch == L' ' || ch == 0x3000 || ch == L'→' || ch == L'⇒' ||
               ch == L'為' || ch == L'为' || ch == L'是';
    };
    auto is_close_bracket = [](wchar_t ch) {
        return ch == L']' || ch == L')' || ch == L'】' || ch == L'）' || ch == L'》';
    };
    auto is_alnum_ascii = [](wchar_t ch) {
        return (ch >= L'0' && ch <= L'9') || (ch >= L'A' && ch <= L'Z') || (ch >= L'a' && ch <= L'z');
    };

    auto advance_separators = [&](size_t j) -> size_t {
        if (j < text.size() && is_close_bracket(text[j])) ++j;
        bool saw_punct = false;
        bool consumed_copula = false;
        while (j < text.size()) {
            wchar_t ch = text[j];
            if (ch == L' ' || ch == L'\t' || ch == 0x3000) {
                ++j;
                continue;
            }
            if (!saw_punct && !consumed_copula && (ch == L'為' || ch == L'为' || ch == L'是')) {
                consumed_copula = true;
                ++j;
                continue;
            }
            if (ch == L':' || ch == L'：' || ch == L'=' || ch == L'→' || ch == L'⇒' || ch == L'>') {
                saw_punct = true;
                ++j;
                continue;
            }
            if (ch == L'_') {
                if (!saw_punct) {
                    saw_punct = true;
                    ++j;
                    continue;
                }
                break;
            }
            if (ch == L'-') {
                if (!saw_punct || (j + 1 < text.size() && text[j + 1] == L'>')) {
                    ++j;
                    continue;
                }
                break;
            }
            break;
        }
        return j;
    };

    auto extract_val_at = [&](size_t idx) {
        if (hints.size() >= 16) return;
        while (idx < text.size() && (text[idx] == L' ' || text[idx] == L'\t' || text[idx] == 0x3000)) ++idx;
        if (idx >= text.size()) return;

        wchar_t open_q = text[idx];
        wchar_t close_q = L'\0';
        if (open_q == L'"' || open_q == L'\'' || open_q == L'`') close_q = open_q;
        else if (open_q == L'「') close_q = L'」';
        else if (open_q == L'『') close_q = L'』';
        else if (open_q == L'“') close_q = L'”';
        else if (open_q == L'‘') close_q = L'’';

        std::wstring val;
        if (close_q != L'\0') {
            size_t qstart = idx + 1;
            size_t qend = qstart;
            while (qend < text.size() && text[qend] != close_q && text[qend] != L'\r' && text[qend] != L'\n') {
                ++qend;
            }
            if (qend < text.size() && text[qend] == close_q && qend > qstart) {
                val.assign(text.substr(qstart, qend - qstart));
            }
        }
        if (val.empty()) {
            size_t end = idx;
            while (end < text.size() && !is_hint_stop_char(text[end])) ++end;
            if (end > idx) {
                val.assign(text.substr(idx, end - idx));
                if (val.size() >= 3 && ((val.front() == L'"' && val.back() == L'"') ||
                                        (val.front() == L'\'' && val.back() == L'\'') ||
                                        (val.front() == L'`' && val.back() == L'`'))) {
                    val = val.substr(1, val.size() - 2);
                }
            }
        }
        if (val.size() == 1) {
            wchar_t c = val[0];
            if (c == L':' || c == L'=' || c == L'-' || c == L'_' || c == L'>' || c == L'：') return;
        }
        if (!val.empty() && seen.insert(val).second) {
            hints.push_back(std::move(val));
        }
    };

    for (size_t i = 0; i < text.size() && hints.size() < 16; ++i) {
        bool matched = false;
        for (const wchar_t* lbl : cjk_labels) {
            size_t len = wcslen(lbl);
            if (i + len < text.size() && text.compare(i, len, lbl) == 0) {
                extract_val_at(advance_separators(i + len));
                i += len - 1;
                matched = true;
                break;
            }
        }
        if (matched) continue;

        for (const wchar_t* lbl : cjk_explicit_labels) {
            size_t len = wcslen(lbl);
            if (i + len + 1 < text.size() && text.compare(i, len, lbl) == 0 &&
                (text[i + len] == L':' || text[i + len] == L'：' || text[i + len] == L'=')) {
                extract_val_at(advance_separators(i + len + 1));
                i += len;
                matched = true;
                break;
            }
        }
        if (matched) continue;

        for (const wchar_t* lbl : eng_labels) {
            size_t len = wcslen(lbl);
            if (i + len + 1 < text.size() && (i == 0 || !is_alnum_ascii(text[i - 1])) &&
                iequals_ascii(text.substr(i, len), lbl) && (is_sep(text[i + len]) || is_close_bracket(text[i + len]))) {
                extract_val_at(advance_separators(i + len));
                i += len;
                break;
            }
        }
    }
}

void extract_archive_comment_hints(
    const std::wstring& archive_path, std::vector<std::wstring>& hints, std::unordered_set<std::wstring>& seen
) {
    if (archive_path.empty() || hints.size() >= 16) return;
    uint64_t file_size = 0;
    if (!get_file_size(archive_path, file_size) || file_size < 22) return;

    HANDLE hFile = CreateFileW(to_win32_long_path(archive_path).c_str(), GENERIC_READ,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               nullptr, OPEN_EXISTING, FILE_FLAG_RANDOM_ACCESS, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) return;

    ZipCdInfo info;
    if (locate_zip_cd(hFile, file_size, info) && !info.comment_raw.empty()) {
        std::wstring comment = decode_text_bytes_auto(info.comment_raw);
        scan_text_for_hints(comment, hints, seen);
    }

    if (hints.size() < 16) {
        uint8_t sig[8]{};
        DWORD sgot = 0;
        if (read_at(hFile, 0, sig, sizeof(sig), sgot) && sgot >= 7) {
            if (sgot >= 8 && std::memcmp(sig, SIG_RAR5, 8) == 0) {
                FileSliceReader reader(hFile, file_size, std::min<uint64_t>(file_size, 4ULL * 1024 * 1024));
                uint64_t pos = 8;
                auto rv = [](const uint8_t* p, size_t n, size_t& idx, uint64_t& val) -> bool {
                    size_t w = 0;
                    if (!read_rar5_vint(p + idx, n - idx, val, w)) return false;
                    idx += w;
                    return true;
                };
                for (int blk = 0; blk < 4096 && pos + 7 <= file_size && hints.size() < 16; ++blk) {
                    uint8_t peek[16]{};
                    size_t pgot = 0;
                    if (!reader.read_some(pos, peek, sizeof(peek), pgot) || pgot < 6) break;
                    uint64_t hdr_size = 0;
                    size_t sz_w = 0;
                    if (!read_rar5_vint(peek + 4, pgot - 4, hdr_size, sz_w) || hdr_size < 2 || hdr_size > 65536ULL) break;
                    uint64_t body_off = pos + 4ULL + sz_w;
                    if (body_off > file_size || hdr_size > file_size - body_off) break;
                    uint64_t body_end = body_off + hdr_size;

                    std::vector<uint8_t> hbuf(static_cast<size_t>(hdr_size));
                    if (!reader.read_exact(body_off, hbuf.data(), hbuf.size())) break;

                    size_t hp = 0;
                    uint64_t hdr_type = 0, hdr_flags = 0, extra_sz = 0, data_sz = 0;
                    if (!rv(hbuf.data(), hbuf.size(), hp, hdr_type)) break;
                    if (!rv(hbuf.data(), hbuf.size(), hp, hdr_flags)) break;
                    if ((hdr_flags & 0x0001ULL) != 0 && !rv(hbuf.data(), hbuf.size(), hp, extra_sz)) break;
                    if ((hdr_flags & 0x0002ULL) != 0 && !rv(hbuf.data(), hbuf.size(), hp, data_sz)) break;
                    (void)extra_sz;
                    if (data_sz > file_size - body_end) break;
                    if (hdr_type == 4 || hdr_type == 5) break;

                    if (hdr_type == 3 && data_sz > 0 && data_sz <= 65536ULL) {
                        uint64_t fflags = 0, unp_sz = 0, attrs = 0, comp_info = 0, host_os = 0, name_len = 0;
                        bool f_ok = rv(hbuf.data(), hbuf.size(), hp, fflags) &&
                                    rv(hbuf.data(), hbuf.size(), hp, unp_sz) &&
                                    rv(hbuf.data(), hbuf.size(), hp, attrs);
                        (void)unp_sz;
                        (void)attrs;
                        if (f_ok && (fflags & 0x0002ULL) != 0) {
                            if (hp + 4 <= hbuf.size()) hp += 4;
                            else f_ok = false;
                        }
                        if (f_ok && (fflags & 0x0004ULL) != 0) {
                            if (hp + 4 <= hbuf.size()) hp += 4;
                            else f_ok = false;
                        }
                        if (f_ok && rv(hbuf.data(), hbuf.size(), hp, comp_info) &&
                            rv(hbuf.data(), hbuf.size(), hp, host_os) &&
                            rv(hbuf.data(), hbuf.size(), hp, name_len) &&
                            name_len <= hbuf.size() - hp) {
                            (void)host_os;
                            uint64_t method = (comp_info >> 7) & 0x07ULL;
                            if (name_len == 3 && method == 0 && std::memcmp(hbuf.data() + hp, "CMT", 3) == 0) {
                                std::string raw(static_cast<size_t>(data_sz), '\0');
                                if (reader.read_exact(body_end, reinterpret_cast<uint8_t*>(raw.data()), raw.size())) {
                                    std::wstring comment = decode_text_bytes_auto(raw);
                                    scan_text_for_hints(comment, hints, seen);
                                }
                                break;
                            }
                        }
                    }
                    pos = body_end + data_sz;
                }
            } else if (std::memcmp(sig, SIG_RAR4, 7) == 0) {
                FileSliceReader reader(hFile, file_size, std::min<uint64_t>(file_size, 4ULL * 1024 * 1024));
                uint64_t pos = 7;
                for (int blk = 0; blk < 4096 && pos + 7 <= file_size && hints.size() < 16; ++blk) {
                    uint8_t rblk[48]{};
                    size_t rgot = 0;
                    if (!reader.read_some(pos, rblk, sizeof(rblk), rgot) || rgot < 7) break;
                    uint8_t htype = rblk[2];
                    uint16_t hflags = read_le16(rblk + 3);
                    uint16_t hsz = read_le16(rblk + 5);
                    if (hsz < 7 || hsz > file_size - pos) break;

                    uint64_t add_sz = 0;
                    if ((hflags & 0x8000U) != 0 || htype == 0x74U || htype == 0x7AU) {
                        if (rgot < 11) break;
                        add_sz = read_le32(rblk + 7);
                        if ((htype == 0x74U || htype == 0x7AU) && (hflags & 0x0100U) != 0 && rgot >= 36) {
                            add_sz |= (static_cast<uint64_t>(read_le32(rblk + 32)) << 32);
                        }
                    }
                    if (add_sz > file_size - (pos + hsz)) break;

                    if (htype == 0x73U && (hflags & 0x0080U) != 0) break;
                    if (htype == 0x7BU) break;

                    if (htype == 0x75U && hsz > 13 && rgot >= 13 && rblk[12] == 0x30U && (hsz - 13) <= 65536U) {
                        std::string raw(static_cast<size_t>(hsz - 13), '\0');
                        if (reader.read_exact(pos + 13ULL, reinterpret_cast<uint8_t*>(raw.data()), raw.size())) {
                            std::wstring comment = decode_text_bytes_auto(raw);
                            scan_text_for_hints(comment, hints, seen);
                        }
                        break;
                    }

                    if (htype == 0x7AU && rgot >= 35 && rblk[25] == 0x30U) {
                        uint16_t nlen = read_le16(rblk + 26);
                        size_t name_off = ((hflags & 0x0100U) != 0) ? 40 : 32;
                        if (nlen == 3 && hsz >= name_off + 3 && rgot >= name_off + 3 &&
                            std::memcmp(rblk + name_off, "CMT", 3) == 0 && add_sz > 0 && add_sz <= 65536ULL) {
                            std::string raw(static_cast<size_t>(add_sz), '\0');
                            if (reader.read_exact(pos + hsz, reinterpret_cast<uint8_t*>(raw.data()), raw.size())) {
                                std::wstring comment = decode_text_bytes_auto(raw);
                                scan_text_for_hints(comment, hints, seen);
                            }
                            break;
                        }
                    }

                    pos += static_cast<uint64_t>(hsz) + add_sz;
                }
            }
        }
    }

    CloseHandle(hFile);
}

std::vector<std::wstring> extract_password_hints(const std::wstring& file_path, const std::wstring& eff_path = L"") {
    std::vector<std::wstring> hints;
    std::unordered_set<std::wstring> seen;
    std::wstring base_name = get_archive_base_name(path_filename(file_path));
    scan_text_for_hints(base_name, hints, seen);

    std::wstring parent_dir = path_parent(file_path);
    scan_text_for_hints(path_filename(parent_dir), hints, seen);
    extract_archive_comment_hints(!eff_path.empty() ? eff_path : file_path, hints, seen);
    if (!eff_path.empty() && to_lower_win32(eff_path) != to_lower_win32(file_path)) {
        extract_archive_comment_hints(file_path, hints, seen);
    }
    if (parent_dir.empty() || hints.size() >= 16) return hints;

    // Scan up to 5 small sidecar .txt/.nfo/.md files in the same folder
    WIN32_FIND_DATAW ffd{};
    std::wstring pat = path_join(parent_dir, L"*");
    HANDLE hFind = FindFirstFileExW(to_win32_long_path(pat).c_str(), FindExInfoBasic, &ffd, FindExSearchNameMatch, nullptr, 0);
    if (hFind == INVALID_HANDLE_VALUE) return hints;

    int scanned_txt = 0;
    do {
        if (ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        std::wstring_view fname(ffd.cFileName);
        if (is_junk_filename(fname) || iequals_ascii(fname, L"passwords.txt")) continue;
        std::wstring ext = path_ext(fname);
        if (ext != L".txt" && ext != L".nfo" && ext != L".md") continue;

        uint64_t fsz = (static_cast<uint64_t>(ffd.nFileSizeHigh) << 32) | ffd.nFileSizeLow;
        if (fsz == 0 || fsz > 16384ULL) continue;

        std::wstring stem = path_stem(fname);
        std::wstring low_stem = to_lower_win32(stem);
        bool matches_base = (!base_name.empty() && istarts_with_ascii(stem, base_name));
        bool matches_kw = (stem.find(L"密碼") != std::wstring::npos || stem.find(L"密码") != std::wstring::npos ||
                           stem.find(L"解壓") != std::wstring::npos || stem.find(L"解压") != std::wstring::npos ||
                           stem.find(L"說明") != std::wstring::npos || stem.find(L"说明") != std::wstring::npos ||
                           stem.find(L"暗號") != std::wstring::npos || stem.find(L"暗号") != std::wstring::npos ||
                           stem.find(L"口令") != std::wstring::npos || stem.find(L"提取") != std::wstring::npos ||
                           low_stem == L"pw" ||
                           low_stem.find(L"pass") != std::wstring::npos || low_stem.find(L"pwd") != std::wstring::npos ||
                           low_stem.find(L"key") != std::wstring::npos || low_stem.find(L"code") != std::wstring::npos ||
                           low_stem.find(L"readme") != std::wstring::npos);
        if (!matches_base && !matches_kw) continue;

        std::wstring full_txt = path_join(parent_dir, fname);
        HANDLE hTxt = CreateFileW(to_win32_long_path(full_txt).c_str(), GENERIC_READ,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hTxt == INVALID_HANDLE_VALUE) continue;
        std::string raw(static_cast<size_t>(fsz), '\0');
        DWORD got = 0;
        bool ok = ReadFile(hTxt, raw.data(), static_cast<DWORD>(fsz), &got, nullptr) != 0;
        CloseHandle(hTxt);
        if (!ok || got == 0) continue;
        raw.resize(got);

        std::wstring text = decode_text_bytes_auto(raw);
        scan_text_for_hints(text, hints, seen);

        bool has_pwd_kw = (stem.find(L"密碼") != std::wstring::npos || stem.find(L"密码") != std::wstring::npos ||
                           low_stem.find(L"pass") != std::wstring::npos || low_stem.find(L"pwd") != std::wstring::npos);
        if (has_pwd_kw && hints.size() < 16) {
            std::vector<std::wstring> clean_lines;
            size_t pos = 0;
            while (pos < text.size()) {
                size_t nl = text.find(L'\n', pos);
                std::wstring_view line = (nl == std::wstring::npos)
                    ? std::wstring_view(text).substr(pos)
                    : std::wstring_view(text).substr(pos, nl - pos);
                pos = (nl == std::wstring::npos) ? text.size() : nl + 1;
                auto is_trim = [](wchar_t ch) {
                    return ch == L' ' || ch == L'\t' || ch == L'\r' || ch == 0xFEFF || ch == 0x200B;
                };
                while (!line.empty() && is_trim(line.front())) line.remove_prefix(1);
                while (!line.empty() && is_trim(line.back())) line.remove_suffix(1);
                if (!line.empty()) {
                    clean_lines.emplace_back(line);
                    if (clean_lines.size() > 3) break;
                }
            }
            if (clean_lines.size() >= 1 && clean_lines.size() <= 3) {
                for (const auto& cl : clean_lines) {
                    if (hints.size() >= 16) break;
                    if (cl.size() <= 64) {
                        bool has_ctrl = false;
                        for (wchar_t ch : cl) {
                            if (ch < 32) { has_ctrl = true; break; }
                        }
                        if (!has_ctrl && seen.insert(cl).second) {
                            hints.push_back(cl);
                        }
                    }
                }
            }
        }

        if (++scanned_txt >= 5 || hints.size() >= 16) break;
    } while (FindNextFileW(hFind, &ffd));
    FindClose(hFind);

    return hints;
}

// ====================================================================
// Subsystem 6b: Extraction Helpers & COM Multi-Select File Dialog
// ====================================================================
std::wstring make_unique_extract_dir(
    const std::wstring& archive_path, std::unordered_set<std::wstring>& used_dirs,
    const std::wstring& target_parent_dir = L""
) {
    std::wstring base_name = get_archive_base_name(path_filename(archive_path));

    // Windows MAX_PATH guard
    std::wstring parent_dir = target_parent_dir.empty() ? path_parent(archive_path) : target_parent_dir;
    int max_len = std::clamp(190 - static_cast<int>(parent_dir.size()), 16, 80);
    if (static_cast<int>(base_name.size()) > max_len) {
        base_name.resize(static_cast<size_t>(max_len));
        while (!base_name.empty() && (base_name.back() == L' ' || base_name.back() == L'.')) {
            base_name.pop_back();
        }
    }
    if (base_name.empty()) base_name = L"archive";

    std::wstring base_out = path_join(parent_dir, base_name + L"_extracted");
    std::wstring cand = base_out;
    int suffix = 2;
    while (path_exists(cand) || !used_dirs.insert(to_lower_win32(cand)).second) {
        cand = path_join(parent_dir, base_name + L"_extracted_" + std::to_wstring(suffix++));
    }
    return cand;
}

BzResult extract_attempt(
    const std::wstring& bz_path, const std::wstring& archive_path,
    const std::wstring& out_dir, const std::wstring& password
) {
    if (is_dir_non_empty(out_dir)) {
        remove_dir_recursive(out_dir);
    }
    if (password.empty()) {
        return run_bz(bz_path, {L"x", L"-y", L"-o:" + out_dir, L"-", archive_path});
    }
    return run_bz(bz_path, {L"x", L"-y", L"-o:" + out_dir, L"-p:" + password, L"-", archive_path});
}

std::vector<std::wstring> pick_files_dialog() {
    std::vector<std::wstring> picked;
    HRESULT hrCo = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    bool should_uninit = SUCCEEDED(hrCo);

    IFileOpenDialog* pDialog = nullptr;
    HRESULT hr = CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_ALL, IID_PPV_ARGS(&pDialog));
    if (SUCCEEDED(hr) && pDialog) {
        DWORD opts = 0;
        if (SUCCEEDED(pDialog->GetOptions(&opts))) {
            pDialog->SetOptions(opts | FOS_ALLOWMULTISELECT | FOS_FILEMUSTEXIST | FOS_FORCEFILESYSTEM);
        }
        static const COMDLG_FILTERSPEC filters[] = {{L"All files (*.*)", L"*.*"}};
        pDialog->SetFileTypes(1, filters);
        pDialog->SetTitle(L"Select archive file(s) to extract (Cancel to exit)");

        if (SUCCEEDED(pDialog->Show(GetConsoleWindow()))) {
            IShellItemArray* pItems = nullptr;
            if (SUCCEEDED(pDialog->GetResults(&pItems)) && pItems) {
                DWORD count = 0;
                pItems->GetCount(&count);
                for (DWORD i = 0; i < count; ++i) {
                    IShellItem* pItem = nullptr;
                    if (SUCCEEDED(pItems->GetItemAt(i, &pItem)) && pItem) {
                        PWSTR pszPath = nullptr;
                        if (SUCCEEDED(pItem->GetDisplayName(SIGDN_FILESYSPATH, &pszPath)) && pszPath) {
                            picked.emplace_back(pszPath);
                            CoTaskMemFree(pszPath);
                        }
                        pItem->Release();
                    }
                }
                pItems->Release();
            }
        }
        pDialog->Release();
    }

    if (should_uninit) CoUninitialize();
    return picked;
}

// ====================================================================
// Main Recursive Orchestrator
// ====================================================================
struct QueueItem {
    std::wstring path;
    std::wstring scope_root;
    std::wstring origin_dir;
    int depth = 0;
    uint64_t payload_offset = 0;
    std::wstring payload_ext;
    std::wstring reason = L"input";
    int deferred_at_extracted = -1;
    int pre_defer_count = 0;
    int post_retry_count = 0;
};

std::vector<QueueItem> expand_initial_targets(
    const std::vector<std::wstring>& raw_inputs, const std::wstring& bz_path, Logger& logger,
    bool* out_had_missing = nullptr
) {
    if (out_had_missing) *out_had_missing = false;
    std::vector<std::wstring> valid_paths;
    for (const auto& raw : raw_inputs) {
        std::wstring clean = trim_ws_and_quotes(raw);
        if (clean.empty()) continue;
        if (!path_exists(clean)) {
            logger.log(L"[ERROR] Path not found: " + clean);
            if (out_had_missing) *out_had_missing = true;
            continue;
        }
        valid_paths.push_back(path_full(clean));
    }

    // When multiple files/folders are dropped together (e.g. root/1 + root/2, or 1.mp4 + 2.mp4),
    // share their common ancestor directory as scope_root so split volumes across folders or
    // inside separate disguised archives pair automatically!
    std::wstring batch_root;
    if (valid_paths.size() >= 2) {
        std::wstring cand_root = common_ancestor_dir(valid_paths);
        if (is_safe_auto_parent_root(cand_root)) {
            batch_root = std::move(cand_root);
        }
    }

    std::vector<QueueItem> items;
    for (const auto& full_path : valid_paths) {
        if (dir_exists(full_path)) {
            std::wstring item_scope = batch_root.empty() ? full_path : batch_root;
            logger.log(L"Scanning dropped folder: " + full_path);
            ScanResult sr = scan_directory(full_path, 1000000000, 0, bz_path, true);
            for (const auto& g : sr.gathered) {
                logger.log(L"    + paired split volume: " + g);
            }
            for (const auto& hit : sr.archives) {
                items.push_back({path_full(hit.path), item_scope, item_scope, 0, hit.payload_offset, hit.payload_ext, hit.reason});
            }
        } else {
            ArchiveHit hit;
            VolumeInfo vi = classify_volume(path_filename(full_path));
            std::wstring file_origin = path_parent(full_path);
            if (detect_archive(full_path, bz_path, vi, hit)) {
                items.push_back({full_path, batch_root, file_origin, 0, hit.payload_offset, hit.payload_ext, hit.reason});
            } else {
                // For an explicitly dropped .exe in standalone (--no-bz) mode, allow direct SFX payload offset detection
                uint64_t sfx_off = 0;
                std::wstring sfx_ext;
                std::wstring sfx_reason = L"direct_input";
                if (iequals_ascii(path_ext(full_path), L".exe")) {
                    HANDLE hExe = CreateFileW(to_win32_long_path(full_path).c_str(), GENERIC_READ,
                                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                              nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
                    if (hExe != INVALID_HANDLE_VALUE) {
                        LARGE_INTEGER fsz{};
                        if (GetFileSizeEx(hExe, &fsz) && fsz.QuadPart > 0) {
                            EmbeddedHit emb{};
                            if (scan_embedded_signatures(hExe, static_cast<uint64_t>(fsz.QuadPart), emb) &&
                                emb.fmt && emb.ext) {
                                sfx_off = emb.offset;
                                sfx_ext = emb.ext;
                                sfx_reason = L"sfx_embedded:" + utf8_to_wide(emb.fmt) + L"@" + std::to_wstring(emb.offset);
                            }
                        }
                        CloseHandle(hExe);
                    }
                }
                items.push_back({full_path, batch_root, file_origin, 0, sfx_off, sfx_ext, sfx_reason});
            }
        }
    }
    return items;
}

bool check_header_pwd(const std::wstring& bz_path, const std::wstring& archive_path, const std::wstring& password) {
    return run_bz(bz_path, {L"l", L"-y", L"-p:" + password, L"-", archive_path}, 15000).success();
}

struct ProbeSlotDir {
    std::wstring dir;

    ~ProbeSlotDir() {
        if (!dir.empty()) remove_dir_recursive_retry(dir);
    }

    std::wstring prepare() {
        if (dir.empty()) {
            dir = make_temp_dir(get_temp_root(), L"auto_zip_probe_");
            return dir;
        }
        if (is_dir_non_empty(dir)) {
            remove_dir_recursive(dir);
        }
        if (!dir_exists(dir)) {
            ensure_dir_recursive(dir);
        }
        return dir;
    }
};

enum class NativeDispatchOutcome {
    Extracted,
    Failed,
    PasswordFailed,
    FallbackToBz
};

native::NativeRequest build_native_request(
    const std::wstring& archive_path, uint64_t payload_offset, const std::wstring& payload_ext,
    const std::vector<std::wstring>& resolved_siblings = {}
) {
    native::NativeRequest req;
    req.primary_path = archive_path;
    req.payload_offset = payload_offset;

    VolumeInfo v_info = classify_volume(path_filename(archive_path));
    auto siblings = resolved_siblings.empty() ? get_sibling_volumes(archive_path) : resolved_siblings;

    auto populate_rar_named_volumes = [&]() {
        if (siblings.empty()) return;
        std::wstring norm_primary = to_lower_win32(path_full(req.primary_path));
        for (const auto& s : siblings) {
            std::wstring full_s = path_full(s);
            if (to_lower_win32(full_s) == norm_primary) continue;
            std::wstring sname = path_filename(full_s);
            VolumeInfo si = classify_volume(sname);
            native::NamedVolumeEntry nv;
            nv.canonical_name_lower = to_lower_win32(si.canonical_name);
            nv.actual_path = full_s;
            nv.is_old_rar_cont = (si.kind == VolumeKind::OldRarCont);
            if (si.part_num >= 0) {
                nv.part_num = si.part_num;
            } else {
                std::wstring ls;
                int ln = -1;
                if (parse_loose_part_name(sname, ls, ln)) {
                    nv.part_num = ln;
                }
            }
            req.named_volumes.push_back(std::move(nv));
        }
    };

    bool is_concat_part = (v_info.kind == VolumeKind::DotNumExt || v_info.kind == VolumeKind::GenericNum) ||
                          (v_info.kind == VolumeKind::PartArchive && !iequals_ascii(v_info.base_ext, L".rar"));

    if (payload_offset > 0) {
        req.format = native::detect_native_format(archive_path, payload_offset);
        if (req.format == native::NativeFormat::Gzip || req.format == native::NativeFormat::Bzip2 ||
            req.format == native::NativeFormat::Xz || req.format == native::NativeFormat::Zstd) {
            req.original_stem = path_stem(archive_path) + L".out";
        } else {
            req.original_stem = path_stem(archive_path);
        }
        if (req.format == native::NativeFormat::Rar) {
            populate_rar_named_volumes();
        } else if (req.format == native::NativeFormat::SevenZip && is_concat_part && siblings.size() > 1) {
            struct PartEntry {
                int num = -1;
                int prio = 0;
                std::wstring path;
            };
            std::unordered_map<int, PartEntry> by_num;
            auto add_part = [&](const std::wstring& p, int prio) {
                VolumeInfo pi = classify_volume(path_filename(p));
                if (pi.kind != v_info.kind || pi.part_num < 0 || !is_volume_sibling(v_info, pi)) return;
                auto it = by_num.find(pi.part_num);
                if (it == by_num.end() || prio > it->second.prio) {
                    by_num[pi.part_num] = {pi.part_num, prio, p};
                }
            };
            add_part(archive_path, 3);
            for (const auto& s : siblings) {
                bool obf = classify_volume(path_filename(s)).is_obfuscated;
                add_part(s, obf ? 1 : 2);
            }
            std::vector<PartEntry> ordered;
            ordered.reserve(by_num.size());
            for (auto& kv : by_num) ordered.push_back(std::move(kv.second));
            std::sort(ordered.begin(), ordered.end(), [](const PartEntry& a, const PartEntry& b) {
                return a.num < b.num;
            });
            if (ordered.size() > 1 && to_lower_win32(path_full(ordered[0].path)) == to_lower_win32(path_full(archive_path))) {
                req.volume_paths.reserve(ordered.size());
                for (const auto& pe : ordered) req.volume_paths.push_back(pe.path);
            }
        }
        (void)payload_ext;
        return req;
    }

    req.original_stem = v_info.canonical_name;
    // Never hijack explicitly detected non-native archive formats (e.g. .iso/.vhd/.dmg/.wim/.cab)
    // that happen to contain an uncompressed .docx/.zip near their tail!
    if (!payload_ext.empty()) {
        static const std::unordered_set<std::wstring> non_native_exts = {
            L".iso", L".dmg", L".vhd", L".vhdx", L".cab", L".wim", L".lz4",
            L".xar", L".alz", L".egg", L".ace", L".lzh", L".deb", L".rpm",
            L".cpio", L".arj", L".udf", L".chm", L".msi", L".squashfs"
        };
        if (non_native_exts.contains(to_lower_win32(payload_ext))) {
            req.format = native::NativeFormat::Unknown;
            return req;
        }
    }

    if (is_concat_part && !siblings.empty()) {
        struct PartEntry {
            int num = -1;
            int prio = 0;
            std::wstring path;
        };
        std::unordered_map<int, PartEntry> by_num;
        auto add_part = [&](const std::wstring& p, int prio) {
            VolumeInfo pi = classify_volume(path_filename(p));
            if (pi.kind != v_info.kind || pi.part_num < 0 || !is_volume_sibling(v_info, pi)) return;
            auto it = by_num.find(pi.part_num);
            if (it == by_num.end() || prio > it->second.prio) {
                by_num[pi.part_num] = {pi.part_num, prio, p};
            }
        };
        add_part(archive_path, 3);
        for (const auto& s : siblings) {
            bool obf = classify_volume(path_filename(s)).is_obfuscated;
            add_part(s, obf ? 1 : 2);
        }
        std::vector<PartEntry> ordered;
        ordered.reserve(by_num.size());
        for (auto& kv : by_num) ordered.push_back(std::move(kv.second));
        std::sort(ordered.begin(), ordered.end(), [](const PartEntry& a, const PartEntry& b) {
            return a.num < b.num;
        });
        if (!ordered.empty()) {
            req.primary_path = ordered[0].path;
            if (ordered.size() > 1) {
                req.volume_paths.reserve(ordered.size());
                for (const auto& pe : ordered) req.volume_paths.push_back(pe.path);
            }
        }
    } else if (v_info.kind == VolumeKind::Single &&
               (iequals_ascii(v_info.base_ext, L".zip") || iequals_ascii(v_info.base_ext, L".zipx")) &&
               !siblings.empty()) {
        VolumeKind cont_kind = iequals_ascii(v_info.base_ext, L".zipx")
            ? VolumeKind::SplitZipxCont
            : VolumeKind::SplitZipCont;
        struct ZPart {
            int num = -1;
            int prio = 0;
            std::wstring path;
        };
        std::unordered_map<int, ZPart> zparts;
        for (const auto& s : siblings) {
            VolumeInfo si = classify_volume(path_filename(s));
            if (si.kind == cont_kind && si.part_num >= 1) {
                int prio = si.is_obfuscated ? 1 : 2;
                auto it = zparts.find(si.part_num);
                if (it == zparts.end() || prio > it->second.prio) {
                    zparts[si.part_num] = {si.part_num, prio, s};
                }
            }
        }
        if (!zparts.empty()) {
            std::vector<ZPart> ordered;
            ordered.reserve(zparts.size());
            for (auto& kv : zparts) ordered.push_back(std::move(kv.second));
            std::sort(ordered.begin(), ordered.end(), [](const ZPart& a, const ZPart& b) {
                return a.num < b.num;
            });
            req.volume_paths.reserve(ordered.size() + 1);
            for (const auto& zp : ordered) req.volume_paths.push_back(zp.path);
            req.volume_paths.push_back(archive_path);
            req.format = native::NativeFormat::Zip;
            return req;
        }
    }

    req.format = native::detect_native_format(req.primary_path, 0);
    // UnRAR does not support raw byte-split RAR (.rar.001/.rar.002); route to Bandizip fallback if available
    if (req.format == native::NativeFormat::Rar && req.volume_paths.size() > 1) {
        req.format = native::NativeFormat::Unknown;
    } else if (req.format == native::NativeFormat::Rar) {
        populate_rar_named_volumes();
    }
    return req;
}

NativeDispatchOutcome unlock_and_extract_native(
    const native::NativeRequest& req,
    const std::wstring& original_path,
    const std::wstring& out_dir,
    PasswordStore& pwd_store,
    int parallel_workers,
    Logger& logger,
    std::wstring& last_pwd,
    bool* out_missing_split = nullptr
) {
    if (out_missing_split) *out_missing_split = false;
    if (req.format == native::NativeFormat::Unknown) return NativeDispatchOutcome::FallbackToBz;

    auto run_native_extract = [&](const std::wstring& pwd) -> native::NativeExtractResult {
        if (is_dir_non_empty(out_dir)) remove_dir_recursive_retry(out_dir);
        auto r = native::extract_native(req, out_dir, pwd, g_cancel_requested, parallel_workers);
        if (out_missing_split && r.missing_split_volume) *out_missing_split = true;
        return r;
    };

    const wchar_t* fmt_name = native::format_display_name(req.format);
    bool supports_pwd = (req.format == native::NativeFormat::Zip ||
                         req.format == native::NativeFormat::SevenZip ||
                         req.format == native::NativeFormat::Rar);

    if (!supports_pwd) {
        logger.log(L"  [1] extracting natively (" + std::wstring(fmt_name) + L")...");
        auto res = run_native_extract(L"");
        if (g_cancel_requested.load(std::memory_order_relaxed) || res.status == native::NativeStatus::Cancelled) {
            return NativeDispatchOutcome::Failed;
        }
        if (res.status == native::NativeStatus::Ok) {
            logger.log(L"  [OK] extracted natively (" + std::wstring(fmt_name) + L").");
            return NativeDispatchOutcome::Extracted;
        }
        if (res.status == native::NativeStatus::UnsupportedMethod ||
            res.status == native::NativeStatus::FormatParseError) {
            if (res.status == native::NativeStatus::FormatParseError && !res.error_msg.empty()) {
                logger.log(L"  [INFO] Native parser note (" + std::wstring(fmt_name) + L"): " + res.error_msg);
            }
            return NativeDispatchOutcome::FallbackToBz;
        }
        logger.log(L"  [FAIL] Native archive error (" + std::wstring(fmt_name) + L"): " + res.error_msg);
        return NativeDispatchOutcome::Failed;
    }

    // Native encryption pre-check (ZIP/ZIP64, RAR4, RAR5, 7z)
    std::wstring enc_probe_path = (!req.volume_paths.empty() && req.format == native::NativeFormat::Zip)
        ? req.volume_paths.back()
        : req.primary_path;
    NativeEncInfo native_enc = inspect_native_encryption(enc_probe_path, req.payload_offset);

    if (native_enc.known_encrypted) {
        if (req.format == native::NativeFormat::Zip) {
            // Fast pre-flight: catches non-standard ZIP structure (immediate Bandizip fallback without
            // prompting for password twice) AND transparently unlocks pseudo-encrypted ZIPs!
            auto pre_st = native::verify_password_native(req, L"", g_cancel_requested);
            if (g_cancel_requested.load(std::memory_order_relaxed) || pre_st == native::NativeStatus::Cancelled) {
                return NativeDispatchOutcome::Failed;
            }
            if (pre_st == native::NativeStatus::MissingVolume) {
                if (out_missing_split) *out_missing_split = true;
                logger.log(L"  [FAIL] Missing split volume (native ZIP).");
                return NativeDispatchOutcome::Failed;
            }
            if (pre_st == native::NativeStatus::FormatParseError ||
                pre_st == native::NativeStatus::UnsupportedMethod) {
                logger.log(L"  [INFO] Native parser note (ZIP): pre-flight structure/method fallback -> trying Bandizip");
                return NativeDispatchOutcome::FallbackToBz;
            }
            if (pre_st == native::NativeStatus::Ok) {
                logger.log(L"  [1] pseudo-encrypted ZIP detected natively; extracting without password...");
                auto res = run_native_extract(L"");
                if (g_cancel_requested.load(std::memory_order_relaxed) || res.status == native::NativeStatus::Cancelled) {
                    return NativeDispatchOutcome::Failed;
                }
                if (res.status == native::NativeStatus::Ok) {
                    logger.log(L"  [OK] extracted pseudo-encrypted archive (native ZIP).");
                    return NativeDispatchOutcome::Extracted;
                }
                if (res.status == native::NativeStatus::UnsupportedMethod ||
                    res.status == native::NativeStatus::FormatParseError) {
                    if (!res.error_msg.empty()) {
                        logger.log(L"  [INFO] Native parser note (ZIP): " + res.error_msg);
                    }
                    return NativeDispatchOutcome::FallbackToBz;
                }
                if (res.status != native::NativeStatus::NeedPassword && res.status != native::NativeStatus::WrongPassword) {
                    logger.log(L"  [FAIL] Archive error (native ZIP): " + res.error_msg);
                    return NativeDispatchOutcome::Failed;
                }
            }
        }
        logger.log(L"  [1] encrypted archive detected natively; skipping unencrypted attempt.");
    } else {
        logger.log(L"  [1] trying without password...");
        auto res = run_native_extract(L"");
        if (g_cancel_requested.load(std::memory_order_relaxed) || res.status == native::NativeStatus::Cancelled) {
            return NativeDispatchOutcome::Failed;
        }
        if (res.status == native::NativeStatus::Ok) {
            logger.log(L"  [OK] not encrypted (native " + std::wstring(fmt_name) + L").");
            return NativeDispatchOutcome::Extracted;
        }
        if (res.status == native::NativeStatus::UnsupportedMethod ||
            res.status == native::NativeStatus::FormatParseError) {
            if (res.status == native::NativeStatus::FormatParseError && !res.error_msg.empty()) {
                logger.log(L"  [INFO] Native parser note (" + std::wstring(fmt_name) + L"): " + res.error_msg);
            }
            return NativeDispatchOutcome::FallbackToBz;
        }
        if (res.status != native::NativeStatus::NeedPassword && res.status != native::NativeStatus::WrongPassword) {
            logger.log(L"  [FAIL] Archive error (native " + std::wstring(fmt_name) + L"): " + res.error_msg);
            return NativeDispatchOutcome::Failed;
        }
    }

    enum class PwdAttemptStatus { Ok, WrongPassword, FallbackToBz, FatalError };
    struct PwdAttempt {
        PwdAttemptStatus status = PwdAttemptStatus::WrongPassword;
        std::wstring error_msg;
    };

    auto try_verified_pwd = [&](const std::wstring& pw) -> PwdAttempt {
        auto vst = native::verify_password_native(req, pw, g_cancel_requested);
        if (g_cancel_requested.load(std::memory_order_relaxed) || vst == native::NativeStatus::Cancelled) {
            return {PwdAttemptStatus::FatalError, L"Interrupted by user"};
        }
        if (vst == native::NativeStatus::MissingVolume) {
            if (out_missing_split) *out_missing_split = true;
            return {PwdAttemptStatus::FatalError, L"Missing split volume"};
        }
        if (vst == native::NativeStatus::UnsupportedMethod ||
            vst == native::NativeStatus::FormatParseError) {
            if (vst == native::NativeStatus::FormatParseError) {
                logger.log(L"  [INFO] Native parser note (" + std::wstring(fmt_name) + L"): structure fallback -> trying Bandizip");
            }
            return {PwdAttemptStatus::FallbackToBz, L""};
        }
        if (vst == native::NativeStatus::IoError) {
            return {PwdAttemptStatus::FatalError, L"I/O error while reading archive"};
        }
        if (vst != native::NativeStatus::Ok) {
            return {PwdAttemptStatus::WrongPassword, L""};
        }
        auto ex = run_native_extract(pw);
        if (g_cancel_requested.load(std::memory_order_relaxed) || ex.status == native::NativeStatus::Cancelled) {
            return {PwdAttemptStatus::FatalError, L"Interrupted by user"};
        }
        if (ex.status == native::NativeStatus::Ok) {
            return {PwdAttemptStatus::Ok, L""};
        }
        if (ex.status == native::NativeStatus::UnsupportedMethod) {
            return {PwdAttemptStatus::FallbackToBz, L""};
        }
        if (ex.status == native::NativeStatus::WrongPassword || ex.status == native::NativeStatus::NeedPassword) {
            return {PwdAttemptStatus::WrongPassword, L""};
        }
        return {PwdAttemptStatus::FatalError, ex.error_msg.empty() ? L"Extraction failed after password verification" : ex.error_msg};
    };

    // [0] Try session password
    if (!last_pwd.empty() && !g_cancel_requested.load(std::memory_order_relaxed)) {
        logger.log(L"  [0] trying session password...");
        PwdAttempt att = try_verified_pwd(last_pwd);
        if (att.status == PwdAttemptStatus::Ok) {
            logger.log(L"  [OK] session password worked.");
            pwd_store.remember(last_pwd);
            return NativeDispatchOutcome::Extracted;
        }
        if (att.status == PwdAttemptStatus::FallbackToBz) return NativeDispatchOutcome::FallbackToBz;
        if (att.status == PwdAttemptStatus::FatalError) {
            if (!g_cancel_requested.load(std::memory_order_relaxed)) {
                logger.log(L"  [FAIL] " + att.error_msg);
            }
            return NativeDispatchOutcome::Failed;
        }
    }

    // [1.5] Try password hints from filename, folder, archive comment & sidecar .txt/.nfo/.md
    std::unordered_set<std::wstring> tried_hints;
    if (!last_pwd.empty()) tried_hints.insert(last_pwd);
    std::vector<std::wstring> hints = extract_password_hints(original_path, req.primary_path);
    if (!hints.empty() && !g_cancel_requested.load(std::memory_order_relaxed)) {
        std::vector<std::wstring> filtered_hints;
        filtered_hints.reserve(hints.size());
        for (const auto& h : hints) {
            if (tried_hints.insert(h).second) filtered_hints.push_back(h);
        }
        if (!filtered_hints.empty()) {
            logger.log(L"  [1.5] trying filename/folder/comment/txt password hint(s)...");
            for (const auto& hint : filtered_hints) {
                if (g_cancel_requested.load(std::memory_order_relaxed)) return NativeDispatchOutcome::Failed;
                PwdAttempt att = try_verified_pwd(hint);
                if (att.status == PwdAttemptStatus::Ok) {
                    last_pwd = hint;
                    logger.log(L"  [OK] filename hint matched: " + hint);
                    return NativeDispatchOutcome::Extracted;
                }
                if (att.status == PwdAttemptStatus::FallbackToBz) return NativeDispatchOutcome::FallbackToBz;
                if (att.status == PwdAttemptStatus::FatalError) {
                    if (!g_cancel_requested.load(std::memory_order_relaxed)) {
                        logger.log(L"  [FAIL] " + att.error_msg);
                    }
                    return NativeDispatchOutcome::Failed;
                }
            }
        }
    }

    // [2] Scan password list (in-process multi-threaded native cracking!)
    if (pwd_store.exists() && !g_cancel_requested.load(std::memory_order_relaxed)) {
        std::vector<std::wstring> raw_cands = pwd_store.get_candidates(last_pwd);
        std::vector<std::wstring> cands;
        cands.reserve(raw_cands.size());
        for (auto& c : raw_cands) {
            if (!tried_hints.contains(c)) cands.push_back(std::move(c));
        }
        if (!cands.empty()) {
            logger.log(L"  [2] scanning password list (" + std::to_wstring(cands.size()) + L" candidate(s), native)...");
            if (cands.size() >= 2 && parallel_workers >= 2) {
                std::vector<std::wstring> remaining = std::move(cands);
                for (int round = 0; round < 8 && !remaining.empty(); ++round) {
                    native::NativeStatus scan_st = native::NativeStatus::WrongPassword;
                    std::wstring matched = native::find_password_parallel_native(
                        req, remaining, parallel_workers, g_cancel_requested, &scan_st
                    );
                    if (g_cancel_requested.load(std::memory_order_relaxed) || scan_st == native::NativeStatus::Cancelled) {
                        return NativeDispatchOutcome::Failed;
                    }
                    if (scan_st == native::NativeStatus::MissingVolume) {
                        if (out_missing_split) *out_missing_split = true;
                        logger.log(L"  [FAIL] Missing split volume during password scan.");
                        return NativeDispatchOutcome::Failed;
                    }
                    if (scan_st == native::NativeStatus::UnsupportedMethod ||
                        scan_st == native::NativeStatus::FormatParseError) {
                        if (scan_st == native::NativeStatus::FormatParseError) {
                            logger.log(L"  [INFO] Native parser note (" + std::wstring(fmt_name) + L"): structure fallback -> trying Bandizip");
                        }
                        return NativeDispatchOutcome::FallbackToBz;
                    }
                    if (scan_st == native::NativeStatus::IoError) {
                        logger.log(L"  [FAIL] I/O error during password scan.");
                        return NativeDispatchOutcome::Failed;
                    }
                    if (matched.empty()) break;

                    auto ex = run_native_extract(matched);
                    if (ex.status == native::NativeStatus::Ok) {
                        last_pwd = matched;
                        logger.log(L"  [OK] matched (parallel): " + matched);
                        pwd_store.remember(matched);
                        return NativeDispatchOutcome::Extracted;
                    }
                    if (ex.status == native::NativeStatus::UnsupportedMethod) {
                        return NativeDispatchOutcome::FallbackToBz;
                    }
                    if (ex.status == native::NativeStatus::WrongPassword || ex.status == native::NativeStatus::NeedPassword) {
                        // Exclude rare probe false positive and continue scanning remaining candidates
                        remaining.erase(std::remove(remaining.begin(), remaining.end(), matched), remaining.end());
                        continue;
                    }
                    logger.log(L"  [FAIL] Native extraction error: " + ex.error_msg);
                    return NativeDispatchOutcome::Failed;
                }
            } else {
                for (const auto& cand : cands) {
                    if (g_cancel_requested.load(std::memory_order_relaxed)) return NativeDispatchOutcome::Failed;
                    PwdAttempt att = try_verified_pwd(cand);
                    if (att.status == PwdAttemptStatus::Ok) {
                        last_pwd = cand;
                        logger.log(L"  [OK] matched: " + cand);
                        pwd_store.remember(cand);
                        return NativeDispatchOutcome::Extracted;
                    }
                    if (att.status == PwdAttemptStatus::FallbackToBz) return NativeDispatchOutcome::FallbackToBz;
                    if (att.status == PwdAttemptStatus::FatalError) {
                        if (!g_cancel_requested.load(std::memory_order_relaxed)) {
                            logger.log(L"  [FAIL] " + att.error_msg);
                        }
                        return NativeDispatchOutcome::Failed;
                    }
                }
            }
        } else if (!raw_cands.empty()) {
            logger.log(L"  [2] all password list entries already tried, skipping.");
        } else {
            logger.log(L"  [2] password list is empty, skipping.");
        }
    } else if (!g_cancel_requested.load(std::memory_order_relaxed)) {
        logger.log(L"  [2] no password list at " + pwd_store.path());
    }

    if (g_cancel_requested.load(std::memory_order_relaxed)) return NativeDispatchOutcome::Failed;

    // [3] Manual password prompt (up to 5 tries)
    logger.log(L"  [3] manual password (blank = skip, max 5 tries):");
    for (int t = 0; t < 5 && !g_cancel_requested.load(std::memory_order_relaxed); ++t) {
        HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
        DWORD mode = 0;
        const wchar_t* prompt = L"  Password: ";
        if (GetFileType(hOut) == FILE_TYPE_CHAR && GetConsoleMode(hOut, &mode)) {
            DWORD wr = 0;
            WriteConsoleW(hOut, prompt, static_cast<DWORD>(wcslen(prompt)), &wr, nullptr);
        } else {
            DWORD wr = 0;
            WriteFile(hOut, "  Password: ", 12, &wr, nullptr);
        }
        std::wstring manual_pw;
        if (!read_line_utf16(manual_pw) || manual_pw.empty()) break;
        PwdAttempt att = try_verified_pwd(manual_pw);
        if (att.status == PwdAttemptStatus::Ok) {
            last_pwd = manual_pw;
            logger.log(L"  [OK] manual password worked.");
            pwd_store.remember(manual_pw);
            return NativeDispatchOutcome::Extracted;
        }
        if (att.status == PwdAttemptStatus::FallbackToBz) return NativeDispatchOutcome::FallbackToBz;
        if (att.status == PwdAttemptStatus::FatalError) {
            if (!g_cancel_requested.load(std::memory_order_relaxed)) {
                logger.log(L"  [FAIL] " + att.error_msg);
            }
            return NativeDispatchOutcome::Failed;
        }
        logger.log(L"  [FAIL] wrong password.");
    }

    return g_cancel_requested.load(std::memory_order_relaxed) ? NativeDispatchOutcome::Failed : NativeDispatchOutcome::PasswordFailed;
}

enum class BzExtractOutcome {
    Extracted,
    OpenFailed,
    PasswordFailed,
    Cancelled
};

BzExtractOutcome unlock_and_extract_bz(
    const std::wstring& bz_path,
    const std::wstring& eff_path,
    const std::wstring& original_path,
    const std::wstring& out_dir,
    PasswordStore& pwd_store,
    int parallel_workers,
    Logger& logger,
    std::wstring& last_pwd
) {
    NativeEncInfo native_enc = inspect_native_encryption(eff_path);
    uint64_t eff_size = 0;
    get_file_size(eff_path, eff_size);

    bool is_header_enc = native_enc.is_header_encrypted;
    std::wstring first_enc_entry;
    std::wstring cached_probe_entry = native_enc.probe_entry;
    bool probe_resolved = is_header_enc || !cached_probe_entry.empty();

    // [1] Try without password first unless native inspection already proved encryption
    if (native_enc.known_encrypted) {
        logger.log(L"  [1] encrypted archive detected natively; skipping unencrypted attempt.");
    } else {
        logger.log(L"  [1] trying without password...");
        BzResult res = extract_attempt(bz_path, eff_path, out_dir, L"");
        if (g_cancel_requested.load(std::memory_order_relaxed) || res.exit_code == -3) return BzExtractOutcome::Cancelled;
        if (res.success()) {
            logger.log(L"  [OK] not encrypted.");
            return BzExtractOutcome::Extracted;
        }
        if (!res.needs_pwd()) {
            std::wstring err_line = L"Unknown error";
            size_t pos = 0;
            while (pos < res.output.size()) {
                size_t nl = res.output.find(L'\n', pos);
                std::wstring line = (nl == std::wstring::npos) ? res.output.substr(pos) : res.output.substr(pos, nl - pos);
                std::string u8 = wide_to_utf8(line);
                if (icontains_ascii(u8, "error") || icontains_ascii(u8, "cannot") || icontains_ascii(u8, "specified")) {
                    err_line = trim_ws_and_quotes(line);
                    break;
                }
                if (nl == std::wstring::npos) break;
                pos = nl + 1;
            }
            logger.log(L"  [FAIL] Archive error (exit code " + std::to_wstring(res.exit_code) + L"): " + err_line);
            return BzExtractOutcome::OpenFailed;
        }

        if (res.is_header_encrypted()) {
            is_header_enc = true;
            probe_resolved = true;
        }
        first_enc_entry = res.first_encrypted_entry();
    }

    ProbeSlotDir probe_slot;
    auto ensure_probe_entry = [&](bool allow_bz_list) -> const std::wstring& {
        if (!probe_resolved && !is_header_enc && allow_bz_list) {
            cached_probe_entry = find_small_encrypted_probe_entry(bz_path, eff_path, first_enc_entry);
            probe_resolved = true;
        }
        return cached_probe_entry;
    };

    auto verify_candidate_pwd = [&](const std::wstring& pwd, bool allow_bz_list) -> bool {
        if (is_header_enc) {
            return check_header_pwd(bz_path, eff_path, pwd);
        }
        const std::wstring& pe = ensure_probe_entry(allow_bz_list);
        if (pe.empty()) return true;
        std::wstring slot = probe_slot.prepare();
        if (slot.empty()) return true;
        BzResult pr = run_bz(bz_path, {L"e", L"-y", L"-o:" + slot, L"-p:" + pwd, L"-", eff_path, pe}, 15000);
        return pr.success() && is_dir_non_empty(slot);
    };

    // [0] Try session password
    if (!last_pwd.empty() && !g_cancel_requested.load(std::memory_order_relaxed)) {
        logger.log(L"  [0] trying session password...");
        if (verify_candidate_pwd(last_pwd, eff_size >= PROBE_ENTRY_MAX_BYTES) &&
            extract_attempt(bz_path, eff_path, out_dir, last_pwd).success()) {
            logger.log(L"  [OK] session password worked.");
            pwd_store.remember(last_pwd);
            return BzExtractOutcome::Extracted;
        }
        if (g_cancel_requested.load(std::memory_order_relaxed)) return BzExtractOutcome::Cancelled;
    }

    // [1.5] Try password hints from filename, folder name, archive comment & sidecar .txt/.nfo
    std::unordered_set<std::wstring> tried_hints;
    if (!last_pwd.empty()) tried_hints.insert(last_pwd);
    std::vector<std::wstring> hints = extract_password_hints(original_path, eff_path);
    if (!hints.empty() && !g_cancel_requested.load(std::memory_order_relaxed)) {
        std::vector<std::wstring> filtered_hints;
        filtered_hints.reserve(hints.size());
        for (const auto& h : hints) {
            if (tried_hints.insert(h).second) filtered_hints.push_back(h);
        }
        if (!filtered_hints.empty()) {
            logger.log(L"  [1.5] trying filename/folder/comment/txt password hint(s)...");
            bool allow_list_for_hints = (eff_size >= PROBE_ENTRY_MAX_BYTES || filtered_hints.size() >= 2);
            for (const auto& hint : filtered_hints) {
                if (g_cancel_requested.load(std::memory_order_relaxed)) return BzExtractOutcome::Cancelled;
                if (!verify_candidate_pwd(hint, allow_list_for_hints)) continue;
                if (extract_attempt(bz_path, eff_path, out_dir, hint).success()) {
                    last_pwd = hint;
                    logger.log(L"  [OK] filename hint matched: " + hint);
                    return BzExtractOutcome::Extracted;
                }
            }
        }
    }

    // [2] Scan password list (parallel for >= 3 candidates)
    if (pwd_store.exists() && !g_cancel_requested.load(std::memory_order_relaxed)) {
        std::vector<std::wstring> raw_cands = pwd_store.get_candidates(last_pwd);
        std::vector<std::wstring> cands;
        cands.reserve(raw_cands.size());
        for (auto& c : raw_cands) {
            if (!tried_hints.contains(c)) cands.push_back(std::move(c));
        }
        if (!cands.empty()) {
            logger.log(L"  [2] scanning password list (" + std::to_wstring(cands.size()) + L" candidate(s))...");
            bool used_parallel = false;
            if (cands.size() >= 3 && parallel_workers >= 2) {
                std::wstring probe_entry;
                if (!is_header_enc) probe_entry = ensure_probe_entry(true);
                if (g_cancel_requested.load(std::memory_order_relaxed)) return BzExtractOutcome::Cancelled;
                if (is_header_enc || !probe_entry.empty()) {
                    used_parallel = true;
                    std::wstring matched = find_password_parallel(
                        bz_path, eff_path, cands, is_header_enc, probe_entry, parallel_workers
                    );
                    if (g_cancel_requested.load(std::memory_order_relaxed)) return BzExtractOutcome::Cancelled;
                    if (!matched.empty() && extract_attempt(bz_path, eff_path, out_dir, matched).success()) {
                        last_pwd = matched;
                        logger.log(L"  [OK] matched (parallel): " + matched);
                        pwd_store.remember(matched);
                        return BzExtractOutcome::Extracted;
                    }
                }
            }
            if (!used_parallel) {
                bool allow_list_for_cands = (eff_size >= PROBE_ENTRY_MAX_BYTES || cands.size() >= 2);
                for (const auto& cand : cands) {
                    if (g_cancel_requested.load(std::memory_order_relaxed)) return BzExtractOutcome::Cancelled;
                    if (!verify_candidate_pwd(cand, allow_list_for_cands)) continue;
                    if (extract_attempt(bz_path, eff_path, out_dir, cand).success()) {
                        last_pwd = cand;
                        logger.log(L"  [OK] matched: " + cand);
                        pwd_store.remember(cand);
                        return BzExtractOutcome::Extracted;
                    }
                }
            }
        } else if (!raw_cands.empty()) {
            logger.log(L"  [2] all password list entries already tried, skipping.");
        } else {
            logger.log(L"  [2] password list is empty, skipping.");
        }
    } else if (!g_cancel_requested.load(std::memory_order_relaxed)) {
        logger.log(L"  [2] no password list at " + pwd_store.path());
    }

    if (g_cancel_requested.load(std::memory_order_relaxed)) return BzExtractOutcome::Cancelled;

    // [3] Manual password prompt (up to 5 tries)
    logger.log(L"  [3] manual password (blank = skip, max 5 tries):");
    for (int t = 0; t < 5 && !g_cancel_requested.load(std::memory_order_relaxed); ++t) {
        HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
        DWORD mode = 0;
        const wchar_t* prompt = L"  Password: ";
        if (GetFileType(hOut) == FILE_TYPE_CHAR && GetConsoleMode(hOut, &mode)) {
            DWORD wr = 0;
            WriteConsoleW(hOut, prompt, static_cast<DWORD>(wcslen(prompt)), &wr, nullptr);
        } else {
            DWORD wr = 0;
            WriteFile(hOut, "  Password: ", 12, &wr, nullptr);
        }
        std::wstring manual_pw;
        if (!read_line_utf16(manual_pw) || manual_pw.empty()) break;
        if (!verify_candidate_pwd(manual_pw, eff_size >= PROBE_ENTRY_MAX_BYTES)) {
            if (g_cancel_requested.load(std::memory_order_relaxed)) return BzExtractOutcome::Cancelled;
            logger.log(L"  [FAIL] wrong password.");
            continue;
        }
        if (extract_attempt(bz_path, eff_path, out_dir, manual_pw).success()) {
            last_pwd = manual_pw;
            logger.log(L"  [OK] manual password worked.");
            pwd_store.remember(manual_pw);
            return BzExtractOutcome::Extracted;
        }
        logger.log(L"  [FAIL] wrong password.");
    }

    return g_cancel_requested.load(std::memory_order_relaxed) ? BzExtractOutcome::Cancelled : BzExtractOutcome::PasswordFailed;
}

bool run_batch(
    const std::vector<QueueItem>& targets,
    const std::wstring& bz_path,
    PasswordStore& pwd_store,
    int max_files,
    uint64_t min_archive_size,
    int max_depth,
    int parallel_workers,
    Logger& logger,
    std::wstring& last_pwd
) {
    auto t0 = std::chrono::steady_clock::now();
    std::deque<QueueItem> queue;
    std::unordered_set<std::wstring> queued;
    std::unordered_set<std::wstring> done;
    std::unordered_set<std::wstring> used_out_dirs;

    int stat_started = 0;
    int stat_extracted = 0;
    int stat_albums = 0;
    int stat_failed = 0;

    for (const auto& item : targets) {
        std::wstring key = to_lower_win32(item.path);
        if (queued.insert(key).second) {
            logger.log(L"Top-level file [" + item.reason + L"]: " + item.path);
            queue.push_back(item);
        }
    }

    while (!queue.empty()) {
        if (g_cancel_requested.load(std::memory_order_relaxed)) {
            logger.log(L"[CANCEL] Interrupted by user.");
            break;
        }
        QueueItem q_item = std::move(queue.front());
        queue.pop_front();
        std::wstring current = q_item.path;

        if (q_item.depth > max_depth) {
            logger.log(L"[SKIP] max recursion depth (" + std::to_wstring(max_depth) + L") exceeded: " + current);
            continue;
        }
        if (!file_exists(current)) {
            logger.log(L"[SKIP] missing: " + current);
            continue;
        }

        auto queue_has_ready_work = [&]() -> bool {
            for (const auto& qi : queue) {
                if (qi.deferred_at_extracted != stat_extracted) return true;
            }
            return false;
        };
        // Scope-first deferral invariant:
        // Only restrict lookup to scope_root (allow_parent_climb=false) when this item is still
        // eligible to pre-defer while other unextracted archives remain in the batch.
        // If it does NOT pre-defer and is about to actually extract with missing/incomplete volumes,
        // ALWAYS run a final parent-climb pass before extraction so no archive can permanently fail
        // (or prompt for password) without trying parent volume discovery!
        bool has_ready_work = queue_has_ready_work();
        bool can_pre_defer = (!queue.empty() && q_item.deferred_at_extracted != stat_extracted &&
                              q_item.pre_defer_count < 16 && has_ready_work);
        bool allow_parent_climb = !can_pre_defer;

        auto resolve_and_discover = [&](bool allow_parent,
                                        VolumeInfo& out_vi,
                                        bool& out_has_loose,
                                        std::vector<std::wstring>& out_sibs,
                                        std::vector<std::wstring>& out_warns,
                                        bool& out_needs_more,
                                        bool& out_crc_paired,
                                        bool& out_trunc_7z,
                                        std::wstring& out_base) -> bool {
            std::wstring orig_before_resolve = current;
            std::wstring resolved = resolve_main_volume(current, q_item.scope_root, q_item.origin_dir, allow_parent);
            if (to_lower_win32(resolved) != to_lower_win32(current)) {
                logger.log(L"[INFO] Resolved continuation volume '" + path_filename(current) + L"' -> '" + path_filename(resolved) + L"'");
                current = resolved;
                q_item.path = current;
                q_item.payload_offset = 0;
                q_item.payload_ext.clear();
                if (q_item.scope_root.empty() ||
                    !is_path_within(current, q_item.scope_root) ||
                    !is_path_within(orig_before_resolve, q_item.scope_root)) {
                    std::wstring pair_root = common_ancestor_dir({orig_before_resolve, current});
                    if (is_safe_auto_parent_root(pair_root)) {
                        q_item.scope_root = std::move(pair_root);
                    }
                }
                ArchiveHit re_hit;
                VolumeInfo re_vi = classify_volume(path_filename(current));
                if (detect_archive(current, bz_path, re_vi, re_hit)) {
                    q_item.payload_offset = re_hit.payload_offset;
                    q_item.payload_ext = re_hit.payload_ext;
                }
            }

            if (done.contains(to_lower_win32(current))) {
                return false;  // Already processed
            }

            std::wstring cf = path_filename(current);
            out_vi = classify_volume(cf);
            std::wstring lstem;
            int lnum = -1;
            out_has_loose = parse_loose_part_name(cf, lstem, lnum);

            out_needs_more = false;
            out_sibs = find_split_volumes_in_scope(
                current, q_item.scope_root, allow_parent, q_item.origin_dir, q_item.payload_offset, &out_needs_more
            );
            out_warns = diagnose_split_volumes(current, out_sibs);

            out_crc_paired = false;
            out_trunc_7z = false;
            out_base = current;
            if (out_sibs.size() <= 1) {
                std::vector<std::wstring> crc_conts;
                if (find_crc_verified_7z_continuations(
                        current, q_item.payload_offset, q_item.scope_root, q_item.origin_dir,
                        done, allow_parent, crc_conts, &out_trunc_7z)) {
                    out_crc_paired = true;
                    out_base = crc_conts[0];
                    out_sibs.clear();
                    out_sibs.reserve(1 + crc_conts.size());
                    out_sibs.push_back(path_full(current));
                    for (auto& cp : crc_conts) out_sibs.push_back(std::move(cp));
                    out_needs_more = false;
                    out_trunc_7z = false;
                }
            }
            return true;
        };

        VolumeInfo cur_vi;
        bool cur_has_loose = false;
        std::vector<std::wstring> siblings;
        std::vector<std::wstring> split_warnings;
        bool needs_more_sibs = false;
        bool crc_paired_7z = false;
        bool is_truncated_7z = false;
        std::wstring out_base_path = current;

        if (!resolve_and_discover(allow_parent_climb, cur_vi, cur_has_loose, siblings, split_warnings,
                                  needs_more_sibs, crc_paired_7z, is_truncated_7z, out_base_path)) {
            logger.log(L"[SKIP] already processed: " + current);
            continue;
        }

        bool is_multivol_cand = (cur_vi.is_explicit_volume || cur_has_loose || is_truncated_7z ||
                                 !split_warnings.empty() || is_declared_multivol_single(current, cur_vi));
        bool incomplete_split = !crc_paired_7z && is_multivol_cand &&
                                (siblings.size() <= 1 || !split_warnings.empty() || needs_more_sibs || is_truncated_7z);

        // Pre-extraction deferral: wait for other queued archives in this batch before climbing outside scope_root
        if (can_pre_defer && incomplete_split) {
            logger.log(L"[DEFER] Waiting for sibling split volume(s) while remaining archives extract: " + current);
            q_item.deferred_at_extracted = stat_extracted;
            ++q_item.pre_defer_count;
            queue.push_back(std::move(q_item));
            continue;
        }

        // Guaranteed parent-climb pass before extraction if initial pass was scope-restricted and split is still incomplete
        if (!allow_parent_climb && incomplete_split) {
            if (!resolve_and_discover(/*allow_parent=*/true, cur_vi, cur_has_loose, siblings, split_warnings,
                                      needs_more_sibs, crc_paired_7z, is_truncated_7z, out_base_path)) {
                logger.log(L"[SKIP] already processed: " + current);
                continue;
            }
        }
        std::wstring cur_key = to_lower_win32(current);

        logger.log(L"");
        logger.log(std::wstring(60, L'-'));
        logger.log(
            L"[EXTRACT #" + std::to_wstring(++stat_started) +
            L" | queue: " + std::to_wstring(queue.size()) + L"] " + current
        );
        std::wstring norm_cur_dir = to_lower_win32(path_full(path_parent(current)));
        std::wstring norm_cur_full = to_lower_win32(path_full(current));
        bool any_cross_dir_sib = false;
        for (const auto& s : siblings) {
            if (to_lower_win32(path_full(s)) == norm_cur_full) continue;
            bool diff_dir = (to_lower_win32(path_full(path_parent(s))) != norm_cur_dir);
            if (diff_dir) any_cross_dir_sib = true;
            if (crc_paired_7z) {
                logger.log(L"    + paired split volume (CRC-verified 7z): " + s);
            } else if (diff_dir) {
                logger.log(L"    + paired split volume: " + s);
            }
        }
        for (const auto& w : split_warnings) {
            logger.log(L"  [WARN] " + w);
        }

        // For cross-directory split archives (e.g. root/1/test.part1.exe + root/2/test.part2.rar),
        // extract cleanly into their common parent folder (root/test_extracted) without moving source files!
        std::wstring target_parent_dir;
        if (any_cross_dir_sib && siblings.size() >= 2) {
            std::wstring common_dir = common_ancestor_dir(siblings);
            if (is_safe_auto_parent_root(common_dir)) {
                target_parent_dir = common_dir;
            }
        }
        std::wstring out_dir = make_unique_extract_dir(out_base_path, used_out_dirs, target_parent_dir);
        bool extracted_ok = false;
        bool missing_split = false;
        bool pwd_failed = false;
        {
            native::NativeRequest nreq = build_native_request(current, q_item.payload_offset, q_item.payload_ext, siblings);
            if (crc_paired_7z && siblings.size() >= 2) {
                nreq.format = native::NativeFormat::SevenZip;
                nreq.primary_path = siblings[0];
                nreq.payload_offset = q_item.payload_offset;
                nreq.volume_paths = siblings;
            }
            bool zero_copy_native = (nreq.format == native::NativeFormat::Zip ||
                                     nreq.format == native::NativeFormat::SevenZip ||
                                     nreq.format == native::NativeFormat::Tar ||
                                     nreq.format == native::NativeFormat::Gzip ||
                                     nreq.format == native::NativeFormat::Bzip2 ||
                                     nreq.format == native::NativeFormat::Xz ||
                                     nreq.format == native::NativeFormat::Zstd);

            NativeDispatchOutcome outcome = NativeDispatchOutcome::FallbackToBz;
            std::unique_ptr<StagedArchiveContext> shared_staged;

            if (zero_copy_native) {
                if (q_item.payload_offset > 0 && nreq.volume_paths.size() > 1) {
                    logger.log(L"  [INFO] Zero-copy virtual multi-volume native stream (" + std::to_wstring(nreq.volume_paths.size()) +
                               L" parts @ offset " + std::to_wstring(q_item.payload_offset) + L" bytes)");
                } else if (q_item.payload_offset > 0) {
                    logger.log(L"  [INFO] Zero-copy native stream @ offset " + std::to_wstring(q_item.payload_offset) + L" bytes");
                } else if (nreq.volume_paths.size() > 1) {
                    logger.log(L"  [INFO] Virtual multi-volume native stream (" + std::to_wstring(nreq.volume_paths.size()) + L" parts)");
                }
                outcome = unlock_and_extract_native(nreq, current, out_dir, pwd_store, parallel_workers, logger, last_pwd, &missing_split);
            } else if (nreq.format == native::NativeFormat::Rar) {
                // UnRAR natively opens SFX/disguised archives with offset < 4 MiB AND resolves cross-directory /
                // obfuscated sibling volumes directly in-place via UCM_CHANGEVOLUMEW (zero moves, zero hardlinks!).
                // Only slice when payload_offset >= 4 MiB - 64 (or non-split cover media > 0 bytes).
                bool direct_rar = (q_item.payload_offset == 0) ||
                                  (q_item.payload_offset < (4ULL * 1024 * 1024 - 64ULL) &&
                                   (iequals_ascii(path_ext(current), L".exe") || !nreq.named_volumes.empty() ||
                                    cur_vi.is_explicit_volume || cur_has_loose));
                if (direct_rar) {
                    if (q_item.payload_offset > 0) {
                        logger.log(L"  [INFO] Direct native RAR SFX stream @ offset " + std::to_wstring(q_item.payload_offset) + L" bytes");
                    } else if (!nreq.named_volumes.empty()) {
                        logger.log(L"  [INFO] Direct native RAR multi-volume stream (" + std::to_wstring(nreq.named_volumes.size() + 1) + L" parts)");
                    }
                    outcome = unlock_and_extract_native(nreq, current, out_dir, pwd_store, parallel_workers, logger, last_pwd, &missing_split);
                } else {
                    shared_staged = std::make_unique<StagedArchiveContext>(current, q_item.payload_offset, q_item.payload_ext, siblings);
                    if (!shared_staged->ok()) {
                        logger.log(L"  [FAIL] Failed to stage RAR payload/volumes (disk space or file lock error).");
                        outcome = NativeDispatchOutcome::Failed;
                    } else {
                        const std::wstring& eff_path = shared_staged->effective_path();
                        if (eff_path != current) {
                            if (q_item.payload_offset > 0) {
                                logger.log(L"  [INFO] Sliced embedded payload @ offset " + std::to_wstring(q_item.payload_offset) + L" bytes");
                            } else {
                                logger.log(L"  [INFO] Staged split volume -> " + path_filename(eff_path));
                            }
                        }
                        nreq.primary_path = eff_path;
                        nreq.payload_offset = 0;
                        outcome = unlock_and_extract_native(nreq, current, out_dir, pwd_store, parallel_workers, logger, last_pwd, &missing_split);
                    }
                }
            }

            if (outcome == NativeDispatchOutcome::Extracted) {
                extracted_ok = true;
            } else if (outcome == NativeDispatchOutcome::PasswordFailed) {
                pwd_failed = true;
            } else if (outcome == NativeDispatchOutcome::FallbackToBz) {
                if (!bz_path.empty()) {
                    bool tried_direct_zip = false;
                    bool should_try_staged = true;
                    if (nreq.format == native::NativeFormat::Zip && q_item.payload_offset > 0 &&
                        !probe_with_bandizip(bz_path, current).empty()) {
                        // Bandizip recognized the polyglot MP4+ZIP directly without slicing (preserving
                        // absolute offsets when CD offsets include cover media size). Only slice if bz
                        // hits an OpenFailed error — never slice/re-prompt on wrong/skipped password!
                        logger.log(L"  [INFO] Trying Bandizip fallback directly on container-embedded ZIP...");
                        tried_direct_zip = true;
                        BzExtractOutcome direct_out = unlock_and_extract_bz(
                            bz_path, current, current, out_dir, pwd_store, parallel_workers, logger, last_pwd
                        );
                        extracted_ok = (direct_out == BzExtractOutcome::Extracted);
                        if (direct_out == BzExtractOutcome::PasswordFailed) pwd_failed = true;
                        should_try_staged = (direct_out == BzExtractOutcome::OpenFailed);
                    }
                    if (!extracted_ok && should_try_staged && !g_cancel_requested.load(std::memory_order_relaxed)) {
                        if (!shared_staged) {
                            bool is_ord_7z = (nreq.format == native::NativeFormat::SevenZip && nreq.volume_paths.size() > 1);
                            const auto& stage_sibs = is_ord_7z ? nreq.volume_paths : siblings;
                            shared_staged = std::make_unique<StagedArchiveContext>(
                                current, q_item.payload_offset, q_item.payload_ext, stage_sibs,
                                is_ord_7z && (crc_paired_7z || q_item.payload_offset > 0)
                            );
                            if (shared_staged->ok()) {
                                const std::wstring& eff_path = shared_staged->effective_path();
                                if (eff_path != current) {
                                    if (q_item.payload_offset > 0) {
                                        logger.log(L"  [INFO] Sliced embedded payload @ offset " + std::to_wstring(q_item.payload_offset) + L" bytes");
                                    } else {
                                        logger.log(L"  [INFO] Staged split volume -> " + path_filename(eff_path));
                                    }
                                }
                            }
                        }
                        if (!shared_staged->ok()) {
                            logger.log(L"  [FAIL] Failed to stage archive for Bandizip fallback.");
                            extracted_ok = false;
                        } else if (!tried_direct_zip || shared_staged->effective_path() != current) {
                            BzExtractOutcome staged_out = unlock_and_extract_bz(
                                bz_path, shared_staged->effective_path(), current, out_dir, pwd_store, parallel_workers, logger, last_pwd
                            );
                            extracted_ok = (staged_out == BzExtractOutcome::Extracted);
                            if (staged_out == BzExtractOutcome::PasswordFailed) pwd_failed = true;
                        }
                    }
                } else {
                    logger.log(L"  [FAIL] Format requires external Bandizip (bz.exe) fallback, which is unavailable.");
                    extracted_ok = false;
                }
            }
        }

        if (g_cancel_requested.load(std::memory_order_relaxed)) {
            if (!extracted_ok && dir_exists(out_dir)) remove_dir_recursive_retry(out_dir);
            logger.log(L"[CANCEL] Interrupted by user.");
            break;
        }

        // Post-failure deferral: if extraction failed due to a missing split volume (NOT wrong/skipped password!),
        // release out_dir and retry after remaining queued archives finish!
        if (!extracted_ok && !pwd_failed && !queue.empty() && q_item.deferred_at_extracted != stat_extracted && q_item.post_retry_count < 4 &&
            (missing_split || cur_vi.is_explicit_volume || cur_has_loose) &&
            queue_has_ready_work()) {
            if (dir_exists(out_dir)) remove_dir_recursive_retry(out_dir);
            used_out_dirs.erase(to_lower_win32(out_dir));
            logger.log(L"  [DEFER] Missing split volume(s); will retry after remaining queued archives extract.");
            q_item.deferred_at_extracted = stat_extracted;
            ++q_item.post_retry_count;
            queue.push_back(std::move(q_item));
            continue;
        }

        done.insert(cur_key);
        for (const auto& sib : siblings) {
            done.insert(to_lower_win32(path_full(sib)));
        }

        if (!extracted_ok) {
            if (dir_exists(out_dir)) remove_dir_recursive_retry(out_dir);
            logger.log(L"  [FAIL] could not extract. Marking done.");
            ++stat_failed;
            continue;
        }

        ++stat_extracted;
        std::wstring next_scope = (q_item.scope_root.empty() || !is_path_within(out_dir, q_item.scope_root))
            ? out_dir
            : q_item.scope_root;
        std::wstring next_origin = q_item.origin_dir.empty() ? path_parent(current) : q_item.origin_dir;
        logger.log(L"  [SCAN] analyzing output dir...");
        ScanResult sr = scan_directory(out_dir, max_files, min_archive_size, bz_path, false);
        for (const auto& g : sr.gathered) {
            logger.log(L"    + paired split volume: " + g);
        }

        if (sr.photo_album_fast_skip) {
            ++stat_albums;
            logger.log(
                L"  [SKIP] album/collection detected (" + std::to_wstring(sr.media_count) +
                L" media / " + std::to_wstring(sr.logical_count) + L" logical files, no archives)."
            );
            continue;
        }

        logger.log(
            L"  [INFO] logical files: " + std::to_wstring(sr.logical_count) +
            L" | skipped small: " + std::to_wstring(sr.skipped_small) +
            L" | skipped office/app: " + std::to_wstring(sr.skipped_office)
        );
        for (const auto& hit : sr.archives) {
            std::wstring arc_key = to_lower_win32(hit.path);
            if (!done.contains(arc_key) && queued.insert(arc_key).second) {
                queue.push_back({hit.path, next_scope, next_origin, q_item.depth + 1, hit.payload_offset, hit.payload_ext, hit.reason});
                logger.log(L"    + queued [" + hit.reason + L"]: " + hit.path);
            } else {
                logger.log(L"    - already queued/done: " + hit.path);
            }
        }
    }

    double elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    wchar_t done_buf[256]{};
    swprintf_s(done_buf, L"[DONE] All nested archives processed in %.2fs (Extracted: %d | Albums: %d | Failed: %d).",
               elapsed, stat_extracted, stat_albums, stat_failed);
    logger.log(L"");
    logger.log(done_buf);
    return stat_failed == 0;
}

// ====================================================================
// CLI Argument Parser
// ====================================================================
struct CliOptions {
    std::vector<std::wstring> targets;
    std::wstring scan_only_dir;
    std::wstring pwd_file;
    std::wstring log_dir;
    std::wstring bz_path;
    std::wstring cli_error;
    int max_files = -1;
    int min_mb = -1;
    int max_depth = -1;
    int workers = -1;
    bool show_help = false;
    bool show_version = false;
    bool no_bz = false;
};

CliOptions parse_cli(int argc, wchar_t* argv[]) {
    CliOptions opts;
    bool end_flags = false;
    auto need_val = [&](const std::wstring& flag, int& i) -> bool {
        if (i + 1 >= argc) {
            if (opts.cli_error.empty()) opts.cli_error = L"Missing value for option: " + flag;
            return false;
        }
        return true;
    };
    for (int i = 1; i < argc; ++i) {
        std::wstring arg = argv[i];
        if (!end_flags && arg == L"--") {
            end_flags = true;
            continue;
        }
        if (!end_flags) {
            if (arg == L"-h" || arg == L"--help") {
                opts.show_help = true;
                continue;
            }
            if (arg == L"-v" || arg == L"--version") {
                opts.show_version = true;
                continue;
            }
            if (arg == L"--no-bz") {
                opts.no_bz = true;
                continue;
            }
            if (arg == L"--scan-only") {
                if (need_val(arg, i)) opts.scan_only_dir = argv[++i];
                continue;
            }
            if (arg == L"--pwd-file") {
                if (need_val(arg, i)) opts.pwd_file = argv[++i];
                continue;
            }
            if (arg == L"--log-dir") {
                if (need_val(arg, i)) opts.log_dir = argv[++i];
                continue;
            }
            if (arg == L"--bz") {
                if (need_val(arg, i)) opts.bz_path = argv[++i];
                continue;
            }
            if (arg == L"--max-files") {
                if (need_val(arg, i)) { try { opts.max_files = std::stoi(argv[++i]); } catch (...) {} }
                continue;
            }
            if (arg == L"--min-mb") {
                if (need_val(arg, i)) { try { opts.min_mb = std::stoi(argv[++i]); } catch (...) {} }
                continue;
            }
            if (arg == L"--max-depth") {
                if (need_val(arg, i)) { try { opts.max_depth = std::stoi(argv[++i]); } catch (...) {} }
                continue;
            }
            if (arg == L"--workers") {
                if (need_val(arg, i)) { try { opts.workers = std::stoi(argv[++i]); } catch (...) {} }
                continue;
            }
        }
        opts.targets.push_back(std::move(arg));
    }
    return opts;
}

}  // namespace autozip

int wmain(int argc, wchar_t* argv[]) {
    using namespace autozip;

    enable_windows_ansi();
    SetConsoleCtrlHandler(console_ctrl_handler, TRUE);
    SetConsoleTitleW(L"AUTO_ZIP v4.3 (Native In-Process C++20 Engine)");
    native::init_native_engines();

    CliOptions opts = parse_cli(argc, argv);
    if (!opts.cli_error.empty()) {
        write_stdout_line(L"[ERROR] " + opts.cli_error, nullptr);
        return 1;
    }
    if (opts.show_help) {
        write_stdout_line(L"AUTO_ZIP v4.3 - Standalone Native Win64 Recursive & Disguised Archive Extractor", nullptr);
        write_stdout_line(L"Built-in engines: ZIP/ZIP64 (libdeflate), 7z (7-Zip), RAR4/RAR5 (UnRAR), TAR/GZ/BZ2/XZ/ZSTD", nullptr);
        write_stdout_line(L"Usage: AUTO_ZIP.exe [-v|--version] [--no-bz] [--scan-only DIR] [--pwd-file PATH] [--log-dir DIR] [--bz PATH] [--max-files N] [--min-mb N] [--max-depth N] [--workers N] [targets...]", nullptr);
        return 0;
    }
    if (opts.show_version) {
        write_stdout_line(L"AUTO_ZIP v4.3", nullptr);
        return 0;
    }

    std::wstring exe_dir = get_exe_dir();
    std::wstring script_dir = trim_ws_and_quotes(get_env_var(L"SCRIPTDIR"));
    if (script_dir.empty()) script_dir = exe_dir;
    script_dir = path_full(script_dir);

    std::wstring bz_cli = trim_ws_and_quotes(opts.bz_path);
    std::wstring bz_path;
    std::wstring bz_warn;
    if (!opts.no_bz) {
        if (!bz_cli.empty()) {
            if (file_exists(bz_cli)) {
                bz_path = path_full(bz_cli);
            } else {
                bz_warn = L"[WARN] Specified Bandizip executable not found: " + bz_cli + L" (continuing in standalone native mode)";
            }
        } else {
            bz_path = find_bandizip_exe(exe_dir);
        }
    }

    std::wstring pwd_file = trim_ws_and_quotes(opts.pwd_file);
    if (pwd_file.empty()) pwd_file = trim_ws_and_quotes(get_env_var(L"PWDFILE"));
    if (pwd_file.empty()) pwd_file = path_join(script_dir, L"passwords.txt");
    pwd_file = path_full(pwd_file);

    std::wstring log_dir = trim_ws_and_quotes(opts.log_dir);
    if (log_dir.empty()) log_dir = trim_ws_and_quotes(get_env_var(L"LOGDIR"));
    if (log_dir.empty()) log_dir = path_join(script_dir, L"logs");
    log_dir = path_full(log_dir);

    int max_files = (opts.max_files >= 0) ? opts.max_files : get_env_int(L"MAXFILES", 10);
    int min_mb = (opts.min_mb >= 0) ? opts.min_mb : get_env_int(L"MINARCHSIZE_MB", 10);
    int max_depth = (opts.max_depth >= 0) ? opts.max_depth : get_env_int(L"MAX_DEPTH", 15);
    int workers = (opts.workers >= 0) ? opts.workers : get_env_int(L"PARALLEL_WORKERS", 8);
    if (max_files < 1) max_files = 1;
    if (min_mb < 0) min_mb = 0;
    if (max_depth < 0) max_depth = 0;
    if (workers < 1) workers = 1;
    uint64_t min_archive_size = static_cast<uint64_t>(min_mb) * 1048576ULL;

    if (!opts.scan_only_dir.empty()) {
        if (!bz_warn.empty()) write_stdout_line(bz_warn, nullptr);
        std::wstring scan_dir = path_full(opts.scan_only_dir);
        if (!dir_exists(scan_dir)) {
            write_stdout_line(L"[ERROR] Scan directory not found: " + scan_dir, nullptr);
            return 1;
        }
        ScanResult sr = scan_directory(scan_dir, max_files, min_archive_size, bz_path, false);
        write_stdout_line(L"LOGICAL_COUNT=" + std::to_wstring(sr.logical_count), nullptr);
        write_stdout_line(L"MEDIA_COUNT=" + std::to_wstring(sr.media_count), nullptr);
        write_stdout_line(std::wstring(L"PHOTO_ALBUM=") + (sr.photo_album_fast_skip ? L"1" : L"0"), nullptr);
        write_stdout_line(L"SKIPPED_SMALL=" + std::to_wstring(sr.skipped_small), nullptr);
        write_stdout_line(L"SKIPPED_OFFICE=" + std::to_wstring(sr.skipped_office), nullptr);
        for (const auto& g : sr.gathered) write_stdout_line(L"GATHERED=" + g, nullptr);
        for (const auto& a : sr.archives) write_stdout_line(L"ARCHIVE=[" + a.reason + L"] " + a.path, nullptr);
        return 0;
    }

    Logger logger(log_dir, script_dir);
    PasswordStore pwd_store(pwd_file);
    logger.log(L"==== Session started (AUTO_ZIP v4.3 Standalone Native Engine) ====");
    logger.log(L"Script dir : " + script_dir);
    logger.log(L"Engine     : Native In-Process (ZIP/7z/RAR/TAR/GZ/BZ2/XZ/ZSTD)");
    logger.log(L"Fallback   : " + (bz_path.empty() ? std::wstring(L"none (standalone mode)") : bz_path));
    if (!bz_warn.empty()) logger.log(bz_warn);
    logger.log(L"Password   : " + pwd_file);
    logger.log(
        L"MaxFiles   : " + std::to_wstring(max_files) +
        L" | MinArchSz: " + std::to_wstring(min_archive_size) +
        L" bytes | Workers: " + std::to_wstring(workers)
    );

    std::wstring last_pwd;
    bool is_drag_drop = !opts.targets.empty();
    bool any_failure = false;

    while (true) {
        logger.log(L"");
        logger.log(std::wstring(60, L'='));
        std::vector<QueueItem> targets;
        if (is_drag_drop) {
            logger.log(L"Processing " + std::to_wstring(opts.targets.size()) + L" dropped item(s)...");
            bool had_missing = false;
            targets = expand_initial_targets(opts.targets, bz_path, logger, &had_missing);
            if (had_missing) any_failure = true;
            if (targets.empty()) {
                logger.log(L"No valid archives found in dropped items. Exiting.");
                break;
            }
        } else {
            logger.log(L"Select top-level file(s). Click Cancel to exit.");
            auto picked = pick_files_dialog();
            if (picked.empty()) {
                logger.log(L"No file selected. Exiting.");
                break;
            }
            targets = expand_initial_targets(picked, bz_path, logger);
        }

        if (!run_batch(targets, bz_path, pwd_store, max_files, min_archive_size, max_depth, workers, logger, last_pwd)) {
            any_failure = true;
        }
        if (is_drag_drop || g_cancel_requested.load(std::memory_order_relaxed)) break;
    }

    logger.log(L"==== Session ended ====");
    return (g_cancel_requested.load(std::memory_order_relaxed) || (is_drag_drop && any_failure)) ? 1 : 0;
}
