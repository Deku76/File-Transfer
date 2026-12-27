// FileDock - a small HTTPS file-transfer server for Windows, in one source file.
//
// Uses only components built into Windows: Winsock (network), SChannel (TLS),
// CNG (hashing, random numbers, keys) and CryptoAPI (certificates).
//
// Build:  open FileDock.sln, choose Release | x64, Build Solution.
//    or:  cl /std:c++17 /EHsc /O2 /MT /W4 /utf-8 /DUNICODE /D_UNICODE main.cpp
// Run:    put FileDock.exe in the folder to share and start it (--help lists options)

#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#define SECURITY_WIN32
#define SCHANNEL_USE_BLACKLISTS  // enables SCH_CREDENTIALS, needed for TLS 1.3

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <ncrypt.h>
#include <subauth.h>
#include <security.h>
#include <schannel.h>
#include <conio.h>
#include <io.h>

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <deque>
#include <filesystem>
#include <iostream>
#include <map>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#ifdef _MSC_VER
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "ncrypt.lib")
#pragma comment(lib, "secur32.lib")
#pragma comment(lib, "normaliz.lib")
#endif

namespace fs = std::filesystem;
using std::string;
using std::wstring;
using u64 = unsigned long long;

// ---------------------------------------------------------------- settings

struct Settings {
    int port = 443;
    bool localOnly = false;
    u64 maxFile = 3ull << 30;      // per upload: 3 GB
    u64 keepFree = 1ull << 30;     // refuse uploads that would leave less disk space
    bool allowDelete = false;
    wstring certThumbprint;        // empty: create a self-signed test certificate
    fs::path share;                // the folder people see (default: where the .exe is)
    fs::path root;                 // private: users and the audit log
    wstring shareReal, rootReal, exeReal;  // the same places as full, resolved paths
} g;

constexpr u64 SESSION_IDLE_MS = 30ull * 60 * 1000;
constexpr u64 SESSION_MAX_MS = 8ull * 3600 * 1000;
constexpr u64 LOGIN_WINDOW_MS = 5ull * 60 * 1000;
constexpr size_t LOGINS_PER_IP = 10;
constexpr size_t LOGINS_PER_USER = 30;
constexpr size_t REQUESTS_PER_MINUTE = 300;
constexpr size_t UPLOADS_PER_MINUTE = 30;
constexpr int MAX_CONNECTIONS = 128;
constexpr int MAX_CONNECTIONS_PER_IP = 32;
constexpr DWORD IO_TIMEOUT_MS = 30000;
constexpr u64 HEADER_DEADLINE_MS = 15000;
constexpr size_t MAX_HEADER = 16 * 1024;
constexpr size_t MAX_FORM = 8 * 1024;
constexpr size_t MIN_PASSWORD = 12;
constexpr ULONG PBKDF2_ROUNDS = 600000;
constexpr u64 AUDIT_ROTATE_BYTES = 20ull << 20;
constexpr int AUDIT_KEEP = 10;

const wchar_t* STAGING_NAME = L".filedock-staging";
// Inside the shared folder, so that finished uploads can be moved instantly.
fs::path stagingDir() { return g.share / STAGING_NAME; }
fs::path usersFile() { return g.root / L"users.txt"; }
fs::path auditFile() { return g.root / L"audit.jsonl"; }

// ---------------------------------------------------------------- helpers

struct Error : std::runtime_error {  // fatal startup problem, shown to the operator
    using std::runtime_error::runtime_error;
};
struct HttpError {  // sent to the client
    int status;
    string message;
};
struct Disconnected {};

// Runs a cleanup function at the end of a scope.
template <class F> struct Defer {
    F f;
    explicit Defer(F fn) : f(fn) {}
    ~Defer() { f(); }
    Defer(const Defer&) = delete;
    Defer& operator=(const Defer&) = delete;
};

string utf8(const wstring& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    string s(n, 0);
    WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), &s[0], n, nullptr, nullptr);
    return s;
}

wstring wide(const string& s, bool strict = false) {
    if (s.empty()) return {};
    DWORD flags = strict ? MB_ERR_INVALID_CHARS : 0;
    int n = MultiByteToWideChar(CP_UTF8, flags, s.data(), (int)s.size(), nullptr, 0);
    if (n <= 0) throw HttpError{400, "Text is not valid UTF-8"};
    wstring w(n, 0);
    MultiByteToWideChar(CP_UTF8, flags, s.data(), (int)s.size(), &w[0], n);
    return w;
}

string lower(string s) {
    for (char& c : s)
        if (c >= 'A' && c <= 'Z') c += 32;
    return s;
}

string trim(const string& s) {
    size_t a = s.find_first_not_of(" \t"), b = s.find_last_not_of(" \t");
    return a == string::npos ? "" : s.substr(a, b - a + 1);
}

string hex(const BYTE* p, size_t n) {
    static const char* digits = "0123456789abcdef";
    string s;
    for (size_t i = 0; i < n; i++) {
        s += digits[p[i] >> 4];
        s += digits[p[i] & 15];
    }
    return s;
}

int hexDigit(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

std::vector<BYTE> unhex(const string& s) {
    std::vector<BYTE> out;
    for (size_t i = 0; i + 1 < s.size(); i += 2) {
        int a = hexDigit(s[i]), b = hexDigit(s[i + 1]);
        if (a < 0 || b < 0) return {};
        out.push_back((BYTE)(a * 16 + b));
    }
    return out;
}

string urlDecode(const string& s, bool plusIsSpace) {
    string out;
    for (size_t i = 0; i < s.size(); i++) {
        if (s[i] == '%') {
            int a = i + 2 < s.size() ? hexDigit(s[i + 1]) : -1;
            int b = i + 2 < s.size() ? hexDigit(s[i + 2]) : -1;
            if (a < 0 || b < 0) throw HttpError{400, "Malformed URL encoding"};
            out += (char)(a * 16 + b);
            i += 2;
        } else {
            out += (plusIsSpace && s[i] == '+') ? ' ' : s[i];
        }
    }
    return out;
}

string urlEncode(const string& s) {
    string out;
    for (unsigned char c : s) {
        if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            c == '-' || c == '_' || c == '.' || c == '~') {
            out += (char)c;
        } else {
            char b[4];
            snprintf(b, sizeof b, "%%%02X", c);
            out += b;
        }
    }
    return out;
}

std::map<string, string> parseQuery(const string& s) {
    std::map<string, string> out;
    for (size_t i = 0; i <= s.size();) {
        size_t end = std::min(s.find('&', i), s.size());
        string pair = s.substr(i, end - i);
        size_t eq = pair.find('=');
        if (eq != string::npos)
            out.emplace(urlDecode(pair.substr(0, eq), true), urlDecode(pair.substr(eq + 1), true));
        i = end + 1;
    }
    return out;
}

string htmlEscape(const string& s) {
    string out;
    for (char c : s) {
        switch (c) {
            case '&': out += "&amp;"; break;
            case '<': out += "&lt;"; break;
            case '>': out += "&gt;"; break;
            case '"': out += "&quot;"; break;
            case '\'': out += "&#39;"; break;
            default: out += c;
        }
    }
    return out;
}

// Pure-ASCII output, so names cannot forge log lines or send console codes.
string jsonString(const string& s) {
    string out = "\"";
    for (wchar_t c : wide(s)) {
        if (c == L'"' || c == L'\\') {
            out += '\\';
            out += (char)c;
        } else if (c >= 32 && c < 127) {
            out += (char)c;
        } else {
            char b[8];
            snprintf(b, sizeof b, "\\u%04x", (unsigned)c);
            out += b;
        }
    }
    return out + "\"";
}

string formatSize(u64 n) {
    const char* units[] = {"B", "KB", "MB", "GB", "TB"};
    double v = (double)n;
    int u = 0;
    while (v >= 1024 && u < 4) {
        v /= 1024;
        u++;
    }
    char b[32];
    snprintf(b, sizeof b, u ? "%.1f %s" : "%.0f %s", v, units[u]);
    return b;
}

bool sameSecret(const string& a, const string& b) {  // constant time
    if (a.size() != b.size()) return false;
    unsigned char diff = 0;
    for (size_t i = 0; i < a.size(); i++) diff |= (unsigned char)(a[i] ^ b[i]);
    return diff == 0;
}

// ---------------------------------------------------------------- crypto

string randomHex(size_t bytes) {
    std::vector<BYTE> b(bytes);
    if (BCryptGenRandom(nullptr, b.data(), (ULONG)bytes, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0)
        throw std::runtime_error("random number generator failed");
    return hex(b.data(), b.size());
}

class Sha256 {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE h = nullptr;

public:
    Sha256() {
        if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0 ||
            BCryptCreateHash(alg, &h, nullptr, 0, nullptr, 0, 0) != 0)
            throw std::runtime_error("SHA-256 is unavailable");
    }
    ~Sha256() {
        if (h) BCryptDestroyHash(h);
        if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    }
    Sha256(const Sha256&) = delete;
    Sha256& operator=(const Sha256&) = delete;
    void add(const void* p, size_t n) {
        if (BCryptHashData(h, (PUCHAR)p, (ULONG)n, 0) != 0)
            throw std::runtime_error("hashing failed");
    }
    string finish() {
        BYTE out[32];
        if (BCryptFinishHash(h, out, sizeof out, 0) != 0)
            throw std::runtime_error("hashing failed");
        return hex(out, sizeof out);
    }
};

string pbkdf2(const string& password, const string& saltHex, ULONG rounds) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr,
                                    BCRYPT_ALG_HANDLE_HMAC_FLAG) != 0)
        throw std::runtime_error("HMAC is unavailable");
    std::vector<BYTE> salt = unhex(saltHex);
    BYTE out[32];
    NTSTATUS status = BCryptDeriveKeyPBKDF2(alg, (PUCHAR)password.data(), (ULONG)password.size(),
                                            salt.data(), (ULONG)salt.size(), rounds, out,
                                            sizeof out, 0);
    BCryptCloseAlgorithmProvider(alg, 0);
    if (status != 0) throw std::runtime_error("password hashing failed");
    return hex(out, sizeof out);
}

// ---------------------------------------------------------------- audit log

string timestamp() {
    SYSTEMTIME t;
    GetSystemTime(&t);
    char b[40];
    snprintf(b, sizeof b, "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ", t.wYear, t.wMonth, t.wDay,
             t.wHour, t.wMinute, t.wSecond, t.wMilliseconds);
    return b;
}

using Fields = std::vector<std::pair<string, string>>;
std::mutex auditLock;

// One JSON object per line. Each entry is also shown in the console.
void audit(const string& event, const string& outcome, const Fields& fields = {}) {
    string line = "{\"ts\":\"" + timestamp() + "\",\"event\":" + jsonString(event) +
                  ",\"outcome\":" + jsonString(outcome);
    string shown = timestamp().substr(11, 8) + "  " + event + " " + outcome;
    for (const auto& f : fields) {
        string value = jsonString(f.second.substr(0, 600));
        line += ",\"" + f.first + "\":" + value;
        if (f.first != "sha256") shown += "  " + f.first + "=" + value;
    }
    line += "}\n";

    std::lock_guard<std::mutex> hold(auditLock);
    std::error_code ec;
    if (fs::file_size(auditFile(), ec) > AUDIT_ROTATE_BYTES && !ec) {
        auto numbered = [](int i) { return g.root / (L"audit." + std::to_wstring(i) + L".jsonl"); };
        for (int i = AUDIT_KEEP - 1; i >= 1; i--)
            MoveFileExW(numbered(i).c_str(), numbered(i + 1).c_str(), MOVEFILE_REPLACE_EXISTING);
        MoveFileExW(auditFile().c_str(), numbered(1).c_str(), MOVEFILE_REPLACE_EXISTING);
    }
    HANDLE f = CreateFileW(auditFile().c_str(), FILE_APPEND_DATA, FILE_SHARE_READ, nullptr,
                           OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    DWORD written = 0;
    bool ok = f != INVALID_HANDLE_VALUE &&
              WriteFile(f, line.data(), (DWORD)line.size(), &written, nullptr) &&
              written == line.size();
    if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    if (!ok) shown += "  [WARNING: could not write the audit log]";
    puts(shown.c_str());
    fflush(stdout);
}

// ---------------------------------------------------------------- rate limits

class RateLimiter {
    size_t limit;
    u64 window;
    u64 nextSweep = 0;
    std::mutex lock;
    std::map<string, std::deque<u64>> hits;

public:
    RateLimiter(size_t max, u64 windowMs) : limit(max), window(windowMs) {}
    bool allow(const string& key) {
        std::lock_guard<std::mutex> hold(lock);
        u64 now = GetTickCount64();
        if (now >= nextSweep) {
            for (auto it = hits.begin(); it != hits.end();)
                it = it->second.empty() || now - it->second.back() > window ? hits.erase(it) : ++it;
            nextSweep = now + window;
        }
        auto& q = hits[key];
        while (!q.empty() && now - q.front() > window) q.pop_front();
        if (q.size() >= limit) return false;
        q.push_back(now);
        return true;
    }
};

RateLimiter requestLimit(REQUESTS_PER_MINUTE, 60000), uploadLimit(UPLOADS_PER_MINUTE, 60000);
RateLimiter loginIpLimit(LOGINS_PER_IP, LOGIN_WINDOW_MS);
RateLimiter loginUserLimit(LOGINS_PER_USER, LOGIN_WINDOW_MS);
RateLimiter denialLogLimit(5, 60000);  // stops a flood from filling the audit log

// ---------------------------------------------------------------- users and sessions

struct User {
    ULONG rounds = 0;
    string salt, hash;
};
std::mutex usersLock;

// users.txt has one "name:rounds:salt:hash" line per user.
std::map<string, User> loadUsers() {
    std::lock_guard<std::mutex> hold(usersLock);
    std::map<string, User> users;
    FILE* f = _wfopen(usersFile().c_str(), L"rb");
    if (!f) return users;
    char line[512];
    while (fgets(line, sizeof line, f)) {
        string s(line);
        while (!s.empty() && (s.back() == '\n' || s.back() == '\r')) s.pop_back();
        size_t a = s.find(':'), b = s.find(':', a + 1), c = s.find(':', b + 1);
        if (a == string::npos || b == string::npos || c == string::npos) continue;
        User u;
        u.rounds = strtoul(s.substr(a + 1, b - a - 1).c_str(), nullptr, 10);
        u.salt = s.substr(b + 1, c - b - 1);
        u.hash = s.substr(c + 1);
        if (u.rounds && u.hash.size() == 64) users[s.substr(0, a)] = u;
    }
    fclose(f);
    return users;
}

void saveUsers(const std::map<string, User>& users) {
    std::lock_guard<std::mutex> hold(usersLock);
    fs::path temporary = usersFile();
    temporary += L".tmp";
    FILE* f = _wfopen(temporary.c_str(), L"wb");
    if (!f) throw Error("Cannot write " + utf8(temporary.wstring()));
    for (const auto& u : users)
        fprintf(f, "%s:%lu:%s:%s\n", u.first.c_str(), (unsigned long)u.second.rounds,
                u.second.salt.c_str(), u.second.hash.c_str());
    bool ok = !ferror(f);
    ok = fclose(f) == 0 && ok;
    if (!ok || !MoveFileExW(temporary.c_str(), usersFile().c_str(), MOVEFILE_REPLACE_EXISTING))
        throw Error("Cannot save the user list");
}

struct Session {
    string user, passwordHash, csrf;
    u64 created = 0, seen = 0;
};
std::mutex sessionLock;
std::map<string, Session> sessions;

bool sessionExpired(const Session& s, u64 now) {
    return now - s.seen > SESSION_IDLE_MS || now - s.created > SESSION_MAX_MS;
}

string createSession(const string& user, const string& passwordHash) {
    string token = randomHex(32);
    u64 now = GetTickCount64();
    Session s;
    s.user = user;
    s.passwordHash = passwordHash;
    s.csrf = randomHex(32);
    s.created = s.seen = now;
    std::lock_guard<std::mutex> hold(sessionLock);
    for (auto it = sessions.begin(); it != sessions.end();)
        it = sessionExpired(it->second, now) ? sessions.erase(it) : ++it;
    sessions[token] = s;
    return token;
}

bool findSession(const string& token, Session& out) {
    if (token.size() != 64) return false;
    auto users = loadUsers();
    std::lock_guard<std::mutex> hold(sessionLock);
    auto it = sessions.find(token);
    if (it == sessions.end()) return false;
    u64 now = GetTickCount64();
    auto user = users.find(it->second.user);
    // Removing a user or changing the password ends that user's sessions.
    if (sessionExpired(it->second, now) || user == users.end() ||
        user->second.hash != it->second.passwordHash) {
        sessions.erase(it);
        return false;
    }
    it->second.seen = now;
    out = it->second;
    return true;
}

// Call inside a long transfer, so that it does not count as being idle.
class KeepSignedIn {
    string token;
    u64 next = GetTickCount64() + 60000;

public:
    explicit KeepSignedIn(const string& t) : token(t) {}
    void tick() {
        if (GetTickCount64() < next) return;
        next = GetTickCount64() + 60000;
        Session ignored;
        findSession(token, ignored);
    }
};

// ---------------------------------------------------------------- stored files

bool reservedName(const wstring& name) {
    wstring stem = name.substr(0, name.find(L'.'));
    while (!stem.empty() && stem.back() == L' ') stem.pop_back();
    for (wchar_t& c : stem)
        if (c >= L'a' && c <= L'z') c -= 32;
    for (const wchar_t* r : {L"CON", L"PRN", L"AUX", L"NUL", L"CONIN$", L"CONOUT$"})
        if (stem == r) return true;
    if (stem.size() != 4) return false;
    wstring device = stem.substr(0, 3);
    wchar_t n = stem[3];
    return (device == L"COM" || device == L"LPT") &&
           ((n >= L'0' && n <= L'9') || n == 0xB9 || n == 0xB2 || n == 0xB3);
}

// Control characters, plus invisible and right-to-left override characters that
// can disguise a name (for example, making "exe.fdp" look like "pdf.exe").
bool unsafeCharacter(wchar_t c) {
    return c < 32 || (c >= 0x7F && c <= 0x9F) || c == 0xAD || c == 0x061C ||
           (c >= 0x200B && c <= 0x200F) || (c >= 0x2028 && c <= 0x202E) ||
           (c >= 0x2060 && c <= 0x206F) || c == 0xFEFF || (c >= 0xFFF0 && c <= 0xFFFB);
}

wstring shorten(const wstring& name, const wstring& suffix) {
    size_t dot = name.rfind(L'.');
    wstring stem = name, extension;
    if (dot != wstring::npos && dot > 0 && name.size() - dot <= 20) {
        stem = name.substr(0, dot);
        extension = name.substr(dot);
    }
    size_t room = 150 - suffix.size() - extension.size();
    if (stem.size() > room) {
        stem.resize(room);
        if (stem.back() >= 0xD800 && stem.back() <= 0xDBFF) stem.pop_back();  // split pair
    }
    while (!stem.empty() && (stem.back() == L' ' || stem.back() == L'.')) stem.pop_back();
    return stem + suffix + extension;
}

wstring safeFilename(const string& raw) {
    const HttpError bad{400, "That filename is empty or not allowed"};
    wstring in = wide(raw, true);
    if (in.empty() || in.size() > 4096) throw bad;
    wstring norm(in.size() * 3 + 16, 0);
    int n = NormalizeString(NormalizationC, in.data(), (int)in.size(), &norm[0], (int)norm.size());
    if (n <= 0) throw bad;
    norm.resize(n);

    size_t slash = norm.find_last_of(L"/\\");  // drop any folder part
    if (slash != wstring::npos) norm.erase(0, slash + 1);
    wstring name;
    for (wchar_t c : norm) {
        if (unsafeCharacter(c)) continue;
        name += wcschr(L"<>:\"|?*%", c) ? L'_' : c;  // ':' would open an alternate data stream
    }
    size_t a = name.find_first_not_of(L" ."), b = name.find_last_not_of(L" .");
    if (a == wstring::npos) throw bad;
    name = shorten(name.substr(a, b - a + 1), L"");
    return reservedName(name) ? L"_" + name : name;
}

// The full path with links, short names and letter case resolved. Empty on failure.
wstring realPath(const fs::path& path) {
    HANDLE h = CreateFileW(path.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                           OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h == INVALID_HANDLE_VALUE) return L"";
    wstring out(32768, 0);
    DWORD n = GetFinalPathNameByHandleW(h, &out[0], (DWORD)out.size(), FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    CloseHandle(h);
    out.resize(n < out.size() ? n : 0);
    return out;
}

bool sameText(const wstring& a, const wstring& b) {
    return CompareStringOrdinal(a.c_str(), (int)a.size(), b.c_str(), (int)b.size(), TRUE) == CSTR_EQUAL;
}

bool isInside(const wstring& path, const wstring& folder) {  // or is the folder itself
    if (folder.empty() || path.size() < folder.size() || !sameText(path.substr(0, folder.size()), folder)) return false;
    return path.size() == folder.size() || folder.back() == L'\\' || path[folder.size()] == L'\\';
}

// Hidden and system items, links to elsewhere, and FileDock's own data stay private.
bool isPrivate(const fs::path& path, DWORD attributes) {
    if (attributes & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_REPARSE_POINT)) return true;
    wstring real = realPath(path);
    return !isInside(real, g.shareReal) || isInside(real, g.rootReal) || sameText(real, g.exeReal) ||
           sameText(path.filename().wstring(), STAGING_NAME);
}

struct Entry {
    wstring name;
    bool folder;
    u64 size;
    FILETIME modified;
};

std::vector<Entry> listFolder(const fs::path& folder) {
    std::vector<Entry> entries;
    WIN32_FIND_DATAW d;
    HANDLE h = FindFirstFileW((folder / L"*").c_str(), &d);
    if (h == INVALID_HANDLE_VALUE) return entries;
    do {
        wstring name = d.cFileName;
        if (name == L"." || name == L".." || isPrivate(folder / name, d.dwFileAttributes)) continue;
        entries.push_back({name, (d.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0,
                           ((u64)d.nFileSizeHigh << 32) | d.nFileSizeLow, d.ftLastWriteTime});
    } while (FindNextFileW(h, &d));
    FindClose(h);
    std::sort(entries.begin(), entries.end(), [](const Entry& x, const Entry& y) {
        if (x.folder != y.folder) return x.folder;
        return CompareStringOrdinal(x.name.c_str(), -1, y.name.c_str(), -1, TRUE) == CSTR_LESS_THAN;
    });
    return entries;
}

// Turns "Reports/2026/a.pdf" into a path inside the shared folder. Every step
// must be an ordinary, visible item, so a request can never leave that folder.
fs::path resolvePath(const string& relative, bool wantFolder) {
    const HttpError missing{404, wantFolder ? "Folder not found" : "File not found"};
    if (!relative.empty() && relative.back() == '/') throw missing;
    wstring rest = wide(relative, true);
    fs::path path = g.share;
    bool folder = true;
    while (!rest.empty()) {
        size_t slash = rest.find(L'/');
        wstring part = rest.substr(0, slash);
        rest = slash == wstring::npos ? L"" : rest.substr(slash + 1);
        if (!folder || part.empty() || part.back() == L'.' || part.back() == L' ' || reservedName(part)) throw missing;
        for (wchar_t c : part)
            if (c < 32 || wcschr(L"<>:\"\\|?*", c)) throw missing;
        path /= part;
        DWORD attributes = GetFileAttributesW(path.c_str());
        if (attributes == INVALID_FILE_ATTRIBUTES || isPrivate(path, attributes)) throw missing;
        folder = (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    }
    if (folder != wantFolder) throw missing;
    return path;
}

std::mutex quotaLock;
u64 quotaReserved = 0;

void reserveSpace(u64 size) {
    if (size > g.maxFile)
        throw HttpError{413, "File exceeds the " + formatSize(g.maxFile) + " limit"};
    std::lock_guard<std::mutex> hold(quotaLock);
    ULARGE_INTEGER available;
    if (GetDiskFreeSpaceExW(g.share.c_str(), &available, nullptr, nullptr) &&
        size + quotaReserved + g.keepFree > available.QuadPart)
        throw HttpError{507, "The server's disk is too full for this file"};
    quotaReserved += size;
}

void releaseSpace(u64 size) {
    std::lock_guard<std::mutex> hold(quotaLock);
    quotaReserved -= size;
}

// ---------------------------------------------------------------- TLS connection

CredHandle tlsCredential;

class Connection {
    SOCKET socket;
    CtxtHandle context{};
    bool hasContext = false;
    SecPkgContext_StreamSizes sizes{};
    std::vector<char> encrypted;  // received, not yet decrypted
    string plain;                 // decrypted, not yet consumed
    u64 deadline = 0;             // 0 = no overall limit

    void receive() {
        char buffer[65536];
        if (deadline && GetTickCount64() > deadline) throw Disconnected{};
        int n = recv(socket, buffer, sizeof buffer, 0);
        if (n <= 0) throw Disconnected{};
        encrypted.insert(encrypted.end(), buffer, buffer + n);
    }
    void sendRaw(const char* p, size_t n) {
        while (n) {
            int sent = ::send(socket, p, (int)std::min<size_t>(n, 1 << 20), 0);
            if (sent <= 0) throw Disconnected{};
            p += sent;
            n -= sent;
        }
    }
    void keepExtra(const SecBuffer* buffers, int count) {
        size_t extra = 0;
        for (int i = 0; i < count; i++)
            if (buffers[i].BufferType == SECBUFFER_EXTRA) extra = buffers[i].cbBuffer;
        encrypted.erase(encrypted.begin(), encrypted.end() - extra);
    }

public:
    string ip;
    Connection(SOCKET s, const string& address) : socket(s), ip(address) {
        for (int option : {SO_RCVTIMEO, SO_SNDTIMEO})
            setsockopt(s, SOL_SOCKET, option, (const char*)&IO_TIMEOUT_MS, sizeof IO_TIMEOUT_MS);
    }
    ~Connection() {
        if (hasContext) DeleteSecurityContext(&context);
        closesocket(socket);
    }
    Connection(const Connection&) = delete;
    Connection& operator=(const Connection&) = delete;

    void setDeadline(u64 milliseconds) {
        deadline = milliseconds ? GetTickCount64() + milliseconds : 0;
    }

    void handshake() {
        const DWORD flags = ASC_REQ_SEQUENCE_DETECT | ASC_REQ_REPLAY_DETECT |
                            ASC_REQ_CONFIDENTIALITY | ASC_REQ_ALLOCATE_MEMORY | ASC_REQ_STREAM |
                            ASC_REQ_EXTENDED_ERROR;
        bool needData = true;
        for (;;) {
            if (needData) receive();
            if (encrypted.size() > 128 * 1024) throw Disconnected{};
            if (!hasContext && encrypted[0] != 0x16) {  // not TLS: someone typed http://
                const string help = "This server uses HTTPS. Change http:// to https:// in the address.\n";
                const string reply = "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nConnection: close\r\nContent-Length: " +
                                     std::to_string(help.size()) + "\r\n\r\n" + help;
                sendRaw(reply.data(), reply.size());
                shutdown(socket, SD_SEND);
                throw Disconnected{};
            }
            SecBuffer in[2] = {{(ULONG)encrypted.size(), SECBUFFER_TOKEN, encrypted.data()},
                               {0, SECBUFFER_EMPTY, nullptr}};
            SecBuffer out[1] = {{0, SECBUFFER_TOKEN, nullptr}};
            SecBufferDesc inDesc{SECBUFFER_VERSION, 2, in}, outDesc{SECBUFFER_VERSION, 1, out};
            DWORD attributes = 0;
            SECURITY_STATUS status = AcceptSecurityContext(
                &tlsCredential, hasContext ? &context : nullptr, &inDesc, flags, 0, &context,
                &outDesc, &attributes, nullptr);
            if (status == SEC_E_INCOMPLETE_MESSAGE) {
                needData = true;
                continue;
            }
            if (status == SEC_E_OK || status == SEC_I_CONTINUE_NEEDED) hasContext = true;
            string token((const char*)out[0].pvBuffer, out[0].pvBuffer ? out[0].cbBuffer : 0);
            if (out[0].pvBuffer) FreeContextBuffer(out[0].pvBuffer);
            sendRaw(token.data(), token.size());
            if (status != SEC_E_OK && status != SEC_I_CONTINUE_NEEDED) throw Disconnected{};
            keepExtra(in, 2);
            if (status == SEC_E_OK) break;
            needData = encrypted.empty();
        }
        SecPkgContext_ConnectionInfo info{};  // confirm the version, whatever system policy says
        if (QueryContextAttributesW(&context, SECPKG_ATTR_CONNECTION_INFO, &info) != SEC_E_OK ||
            !(info.dwProtocol & (SP_PROT_TLS1_2 | SP_PROT_TLS1_3)))
            throw Disconnected{};
        if (QueryContextAttributesW(&context, SECPKG_ATTR_STREAM_SIZES, &sizes) != SEC_E_OK)
            throw Disconnected{};
    }

    // Adds at least one byte to the plain buffer, or throws Disconnected.
    void readMore() {
        for (;;) {
            if (!encrypted.empty()) {
                SecBuffer b[4] = {{(ULONG)encrypted.size(), SECBUFFER_DATA, encrypted.data()},
                                  {0, SECBUFFER_EMPTY, nullptr},
                                  {0, SECBUFFER_EMPTY, nullptr},
                                  {0, SECBUFFER_EMPTY, nullptr}};
                SecBufferDesc desc{SECBUFFER_VERSION, 4, b};
                SECURITY_STATUS status = DecryptMessage(&context, &desc, 0, nullptr);
                if (status == SEC_E_OK) {
                    size_t before = plain.size();
                    for (const SecBuffer& x : b)
                        if (x.BufferType == SECBUFFER_DATA)
                            plain.append((const char*)x.pvBuffer, x.cbBuffer);
                    keepExtra(b, 4);
                    if (plain.size() > before) return;
                    continue;
                }
                // Renegotiation is refused, along with errors and close_notify.
                if (status != SEC_E_INCOMPLETE_MESSAGE) throw Disconnected{};
            }
            receive();
        }
    }

    string readHeader() {
        for (;;) {
            size_t end = plain.find("\r\n\r\n");
            if (end != string::npos && end <= MAX_HEADER) {
                string header = plain.substr(0, end + 2);
                plain.erase(0, end + 4);
                return header;
            }
            if (plain.size() > MAX_HEADER) throw HttpError{431, "Request header is too large"};
            readMore();
        }
    }

    string readSome(u64 atMost) {
        if (plain.empty()) readMore();
        size_t n = (size_t)std::min<u64>(atMost, plain.size());
        string out = plain.substr(0, n);
        plain.erase(0, n);
        return out;
    }

    void send(const char* p, size_t n) {
        std::vector<char> record(sizes.cbHeader + sizes.cbMaximumMessage + sizes.cbTrailer);
        while (n) {
            size_t chunk = std::min<size_t>(n, sizes.cbMaximumMessage);
            char* base = record.data();
            memcpy(base + sizes.cbHeader, p, chunk);
            SecBuffer b[4] = {{sizes.cbHeader, SECBUFFER_STREAM_HEADER, base},
                              {(ULONG)chunk, SECBUFFER_DATA, base + sizes.cbHeader},
                              {sizes.cbTrailer, SECBUFFER_STREAM_TRAILER, base + sizes.cbHeader + chunk},
                              {0, SECBUFFER_EMPTY, nullptr}};
            SecBufferDesc desc{SECBUFFER_VERSION, 4, b};
            if (EncryptMessage(&context, 0, &desc, 0) != SEC_E_OK) throw Disconnected{};
            sendRaw(base, (size_t)b[0].cbBuffer + b[1].cbBuffer + b[2].cbBuffer);
            p += chunk;
            n -= chunk;
        }
    }
    void send(const string& s) { send(s.data(), s.size()); }

    // Tells the client we are done, then briefly discards what it is still
    // sending, so that an early error response is not lost to a reset.
    void finish() {
        DWORD type = SCHANNEL_SHUTDOWN;
        SecBuffer in{sizeof type, SECBUFFER_TOKEN, &type}, out{0, SECBUFFER_TOKEN, nullptr};
        SecBufferDesc inDesc{SECBUFFER_VERSION, 1, &in}, outDesc{SECBUFFER_VERSION, 1, &out};
        DWORD attributes = 0;
        if (ApplyControlToken(&context, &inDesc) == SEC_E_OK) {
            AcceptSecurityContext(&tlsCredential, &context, nullptr, ASC_REQ_ALLOCATE_MEMORY | ASC_REQ_STREAM,
                                  0, nullptr, &outDesc, &attributes, nullptr);
            if (out.pvBuffer) {
                ::send(socket, (const char*)out.pvBuffer, (int)out.cbBuffer, 0);
                FreeContextBuffer(out.pvBuffer);
            }
        }
        shutdown(socket, SD_SEND);
        DWORD wait = 1000;
        setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, (const char*)&wait, sizeof wait);
        char sink[65536];
        u64 stop = GetTickCount64() + 3000;
        while (GetTickCount64() < stop && recv(socket, sink, sizeof sink, 0) > 0) {
        }
    }
};

// ---------------------------------------------------------------- web page

const char* STYLE = R"css(
:root{color-scheme:light dark;--bg:#f5f7f8;--panel:#fff;--text:#1b2529;--muted:#58676e;--line:#d3dbde;--accent:#0b6670;--on:#fff;--bad:#a82a1e}
@media(prefers-color-scheme:dark){:root{--bg:#14191c;--panel:#1d2428;--text:#e6ecee;--muted:#9aabb2;--line:#344046;--accent:#5cc3ce;--on:#0c1a1c;--bad:#f1968c}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:16px/1.5 system-ui,"Segoe UI",sans-serif}
header,main{max-width:860px;margin:0 auto;padding:1rem 1.25rem}
header,header form{display:flex;align-items:center;gap:.9rem;flex-wrap:wrap}
header{justify-content:space-between}
h1{font-size:1.35rem;margin:0}h2{font-size:1.1rem;margin:2rem 0 .5rem}
a{color:var(--accent)}.muted{color:var(--muted);font-size:.9rem}
#picker{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}
button,.button{display:inline-block;padding:.55rem 1.1rem;border:1px solid var(--accent);border-radius:6px;background:var(--accent);color:var(--on);font:inherit;font-weight:600;cursor:pointer}
.quiet{background:transparent;color:var(--text);border-color:var(--line);padding:.3rem .7rem;font-size:.9rem;font-weight:500}
.danger,.failed{color:var(--bad)}
:focus-visible,#drop:has(#picker:focus-visible) .button{outline:3px solid var(--accent);outline-offset:2px}
#drop{padding:2.25rem 1rem;text-align:center;background:var(--panel);border:2px dashed var(--line);border-radius:10px}
#drop.over{border-color:var(--accent)}#drop p{margin:.6rem 0 0}
#uploads{list-style:none;margin:1rem 0 0;padding:0}
#uploads li{display:grid;grid-template-columns:1fr auto;gap:.2rem 1rem;padding:.6rem 0;border-bottom:1px solid var(--line);overflow-wrap:anywhere}
progress{grid-column:1/-1;width:100%;accent-color:var(--accent)}
.scroll{overflow-x:auto}table{width:100%;border-collapse:collapse}
th,td{padding:.6rem .75rem .6rem 0;text-align:left;border-bottom:1px solid var(--line);white-space:nowrap}
th{font-size:.85rem;color:var(--muted)}td:first-child{white-space:normal;overflow-wrap:anywhere;min-width:10rem}
.signin{max-width:380px;margin-top:12vh}.signin form{display:grid;gap:.4rem}
.signin label{font-weight:600;margin-top:.6rem}
.signin input{padding:.6rem;border:1px solid var(--muted);border-radius:6px;background:var(--panel);color:var(--text);font:inherit}
.signin button{margin-top:1.1rem}
.alert{padding:.6rem .8rem;border:1px solid var(--bad);border-radius:6px;color:var(--bad)}
)css";

const char* SCRIPT = R"js("use strict";
const csrf = document.querySelector('meta[name="csrf"]').content;
const drop = document.getElementById("drop"), picker = document.getElementById("picker");
const uploads = document.getElementById("uploads"), maxBytes = Number(drop.dataset.max);
const queue = [];
let running = false, failed = false;

function errorText(body, status) {
  try { return JSON.parse(body).error; } catch { return `Request failed (${status})`; }
}
function addRow(file) {
  const row = document.createElement("li"), name = document.createElement("span");
  const status = document.createElement("span"), bar = document.createElement("progress");
  name.textContent = file.name;
  status.textContent = "Waiting";
  bar.max = 1; bar.value = 0;
  row.append(name, status, bar);
  uploads.append(row);
  return { status, bar };
}
function finish(row, text, bad) {
  row.bar.remove();
  row.status.textContent = text;
  row.status.classList.toggle("failed", bad);
  failed ||= bad;
}
function send(file, row) {
  return new Promise((resolve) => {
    const x = new XMLHttpRequest();
    x.open("PUT", "/files?dir=" + encodeURIComponent(drop.dataset.dir) + "&name=" + encodeURIComponent(file.name));
    x.setRequestHeader("X-CSRF-Token", csrf);
    x.upload.onprogress = (e) => {
      if (!e.total) return;
      row.bar.value = e.loaded / e.total;
      row.status.textContent = Math.floor(100 * e.loaded / e.total) + "%";
    };
    x.onload = () => {
      if (x.status === 201) finish(row, "Saved as " + JSON.parse(x.responseText).name, false);
      else finish(row, errorText(x.responseText, x.status), true);
      resolve();
    };
    x.onerror = () => { finish(row, "Connection lost", true); resolve(); };
    x.send(file);
  });
}
async function add(files) {
  for (const f of files) queue.push([f, addRow(f)]);
  if (running) return;
  running = true;
  while (queue.length) {
    const [f, row] = queue.shift();
    if (f.size > maxBytes) finish(row, "Too large", true); else await send(f, row);
  }
  running = false;
  if (!failed) location.reload();
}
picker.addEventListener("change", () => { add([...picker.files]); picker.value = ""; });
for (const type of ["dragover", "dragleave", "drop"]) {
  window.addEventListener(type, (e) => {
    e.preventDefault();
    drop.classList.toggle("over", type === "dragover");
    if (type === "drop") add([...e.dataTransfer.files]);
  });
}
document.addEventListener("click", async (e) => {
  const name = e.target.dataset?.delete;
  if (!name || !confirm(`Delete ${name}? This cannot be undone.`)) return;
  const r = await fetch("/files/" + name.split("/").map(encodeURIComponent).join("/"),
    { method: "DELETE", headers: { "X-CSRF-Token": csrf } });
  if (r.ok) location.reload(); else alert(errorText(await r.text(), r.status));
});
)js";

string page(const string& title, const string& head, const string& body) {
    return "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
           "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>" + title +
           "</title><link rel=\"stylesheet\" href=\"/style.css\">" + head + "</head><body>" + body +
           "</body></html>";
}

string loginPage(const string& error) {
    return page("Sign in - FileDock", "",
        "<main class=\"signin\"><h1>FileDock</h1>"
        "<p class=\"muted\">Sign in to transfer files. Activity is logged.</p>" +
        (error.empty() ? "" : "<p class=\"alert\" role=\"alert\">" + htmlEscape(error) + "</p>") +
        "<form method=\"post\" action=\"/login\"><label for=\"u\">Username</label>"
        "<input id=\"u\" name=\"username\" autocomplete=\"username\" autocapitalize=\"none\" required autofocus>"
        "<label for=\"p\">Password</label><input id=\"p\" name=\"password\" type=\"password\" "
        "autocomplete=\"current-password\" required><button>Sign in</button></form></main>");
}

string urlEncodePath(const string& s) {
    string out;
    for (size_t i = 0; i <= s.size();) {
        size_t end = std::min(s.find('/', i), s.size());
        out += (i ? "/" : "") + urlEncode(s.substr(i, end - i));
        i = end + 1;
    }
    return out;
}

string folderPage(const Session& s, const string& relative) {
    fs::path folder = resolvePath(relative, true);
    const string prefix = relative.empty() ? "" : relative + "/";
    string rows;
    for (const auto& e : listFolder(folder)) {
        string name = utf8(e.name), full = prefix + name, safe = htmlEscape(name);
        SYSTEMTIME t;
        FileTimeToSystemTime(&e.modified, &t);
        char date[32];
        snprintf(date, sizeof date, "%04d-%02d-%02d %02d:%02d", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute);
        rows += string("<tr><td><a href=\"") + (e.folder ? "/browse/" : "/files/") + urlEncodePath(full) + "\">" + safe +
                (e.folder ? "/" : "") + "</a></td><td>" + (e.folder ? "Folder" : formatSize(e.size)) + "</td><td>" + date + "</td>";
        if (g.allowDelete)
            rows += e.folder ? "<td></td>" : "<td><button type=\"button\" class=\"quiet danger\" data-delete=\"" +
                    htmlEscape(full) + "\" aria-label=\"Delete " + safe + "\">Delete</button></td>";
        rows += "</tr>";
    }
    string table = rows.empty()
        ? "<p class=\"muted\">This folder is empty. Upload a file to get started.</p>"
        : string("<div class=\"scroll\"><table><thead><tr><th>Name</th><th>Size</th><th>Modified (UTC)</th>") +
          (g.allowDelete ? "<th></th>" : "") + "</tr></thead><tbody>" + rows + "</tbody></table></div>";

    // Home / Reports / 2026
    string trail = relative.empty() ? "Files" : "<a href=\"/\">Files</a>";
    for (size_t i = 0; i < relative.size();) {
        size_t end = std::min(relative.find('/', i), relative.size());
        string name = htmlEscape(relative.substr(i, end - i));
        trail += " / " + (end == relative.size() ? name
                          : "<a href=\"/browse/" + urlEncodePath(relative.substr(0, end)) + "\">" + name + "</a>");
        i = end + 1;
    }
    return page("FileDock",
        "<meta name=\"csrf\" content=\"" + s.csrf + "\"><script src=\"/app.js\" defer></script>",
        "<header><h1>FileDock</h1><form method=\"post\" action=\"/logout\"><span class=\"muted\">" +
        htmlEscape(s.user) + "</span><input type=\"hidden\" name=\"csrf\" value=\"" + s.csrf +
        "\"><button class=\"quiet\">Sign out</button></form></header><main><section id=\"drop\" data-max=\"" +
        std::to_string(g.maxFile) + "\" data-dir=\"" + htmlEscape(relative) +
        "\"><label for=\"picker\" class=\"button\">Choose files</label>"
        "<input id=\"picker\" type=\"file\" multiple><p>or drop them here to upload to this folder</p>"
        "<p class=\"muted\">Up to " + formatSize(g.maxFile) + " each</p></section>"
        "<ul id=\"uploads\" aria-live=\"polite\"></ul><h2>" + trail + "</h2>" + table + "</main>");
}

// ---------------------------------------------------------------- HTTP

struct Request {
    string method, path, query;
    std::map<string, string> headers;
    u64 length = 0;
    bool hasLength = false;
    string header(const string& name) const {
        auto it = headers.find(name);
        return it == headers.end() ? "" : it->second;
    }
};

Request parseRequest(const string& text) {
    const HttpError bad{400, "Malformed request"};
    Request r;
    size_t end = text.find("\r\n");
    string first = text.substr(0, end);
    size_t a = first.find(' '), b = first.rfind(' ');
    if (a == string::npos || a == b || first.compare(b + 1, 7, "HTTP/1.") != 0) throw bad;
    r.method = first.substr(0, a);
    string target = first.substr(a + 1, b - a - 1);
    size_t q = target.find('?');
    r.path = target.substr(0, q);
    if (q != string::npos) r.query = target.substr(q + 1);
    if (r.path.empty() || r.path[0] != '/') throw bad;

    for (size_t i = end + 2; i < text.size();) {
        end = text.find("\r\n", i);
        string line = text.substr(i, end - i);
        i = end + 2;
        size_t colon = line.find(':');
        if (colon == string::npos || colon == 0 || line[0] == ' ' || line[0] == '\t' ||
            line[colon - 1] == ' ')
            throw bad;
        string name = lower(line.substr(0, colon));
        if (!r.headers.emplace(name, trim(line.substr(colon + 1))).second &&
            (name == "content-length" || name == "host" || name == "cookie" || name == "origin"))
            throw bad;
    }
    if (r.headers.count("transfer-encoding")) throw HttpError{411, "Content-Length is required"};
    auto length = r.headers.find("content-length");
    if (length != r.headers.end()) {
        const string& v = length->second;
        if (v.empty() || v.size() > 18 || v.find_first_not_of("0123456789") != string::npos) throw bad;
        r.length = strtoull(v.c_str(), nullptr, 10);
        r.hasLength = true;
    }
    return r;
}

const char* reason(int status) {
    switch (status) {
        case 200: return "OK";
        case 201: return "Created";
        case 204: return "No Content";
        case 303: return "See Other";
        case 400: return "Bad Request";
        case 401: return "Unauthorized";
        case 403: return "Forbidden";
        case 404: return "Not Found";
        case 405: return "Method Not Allowed";
        case 411: return "Length Required";
        case 413: return "Content Too Large";
        case 429: return "Too Many Requests";
        case 431: return "Request Header Fields Too Large";
        case 507: return "Insufficient Storage";
        default: return "Internal Server Error";
    }
}

string responseHeader(int status, const string& type, u64 length, const Fields& extra) {
    string h = "HTTP/1.1 " + std::to_string(status) + " " + reason(status) + "\r\n";
    if (!type.empty()) h += "Content-Type: " + type + "\r\n";
    if (status != 204) h += "Content-Length: " + std::to_string(length) + "\r\n";
    h += "Connection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n"
         "X-Frame-Options: DENY\r\nReferrer-Policy: same-origin\r\n"
         "Cross-Origin-Opener-Policy: same-origin\r\nCross-Origin-Resource-Policy: same-origin\r\n"
         "Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; "
         "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'\r\n";
    for (const auto& e : extra) h += e.first + ": " + e.second + "\r\n";
    return h + "\r\n";
}

const char* HTML = "text/html; charset=utf-8";
const char* JSON = "application/json";

void respond(Connection& c, int status, const string& type, const string& body, const Fields& extra = {}) {
    c.send(responseHeader(status, type, body.size(), extra) + body);
}

string sessionToken(const Request& r) {
    string cookies = r.header("cookie");
    for (size_t i = 0; i < cookies.size();) {
        size_t end = std::min(cookies.find(';', i), cookies.size());
        string item = trim(cookies.substr(i, end - i));
        if (item.compare(0, 16, "__Host-filedock=") == 0) return item.substr(16);
        i = end + 1;
    }
    return "";
}

const char* COOKIE_FLAGS = "; Path=/; Secure; HttpOnly; SameSite=Strict";

void checkOrigin(const Request& r) {
    string origin = r.header("origin");
    if (!origin.empty() && origin != "https://" + r.header("host"))
        throw HttpError{403, "Cross-site request refused"};
}

Session requireSession(const Request& r) {
    Session s;
    if (!findSession(sessionToken(r), s)) throw HttpError{401, "Please sign in"};
    return s;
}

void checkCsrf(const Request& r, const Session& s, const string& token) {
    checkOrigin(r);
    if (!sameSecret(token, s.csrf))
        throw HttpError{403, "Your session has changed. Reload the page and try again"};
}

std::map<string, string> readForm(Connection& c, const Request& r) {
    if (r.length > MAX_FORM) throw HttpError{413, "Form is too large"};
    string body;
    while (body.size() < r.length) body += c.readSome(r.length - body.size());
    return parseQuery(body);
}

void login(Connection& c, const Request& r) {
    checkOrigin(r);
    auto fail = [&](int status, const string& name, const string& message) {
        audit("login", status == 429 ? "throttled" : "failure", {{"user", name}, {"ip", c.ip}});
        respond(c, status, HTML, loginPage(message));
    };
    const char* wait = "Too many attempts. Try again in a few minutes.";
    if (!loginIpLimit.allow(c.ip)) return fail(429, "", wait);
    auto form = readForm(c, r);
    string name = lower(trim(form["username"])).substr(0, 64), password = form["password"];
    if (!loginUserLimit.allow(name)) return fail(429, name, wait);

    // An unknown user costs the same time as a wrong password.
    static const User nobody{PBKDF2_ROUNDS, string(32, '0'), string(64, 'x')};
    auto users = loadUsers();
    auto it = users.find(name);
    const User& user = it == users.end() ? nobody : it->second;
    bool ok = password.size() <= 256 && sameSecret(pbkdf2(password, user.salt, user.rounds), user.hash);
    if (!ok || it == users.end()) return fail(401, name, "Incorrect username or password.");

    string token = createSession(name, user.hash);
    audit("login", "success", {{"user", name}, {"ip", c.ip}});
    respond(c, 303, "", "", {{"Location", "/"}, {"Set-Cookie", "__Host-filedock=" + token + COOKIE_FLAGS}});
}

void logout(Connection& c, const Request& r) {
    Session s;
    if (findSession(sessionToken(r), s)) {
        checkCsrf(r, s, readForm(c, r)["csrf"]);
        {
            std::lock_guard<std::mutex> hold(sessionLock);
            sessions.erase(sessionToken(r));
        }
        audit("logout", "success", {{"user", s.user}, {"ip", c.ip}});
    }
    respond(c, 303, "", "", {{"Location", "/login"}, {"Set-Cookie", string("__Host-filedock=; Max-Age=0") + COOKIE_FLAGS}});
}

// Windows can load a DLL that sits beside a program, so an upload must not be
// able to place one next to FileDock.exe.
void checkProgramFolder(const fs::path& folder, const wstring& name) {
    if (!sameText(realPath(folder), fs::path(g.exeReal).parent_path().wstring())) return;
    wstring extension = fs::path(name).extension().wstring();
    wstring companion = fs::path(g.exeReal).filename().wstring() + L".";  // .local, .manifest
    if (sameText(extension, L".dll") || sameText(name.substr(0, companion.size()), companion))
        throw HttpError{403, "This file type cannot be uploaded to the program's own folder. Use a subfolder or a .zip"};
}

// PUT /files?dir=Reports&name=a.pdf with the raw file as the body. It is written
// to the staging folder and only moved into place once it is complete.
void upload(Connection& c, const Request& r) {
    Session s = requireSession(r);
    checkCsrf(r, s, r.header("x-csrf-token"));
    auto query = parseQuery(r.query);
    string rawName = query["name"];
    fs::path folder = resolvePath(query["dir"], true);
    wstring name;
    try {
        if (!uploadLimit.allow(s.user)) throw HttpError{429, "Too many uploads. Wait a minute and try again"};
        if (!r.hasLength) throw HttpError{411, "Content-Length is required"};
        name = safeFilename(rawName);
        checkProgramFolder(folder, name);
        reserveSpace(r.length);
    } catch (const HttpError& e) {
        audit("upload", "rejected", {{"user", s.user}, {"ip", c.ip}, {"file", rawName}, {"reason", e.message}});
        throw;
    }
    Defer release([&] { releaseSpace(r.length); });
    auto failed = [&](const string& why) {
        audit("upload", "failed", {{"user", s.user}, {"ip", c.ip}, {"file", utf8(name)}, {"reason", why}});
    };

    if (CreateDirectoryW(stagingDir().c_str(), nullptr))
        SetFileAttributesW(stagingDir().c_str(), FILE_ATTRIBUTE_HIDDEN);
    fs::path staged = stagingDir() / (wide(randomHex(16)) + L".part");
    HANDLE h = CreateFileW(staged.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    Defer cleanup([&] {
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        DeleteFileW(staged.c_str());  // does nothing once the file has been moved
    });
    // Endpoint protection may also block or quarantine a file at any step here.
    auto storageError = [&] {
        failed("storage error " + std::to_string(GetLastError()));
        return HttpError{500, "The server could not store this file"};
    };
    if (h == INVALID_HANDLE_VALUE) throw storageError();

    if (lower(r.header("expect")) == "100-continue") c.send(string("HTTP/1.1 100 Continue\r\n\r\n"));
    Sha256 digest;
    KeepSignedIn session(sessionToken(r));
    try {
        for (u64 left = r.length; left;) {
            string data = c.readSome(left);
            digest.add(data.data(), data.size());
            DWORD written = 0;
            if (!WriteFile(h, data.data(), (DWORD)data.size(), &written, nullptr) || written != data.size())
                throw storageError();
            left -= data.size();
            session.tick();
        }
    } catch (const Disconnected&) {
        failed("client disconnected or stalled");
        throw;
    }
    bool flushed = FlushFileBuffers(h) != 0;
    CloseHandle(h);
    h = INVALID_HANDLE_VALUE;
    if (!flushed) throw storageError();

    wstring finalName = name;  // never overwrite: add (1), (2), ...
    for (int i = 1; !MoveFileExW(staged.c_str(), (folder / finalName).c_str(), MOVEFILE_WRITE_THROUGH); i++) {
        DWORD error = GetLastError();
        if ((error != ERROR_ALREADY_EXISTS && error != ERROR_FILE_EXISTS) || i > 999) throw storageError();
        finalName = shorten(name, L" (" + std::to_wstring(i) + L")");
    }
    string hash = digest.finish();
    audit("upload", "success", {{"user", s.user}, {"ip", c.ip}, {"file", utf8((folder / finalName).wstring())},
                                {"bytes", std::to_string(r.length)}, {"sha256", hash}});
    respond(c, 201, JSON, "{\"name\":" + jsonString(utf8(finalName)) + ",\"size\":" +
                          std::to_string(r.length) + ",\"sha256\":\"" + hash + "\"}");
}

void download(Connection& c, const Request& r, const string& name) {
    Session s = requireSession(r);
    fs::path path = resolvePath(name, false);
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                           FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    LARGE_INTEGER size;
    if (h == INVALID_HANDLE_VALUE) throw HttpError{404, "File not found"};
    Defer close([&] { CloseHandle(h); });
    if (!GetFileSizeEx(h, &size)) throw HttpError{500, "The file could not be read"};
    Fields who{{"user", s.user}, {"ip", c.ip}, {"file", name}, {"bytes", std::to_string(size.QuadPart)}};
    audit("download", "started", who);
    // Always a generic attachment, so an uploaded page never runs in the browser.
    c.send(responseHeader(200, "application/octet-stream", (u64)size.QuadPart,
                          {{"Content-Disposition", "attachment; filename*=UTF-8''" + urlEncode(name.substr(name.rfind('/') + 1))}}));
    std::vector<char> buffer(256 * 1024);
    KeepSignedIn session(sessionToken(r));
    for (u64 left = (u64)size.QuadPart; left;) {
        DWORD n = 0;
        if (!ReadFile(h, buffer.data(), (DWORD)std::min<u64>(left, buffer.size()), &n, nullptr) || !n)
            throw Disconnected{};
        c.send(buffer.data(), n);
        left -= n;
        session.tick();
    }
    audit("download", "completed", who);
}

void removeFile(Connection& c, const Request& r, const string& name) {
    Session s = requireSession(r);
    checkCsrf(r, s, r.header("x-csrf-token"));
    if (!g.allowDelete) throw HttpError{403, "Deleting is turned off on this server"};
    fs::path path = resolvePath(name, false);
    if (!DeleteFileW(path.c_str())) throw HttpError{500, "The file is in use and could not be deleted"};
    audit("delete", "success", {{"user", s.user}, {"ip", c.ip}, {"file", name}});
    respond(c, 204, "", "");
}

void route(Connection& c, const Request& r) {
    const bool get = r.method == "GET";
    if (r.path == "/style.css" && get) return respond(c, 200, "text/css", STYLE);
    if (r.path == "/app.js" && get) return respond(c, 200, "text/javascript", SCRIPT);
    const bool browse = r.path.compare(0, 8, "/browse/") == 0;
    if ((r.path == "/" || browse) && get) {
        Session s;
        string folder = browse ? urlDecode(r.path.substr(8), false) : "";
        if (findSession(sessionToken(r), s)) return respond(c, 200, HTML, folderPage(s, folder));
        return respond(c, 303, "", "", {{"Location", "/login"}});
    }
    if (r.path == "/login" && get) return respond(c, 200, HTML, loginPage(""));
    if (r.path == "/login" && r.method == "POST") return login(c, r);
    if (r.path == "/logout" && r.method == "POST") return logout(c, r);
    if (r.path == "/files" && r.method == "PUT") return upload(c, r);
    if (r.path.compare(0, 7, "/files/") == 0) {
        string name = urlDecode(r.path.substr(7), false);
        if (get) return download(c, r, name);
        if (r.method == "DELETE") return removeFile(c, r, name);
        throw HttpError{405, "Method not allowed"};
    }
    throw HttpError{404, "Not found"};
}

void serveClient(Connection& c) {
    try {
        c.setDeadline(HEADER_DEADLINE_MS);
        c.handshake();
        try {
            Request r = parseRequest(c.readHeader());
            if (r.path != "/files") c.setDeadline(HEADER_DEADLINE_MS);  // small bodies only
            else c.setDeadline(0);  // uploads may be long; each read still times out
            if (!requestLimit.allow(c.ip)) {
                if (denialLogLimit.allow(c.ip)) audit("request", "throttled", {{"ip", c.ip}});
                throw HttpError{429, "Too many requests"};
            }
            route(c, r);
        } catch (const HttpError& e) {
            if (e.status == 403 && denialLogLimit.allow(c.ip))
                audit("request", "denied", {{"ip", c.ip}, {"reason", e.message}});
            respond(c, e.status, JSON, "{\"error\":" + jsonString(e.message) + "}");
        }
        c.finish();
    } catch (const Disconnected&) {
    } catch (const std::exception& e) {
        audit("server", "error", {{"ip", c.ip}, {"reason", e.what()}});
    }
}

// ---------------------------------------------------------------- certificate

string lastError() {
    DWORD code = GetLastError();
    char b[32];
    snprintf(b, sizeof b, "error 0x%08lX", (unsigned long)code);
    return b;
}

std::vector<BYTE> encodeObject(LPCSTR type, const void* value) {
    DWORD n = 0;
    if (!CryptEncodeObjectEx(X509_ASN_ENCODING, type, value, 0, nullptr, nullptr, &n))
        throw Error("Could not encode the certificate: " + lastError());
    std::vector<BYTE> out(n);
    CryptEncodeObjectEx(X509_ASN_ENCODING, type, value, 0, nullptr, out.data(), &n);
    out.resize(n);
    return out;
}

const wchar_t* TEST_CERT_NAME = L"FileDock test certificate";
const wchar_t* KEY_PROVIDER = L"Microsoft Software Key Storage Provider";

void deleteTestCertificate(PCCERT_CONTEXT cert) {  // consumes cert
    DWORD n = 0;
    if (CertGetCertificateContextProperty(cert, CERT_KEY_PROV_INFO_PROP_ID, nullptr, &n)) {
        std::vector<BYTE> b(n);
        NCRYPT_PROV_HANDLE provider = 0;
        NCRYPT_KEY_HANDLE key = 0;
        if (CertGetCertificateContextProperty(cert, CERT_KEY_PROV_INFO_PROP_ID, b.data(), &n) &&
            NCryptOpenStorageProvider(&provider, KEY_PROVIDER, 0) == 0) {
            auto info = (CRYPT_KEY_PROV_INFO*)b.data();
            if (NCryptOpenKey(provider, &key, info->pwszContainerName, 0, 0) == 0) NCryptDeleteKey(key, 0);
            NCryptFreeObject(provider);
        }
    }
    CertDeleteCertificateFromStore(cert);
}

// Reuses the test certificate in the current user's store, or replaces it when
// it is about to expire or this computer's addresses have changed.
PCCERT_CONTEXT testCertificate(HCERTSTORE store, const std::vector<string>& ips) {
    std::vector<CERT_ALT_NAME_ENTRY> names;
    std::vector<wstring> dns{L"localhost"};
    wchar_t computer[256];
    DWORD computerLength = 256;
    if (GetComputerNameExW(ComputerNameDnsHostname, computer, &computerLength)) dns.push_back(computer);
    for (wstring& d : dns) {
        CERT_ALT_NAME_ENTRY e{};
        e.dwAltNameChoice = CERT_ALT_NAME_DNS_NAME;
        e.pwszDNSName = &d[0];
        names.push_back(e);
    }
    std::vector<string> allIps{"127.0.0.1"};
    allIps.insert(allIps.end(), ips.begin(), ips.end());
    std::vector<IN_ADDR> addresses(allIps.size());
    for (size_t i = 0; i < allIps.size(); i++) {
        inet_pton(AF_INET, allIps[i].c_str(), &addresses[i]);
        CERT_ALT_NAME_ENTRY e{};
        e.dwAltNameChoice = CERT_ALT_NAME_IP_ADDRESS;
        e.IPAddress.cbData = 4;
        e.IPAddress.pbData = (BYTE*)&addresses[i];
        names.push_back(e);
    }
    CERT_ALT_NAME_INFO altNames{(DWORD)names.size(), names.data()};
    std::vector<BYTE> san = encodeObject(X509_ALTERNATE_NAME, &altNames);

    wstring subjectText = wstring(L"CN=") + TEST_CERT_NAME;
    BYTE subject[256];
    DWORD subjectSize = sizeof subject;
    if (!CertStrToNameW(X509_ASN_ENCODING, subjectText.c_str(), CERT_X500_NAME_STR, nullptr, subject, &subjectSize, nullptr))
        throw Error("Could not name the certificate: " + lastError());
    CERT_NAME_BLOB subjectBlob{subjectSize, subject};

    PCCERT_CONTEXT found = nullptr;
    while ((found = CertFindCertificateInStore(store, X509_ASN_ENCODING, 0, CERT_FIND_SUBJECT_NAME, &subjectBlob, nullptr)) != nullptr) {
        FILETIME now;
        GetSystemTimeAsFileTime(&now);
        ULARGE_INTEGER soon{{now.dwLowDateTime, now.dwHighDateTime}};
        soon.QuadPart += 24ull * 3600 * 10000000;
        FILETIME limit{soon.LowPart, soon.HighPart};
        PCERT_EXTENSION e = CertFindExtension(szOID_SUBJECT_ALT_NAME2, found->pCertInfo->cExtension, found->pCertInfo->rgExtension);
        DWORD n = 0;
        if (CompareFileTime(&found->pCertInfo->NotAfter, &limit) > 0 && e && e->Value.cbData == san.size() &&
            memcmp(e->Value.pbData, san.data(), san.size()) == 0 &&
            CertGetCertificateContextProperty(found, CERT_KEY_PROV_INFO_PROP_ID, nullptr, &n))
            return found;
        deleteTestCertificate(found);
    }

    wstring keyName = L"FileDock-" + wide(randomHex(8));
    NCRYPT_PROV_HANDLE provider = 0;
    NCRYPT_KEY_HANDLE key = 0;
    DWORD bits = 2048;
    if (NCryptOpenStorageProvider(&provider, KEY_PROVIDER, 0) != 0 ||
        NCryptCreatePersistedKey(provider, &key, BCRYPT_RSA_ALGORITHM, keyName.c_str(), 0, 0) != 0 ||
        NCryptSetProperty(key, NCRYPT_LENGTH_PROPERTY, (PBYTE)&bits, sizeof bits, 0) != 0 ||
        NCryptFinalizeKey(key, 0) != 0)
        throw Error("Could not create the certificate's private key");
    Defer freeKey([&] { NCryptFreeObject(key); NCryptFreeObject(provider); });

    LPSTR serverAuth = (LPSTR)szOID_PKIX_KP_SERVER_AUTH;
    CERT_ENHKEY_USAGE usage{1, &serverAuth};
    std::vector<BYTE> eku = encodeObject(X509_ENHANCED_KEY_USAGE, &usage);
    CERT_EXTENSION extensions[2] = {
        {(LPSTR)szOID_SUBJECT_ALT_NAME2, FALSE, {(DWORD)san.size(), san.data()}},
        {(LPSTR)szOID_ENHANCED_KEY_USAGE, FALSE, {(DWORD)eku.size(), eku.data()}}};
    CERT_EXTENSIONS extensionList{2, extensions};
    CRYPT_KEY_PROV_INFO keyInfo{};
    keyInfo.pwszContainerName = &keyName[0];
    keyInfo.pwszProvName = (LPWSTR)KEY_PROVIDER;
    CRYPT_ALGORITHM_IDENTIFIER algorithm{};
    BYTE noParameters[] = {5, 0};  // RSA needs an explicit ASN.1 NULL; Chrome checks
    algorithm.pszObjId = (LPSTR)szOID_RSA_SHA256RSA;
    algorithm.Parameters = {sizeof noParameters, noParameters};
    SYSTEMTIME until;
    GetSystemTime(&until);
    until.wYear++;
    if (until.wMonth == 2 && until.wDay == 29) until.wDay = 28;
    PCCERT_CONTEXT cert = CertCreateSelfSignCertificate(key, &subjectBlob, 0, &keyInfo, &algorithm, nullptr, &until, &extensionList);
    if (!cert) throw Error("Could not create the test certificate: " + lastError());
    PCCERT_CONTEXT stored = nullptr;
    BOOL added = CertAddCertificateContextToStore(store, cert, CERT_STORE_ADD_REPLACE_EXISTING, &stored);
    CertFreeCertificateContext(cert);
    if (!added) throw Error("Could not store the test certificate: " + lastError());
    return stored;
}

PCCERT_CONTEXT installedCertificate(const wstring& thumbprint) {
    std::vector<BYTE> hash = unhex(utf8(thumbprint));
    if (hash.size() != 20) throw Error("--cert needs a 40-digit SHA-1 thumbprint, without spaces");
    CRYPT_HASH_BLOB blob{20, hash.data()};
    for (DWORD location : {CERT_SYSTEM_STORE_CURRENT_USER, CERT_SYSTEM_STORE_LOCAL_MACHINE}) {
        HCERTSTORE store = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, location | CERT_STORE_OPEN_EXISTING_FLAG | CERT_STORE_READONLY_FLAG, L"MY");
        if (!store) continue;
        PCCERT_CONTEXT cert = CertFindCertificateInStore(store, X509_ASN_ENCODING, 0, CERT_FIND_SHA1_HASH, &blob, nullptr);
        CertCloseStore(store, 0);
        if (cert) return cert;
    }
    throw Error("No certificate with that thumbprint is in the Personal store of this user or computer");
}

SECURITY_STATUS acquireTls(PCCERT_CONTEXT cert) {
    TLS_PARAMETERS tls{};
    tls.grbitDisabledProtocols = ~(DWORD)(SP_PROT_TLS1_2_SERVER | SP_PROT_TLS1_3_SERVER);
    SCH_CREDENTIALS modern{};
    modern.dwVersion = SCH_CREDENTIALS_VERSION;
    modern.cCreds = 1;
    modern.paCred = &cert;
    modern.dwFlags = SCH_USE_STRONG_CRYPTO | SCH_CRED_NO_SYSTEM_MAPPER;
    modern.cTlsParameters = 1;
    modern.pTlsParameters = &tls;
    SECURITY_STATUS status = AcquireCredentialsHandleW(nullptr, (LPWSTR)UNISP_NAME_W, SECPKG_CRED_INBOUND,
                                                       nullptr, &modern, nullptr, nullptr, &tlsCredential, nullptr);
    if (status == SEC_E_OK) return status;

    SCHANNEL_CRED older{};  // Windows versions without TLS 1.3
    older.dwVersion = SCHANNEL_CRED_VERSION;
    older.cCreds = 1;
    older.paCred = &cert;
    older.grbitEnabledProtocols = SP_PROT_TLS1_2_SERVER;
    older.dwFlags = SCH_USE_STRONG_CRYPTO | SCH_CRED_NO_SYSTEM_MAPPER;
    return AcquireCredentialsHandleW(nullptr, (LPWSTR)UNISP_NAME_W, SECPKG_CRED_INBOUND,
                                     nullptr, &older, nullptr, nullptr, &tlsCredential, nullptr);
}

// Loads the certificate for TLS and returns its SHA-256 fingerprint.
string startTls(const std::vector<string>& ips) {
    PCCERT_CONTEXT cert;
    SECURITY_STATUS status;
    if (g.certThumbprint.empty()) {
        HCERTSTORE store = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_CURRENT_USER, L"MY");
        if (!store) throw Error("Could not open the certificate store: " + lastError());
        cert = testCertificate(store, ips);
        status = acquireTls(cert);
        if (status != SEC_E_OK) {  // its private key may be missing: make a new one
            deleteTestCertificate(cert);
            cert = testCertificate(store, ips);
            status = acquireTls(cert);
        }
        CertCloseStore(store, 0);
    } else {
        cert = installedCertificate(g.certThumbprint);
        status = acquireTls(cert);
    }
    if (status != SEC_E_OK) {
        char b[160];
        snprintf(b, sizeof b, "Could not start TLS (0x%08lX). Check that this account may use the certificate's private key", (unsigned long)status);
        throw Error(b);
    }
    Sha256 digest;
    digest.add(cert->pbCertEncoded, cert->cbCertEncoded);
    CertFreeCertificateContext(cert);
    string raw = digest.finish(), shown;
    for (size_t i = 0; i < raw.size(); i += 2) shown += (i ? ":" : "") + raw.substr(i, 2);
    return shown;
}

// ---------------------------------------------------------------- console and startup

string readLine(const string& prompt, bool secret) {
    printf("%s", prompt.c_str());
    fflush(stdout);
    wstring text;
    if (!secret || !_isatty(_fileno(stdin))) {
        if (!std::getline(std::wcin, text)) throw Error("No input");
        while (!text.empty() && text.back() == L'\r') text.pop_back();
        return utf8(text);
    }
    for (;;) {  // show * for each character
        wint_t c = _getwch();
        if (c == L'\r' || c == L'\n') break;
        if (c == 3) throw Error("Cancelled");
        if (c == 0 || c == 0xE0) {  // arrow and function keys arrive as two codes
            _getwch();
        } else if (c == L'\b') {
            if (!text.empty()) {
                text.pop_back();
                printf("\b \b");
            }
        } else if (c >= 32) {
            text += (wchar_t)c;
            printf("*");
        }
        fflush(stdout);
    }
    printf("\n");
    return utf8(text);
}

void setPassword(const string& name) {
    if (name.empty() || name.size() > 64 ||
        name.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789._-@") != string::npos)
        throw Error("Usernames use a-z, 0-9 and . _ - @ (64 characters at most)");
    string password;
    for (;;) {
        password = readLine("Password (12 or more characters): ", true);
        if (password.size() < MIN_PASSWORD || password.size() > 256) {
            puts("Use 12 to 256 characters. Please try again.");
            continue;
        }
        if (password == readLine("Repeat password: ", true)) break;
        puts("The passwords do not match. Please try again.");
    }
    User u;
    u.rounds = PBKDF2_ROUNDS;
    u.salt = randomHex(16);
    u.hash = pbkdf2(password, u.salt, u.rounds);
    auto users = loadUsers();
    users[name] = u;
    saveUsers(users);
    audit("user", "saved", {{"user", name}});
}

std::vector<string> localAddresses() {
    std::vector<string> out;
    ULONG size = 32 * 1024;
    std::vector<BYTE> buffer(size);
    ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    ULONG result = GetAdaptersAddresses(AF_INET, flags, nullptr, (PIP_ADAPTER_ADDRESSES)buffer.data(), &size);
    if (result == ERROR_BUFFER_OVERFLOW) {
        buffer.resize(size);
        result = GetAdaptersAddresses(AF_INET, flags, nullptr, (PIP_ADAPTER_ADDRESSES)buffer.data(), &size);
    }
    if (result != NO_ERROR) return out;
    for (auto a = (PIP_ADAPTER_ADDRESSES)buffer.data(); a; a = a->Next) {
        if (a->OperStatus != IfOperStatusUp || a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
        for (auto u = a->FirstUnicastAddress; u; u = u->Next) {
            char text[INET_ADDRSTRLEN] = "";
            inet_ntop(AF_INET, &((sockaddr_in*)u->Address.lpSockaddr)->sin_addr, text, sizeof text);
            string ip = text;
            if (!ip.empty() && ip.compare(0, 4, "127.") != 0 && ip.compare(0, 8, "169.254.") != 0) out.push_back(ip);
        }
    }
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}

SOCKET openPort() {
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) throw Error("Could not create a socket");
    BOOL yes = TRUE;
    setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char*)&yes, sizeof yes);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons((u_short)g.port);
    a.sin_addr.s_addr = htonl(g.localOnly ? INADDR_LOOPBACK : INADDR_ANY);
    if (bind(s, (sockaddr*)&a, sizeof a) != 0 || listen(s, SOMAXCONN) != 0)
        throw Error("Port " + std::to_string(g.port) + " is not available (error " + std::to_string(WSAGetLastError()) +
                    "). Another program is probably using it. Close it, or try: FileDock.exe --port " + (g.port == 8443 ? "9443" : "8443"));
    return s;
}

BOOL WINAPI onConsoleEvent(DWORD) {
    audit("server", "stopped");
    RemoveDirectoryW(stagingDir().c_str());
    ExitProcess(0);
}

std::mutex connectionLock;
std::map<string, int> connectionsByIp;
int connectionCount = 0;

void acceptLoop(SOCKET listener) {
    for (;;) {
        sockaddr_in from{};
        int length = sizeof from;
        SOCKET s = accept(listener, (sockaddr*)&from, &length);
        if (s == INVALID_SOCKET) {
            Sleep(50);
            continue;
        }
        char text[INET_ADDRSTRLEN] = "";
        inet_ntop(AF_INET, &from.sin_addr, text, sizeof text);
        string ip = text;
        {
            std::lock_guard<std::mutex> hold(connectionLock);
            if (connectionCount >= MAX_CONNECTIONS || connectionsByIp[ip] >= MAX_CONNECTIONS_PER_IP) {
                closesocket(s);
                continue;
            }
            connectionCount++;
            connectionsByIp[ip]++;
        }
        auto leave = [ip] {
            std::lock_guard<std::mutex> hold(connectionLock);
            connectionCount--;
            if (--connectionsByIp[ip] <= 0) connectionsByIp.erase(ip);
        };
        try {
            std::thread([s, ip, leave] {
                Defer done(leave);
                try {
                    Connection c(s, ip);
                    serveClient(c);
                } catch (...) {  // never let one client end the server
                }
            }).detach();
        } catch (const std::system_error&) {
            closesocket(s);
            leave();
        }
    }
}

const char* HELP =
    "FileDock - HTTPS file transfer\n\n"
    "  FileDock.exe                     start the server\n\n"
    "Options:\n"
    "  --port N                         port to listen on (default 443)\n"
    "  --local                          accept connections from this computer only\n"
    "  --share PATH                     folder to share (default: the folder FileDock.exe is in)\n"
    "  --allow-delete                   let signed-in users delete files\n"
    "  --dir PATH                       private folder for users and the audit log\n"
    "                                   (default: FileDock in your user folder)\n"
    "  --max-mb N                       largest upload in MB (default 3072, which is 3 GB)\n"
    "  --keep-free-gb N                 disk space to always leave free (default 1)\n"
    "  --cert THUMBPRINT                use an installed certificate instead of a test one\n\n"
    "Users:\n"
    "  --add-user NAME                  add a user, or change that user's password\n"
    "  --remove-user NAME               remove a user\n"
    "  --list-users                     list users\n";

int run(int argc, wchar_t** argv) {
    string addUser, removeUser;
    bool listUsers = false;
    for (int i = 1; i < argc; i++) {
        wstring option = argv[i];
        auto value = [&]() -> wstring {
            if (i + 1 >= argc) throw Error(utf8(option) + " needs a value");
            return argv[++i];
        };
        auto number = [&](u64 most) -> u64 {
            wstring v = value();
            u64 n = v.size() > 9 || v.find_first_not_of(L"0123456789") != wstring::npos ? 0 : _wcstoui64(v.c_str(), nullptr, 10);
            if (n < 1 || n > most) throw Error(utf8(option) + " must be a number from 1 to " + std::to_string(most));
            return n;
        };
        if (option == L"--help" || option == L"-h" || option == L"/?") {
            puts(HELP);
            return 0;
        }
        if (option == L"--port") g.port = (int)number(65535);
        else if (option == L"--local") g.localOnly = true;
        else if (option == L"--dir") g.root = fs::absolute(value());
        else if (option == L"--max-mb") g.maxFile = number(1 << 20) << 20;
        else if (option == L"--share") g.share = fs::absolute(value());
        else if (option == L"--allow-delete") g.allowDelete = true;
        else if (option == L"--keep-free-gb") g.keepFree = number(1 << 20) << 30;
        else if (option == L"--cert") g.certThumbprint = value();
        else if (option == L"--add-user") addUser = lower(utf8(value()));
        else if (option == L"--remove-user") removeUser = lower(utf8(value()));
        else if (option == L"--list-users") listUsers = true;
        else throw Error("Unknown option: " + utf8(option) + ". Run FileDock.exe --help");
    }
    if (g.root.empty()) {
        wchar_t home[MAX_PATH];
        DWORD n = GetEnvironmentVariableW(L"USERPROFILE", home, MAX_PATH);
        if (!n || n >= MAX_PATH) throw Error("Could not find your user folder. Use --dir PATH");
        g.root = fs::path(home) / L"FileDock";
    }
    std::error_code ec;
    fs::create_directories(g.root, ec);
    if (!fs::is_directory(g.root, ec)) throw Error("Cannot create folder " + utf8(g.root.wstring()));

    wstring exe(32768, 0);
    exe.resize(GetModuleFileNameW(nullptr, &exe[0], (DWORD)exe.size()));
    if (g.share.empty()) g.share = fs::path(exe).parent_path();
    g.exeReal = realPath(exe);
    g.rootReal = realPath(g.root);
    g.shareReal = realPath(g.share);
    if (!fs::is_directory(g.share, ec) || g.shareReal.empty() || g.rootReal.empty() || g.exeReal.empty())
        throw Error("Cannot open the folder to share: " + utf8(g.share.wstring()));
    if (isInside(g.shareReal, g.rootReal))
        throw Error("This folder holds FileDock's private data and cannot be shared: " + utf8(g.root.wstring()) +
                    ". Move FileDock.exe to another folder, or use --share PATH");

    if (listUsers) {
        for (const auto& u : loadUsers()) puts(u.first.c_str());
        return 0;
    }
    if (!addUser.empty()) {
        setPassword(addUser);
        return 0;
    }
    if (!removeUser.empty()) {
        auto users = loadUsers();
        if (!users.erase(removeUser)) throw Error("No such user: " + removeUser);
        saveUsers(users);
        audit("user", "removed", {{"user", removeUser}});
        return 0;
    }
    if (loadUsers().empty()) {
        puts("First run: create a sign-in for the web page.");
        string name = lower(trim(readLine("Username [admin]: ", false)));
        setPassword(name.empty() ? "admin" : name);
    }

    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) throw Error("Could not start Windows networking");
    SOCKET listener = openPort();  // also ensures only one server uses the staging folder
    for (const auto& leftover : fs::directory_iterator(stagingDir(), ec))
        if (leftover.path().extension() == L".part") DeleteFileW(leftover.path().c_str());
    RemoveDirectoryW(stagingDir().c_str());
    std::vector<string> ips = g.localOnly ? std::vector<string>{} : localAddresses();
    string fingerprint = startTls(ips);

    string port = g.port == 443 ? "" : ":" + std::to_string(g.port);
    printf("\nFileDock is running on port %d. Open one of these in a browser:\n\n", g.port);
    printf("  https://localhost%s\n", port.c_str());
    for (const string& ip : ips) printf("  https://%s%s\n", ip.c_str(), port.c_str());
    if (g.localOnly) puts("\nOnly this computer can connect (--local).");
    if (g.certThumbprint.empty())
        puts("\nBrowsers will warn, because this is a self-signed test certificate.");
    printf("Certificate SHA-256: %s\n", fingerprint.c_str());
    printf("\nSharing:   %s  (and its subfolders)\nDeleting:  %s\nAudit log: %s\n\nPress Ctrl+C to stop.\n\n",
           utf8(g.share.wstring()).c_str(), g.allowDelete ? "allowed" : "off (--allow-delete turns it on)", utf8(auditFile().wstring()).c_str());
    audit("server", "started", {{"port", std::to_string(g.port)}, {"share", utf8(g.share.wstring())}});
    SetConsoleCtrlHandler(onConsoleEvent, TRUE);

    // Clicking in a classic console window pauses output, which would stall the server.
    HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode = 0;
    if (GetConsoleMode(input, &mode))
        SetConsoleMode(input, (mode & ~(DWORD)ENABLE_QUICK_EDIT_MODE) | ENABLE_EXTENDED_FLAGS);
    acceptLoop(listener);
    return 0;
}

int wmain(int argc, wchar_t** argv) {
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);  // never load DLLs from the shared folder
    SetConsoleOutputCP(CP_UTF8);
    int code = 1;
    try {
        code = run(argc, argv);
    } catch (const HttpError& e) {
        printf("Error: %s\n", e.message.c_str());
    } catch (const std::exception& e) {
        printf("Error: %s\n", e.what());
    }
    // When started by double-click, keep the window open so the error can be read.
    DWORD processes[2];
    if (code != 0 && GetConsoleProcessList(processes, 2) == 1) {
        puts("\nPress any key to close.");
        _getwch();
    }
    return code;
}
