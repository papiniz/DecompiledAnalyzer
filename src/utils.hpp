#pragma once

#include "types.hpp"
#include <string>
#include <vector>
#include <sstream>
#include <iomanip>
#include <filesystem>
#include <fstream>
#include <cstdint>
#include <algorithm>
#ifndef NOMINMAX
#define NOMINMAX
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

namespace decomp::utils {

inline std::string wide_to_utf8(const std::wstring& wstr) {
    if (wstr.empty()) return "";
    int size_needed = WideCharToMultiByte(CP_UTF8, 0, wstr.data(), static_cast<int>(wstr.size()), nullptr, 0, nullptr, nullptr);
    if (size_needed <= 0) return "";
    std::string str(static_cast<size_t>(size_needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, wstr.data(), static_cast<int>(wstr.size()), &str[0], size_needed, nullptr, nullptr);
    return str;
}

inline std::wstring utf8_to_wide(const std::string& str) {
    if (str.empty()) return L"";
    int size_needed = MultiByteToWideChar(CP_UTF8, 0, str.data(), static_cast<int>(str.size()), nullptr, 0);
    if (size_needed <= 0) return L"";
    std::wstring wstr(static_cast<size_t>(size_needed), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, str.data(), static_cast<int>(str.size()), &wstr[0], size_needed);
    return wstr;
}

inline std::string trim(const std::string& str) {
    size_t first = str.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return "";
    size_t last = str.find_last_not_of(" \t\r\n");
    return str.substr(first, (last - first + 1));
}

inline bool starts_with(const std::string& str, const std::string& prefix) {
    return str.size() >= prefix.size() && str.compare(0, prefix.size(), prefix) == 0;
}

inline bool ends_with(const std::string& str, const std::string& suffix) {
    return str.size() >= suffix.size() && str.compare(str.size() - suffix.size(), suffix.size(), suffix) == 0;
}

inline std::string to_lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return s;
}

inline std::string to_hex(uint64_t val, int width = 8, bool prefix = true) {
    std::ostringstream ss;
    if (prefix) ss << "0x";
    ss << std::uppercase << std::hex << std::setfill('0') << std::setw(width) << val;
    return ss.str();
}

inline std::string sanitize_filename(const std::string& name) {
    std::string clean = name;
    for (char& c : clean) {
        if (c == '<' || c == '>' || c == ':' || c == '"' || c == '/' || c == '\\' || c == '|' || c == '?' || c == '*') {
            c = '_';
        }
    }
    return clean;
}

inline std::string sanitize_identifier(const std::string& name) {
    std::string out;
    out.reserve(name.size() + 2);
    for (unsigned char c : name) {
        if (std::isalnum(c) || c == '_') {
            out.push_back(static_cast<char>(c));
        } else {
            out.push_back('_');
        }
    }
    if (out.empty() || std::isdigit(static_cast<unsigned char>(out.front()))) {
        out.insert(out.begin(), '_');
    }
    return out;
}

inline std::string json_escape(const std::string& s) {
    std::ostringstream o;
    for (unsigned char c : s) {
        switch (c) {
            case '"': o << "\\\""; break;
            case '\\': o << "\\\\"; break;
            case '\b': o << "\\b"; break;
            case '\f': o << "\\f"; break;
            case '\n': o << "\\n"; break;
            case '\r': o << "\\r"; break;
            case '\t': o << "\\t"; break;
            default:
                if (c <= 0x1f) {
                    o << "\\u" << std::hex << std::setw(4) << std::setfill('0') << static_cast<int>(c);
                } else {
                    o << static_cast<char>(c);
                }
        }
    }
    return o.str();
}

inline std::string yara_escape(const std::string& s) {
    std::ostringstream o;
    for (unsigned char c : s) {
        if (c == '\\') o << "\\\\";
        else if (c == '"') o << "\\\"";
        else if (c == '\r') o << "\\r";
        else if (c == '\n') o << "\\n";
        else if (c == '\t') o << "\\t";
        else if (c < 0x20 || c >= 0x7f) {
            o << "\\x" << std::hex << std::uppercase << std::setw(2) << std::setfill('0') << static_cast<int>(c);
        } else {
            o << static_cast<char>(c);
        }
    }
    return o.str();
}

inline std::string html_escape(const std::string& s) {
    std::ostringstream o;
    for (char c : s) {
        switch (c) {
            case '&': o << "&amp;"; break;
            case '<': o << "&lt;"; break;
            case '>': o << "&gt;"; break;
            case '"': o << "&quot;"; break;
            case '\'': o << "&#39;"; break;
            default: o << c; break;
        }
    }
    return o.str();
}

inline bool read_file(const std::filesystem::path& path, std::string& out) {
    std::ifstream f(path, std::ios::in | std::ios::binary);
    if (!f.is_open()) return false;
    std::ostringstream s;
    s << f.rdbuf();
    out = s.str();
    return true;
}

inline bool write_file(const std::filesystem::path& path, const std::string& content) {
    if (path.has_parent_path()) {
        std::filesystem::create_directories(path.parent_path());
    }
    std::ofstream f(path, std::ios::out | std::ios::binary);
    if (!f.is_open()) return false;
    f.write(content.data(), static_cast<std::streamsize>(content.size()));
    return f.good();
}

// Implemented in utils.cpp
std::string strip_c_string_wrappers(const std::string& literal);
std::string unescape_c_string(const std::string& raw);
std::string mask_comments_and_strings(const std::string& code);
bool try_decode_hex_literal(const std::string& raw_hex, std::string& out_decoded, std::string& out_type);
bool try_decode_xor_string(const std::string& raw_literal, std::string& out_decoded, uint8_t& out_key);
std::string decode_xor_with_key(const std::string& raw_bytes, uint8_t key);
CtlCodeBreakdown decode_ctl_code(uint32_t code);
std::string current_timestamp();
std::string current_iso_date();
std::string calculate_sha256_file(const std::filesystem::path& path);
std::string calculate_sha256_bytes(const uint8_t* data, size_t size);
std::string calculate_md5_bytes(const uint8_t* data, size_t size);

} // namespace decomp::utils
