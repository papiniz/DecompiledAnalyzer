#include "utils.hpp"
#include <bcrypt.h>
#include <array>
#include <chrono>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <sstream>

namespace decomp::utils {

std::string strip_c_string_wrappers(const std::string& literal) {
    std::string s = trim(literal);
    if (s.size() >= 3 && (s[0] == 'L' || s[0] == 'u' || s[0] == 'U') && s[1] == '"' && s.back() == '"') {
        return unescape_c_string(s.substr(2, s.size() - 3));
    }
    if (s.size() >= 4 && s[0] == 'u' && s[1] == '8' && s[2] == '"' && s.back() == '"') {
        return unescape_c_string(s.substr(3, s.size() - 4));
    }
    if (s.size() >= 2 && s.front() == '"' && s.back() == '"') {
        return unescape_c_string(s.substr(1, s.size() - 2));
    }
    return s;
}

std::string unescape_c_string(const std::string& raw) {
    std::string out;
    out.reserve(raw.size());
    for (size_t i = 0; i < raw.size(); ++i) {
        if (raw[i] == '\\' && i + 1 < raw.size()) {
            char next = raw[++i];
            switch (next) {
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                case '\\': out.push_back('\\'); break;
                case '"': out.push_back('"'); break;
                case '\'': out.push_back('\''); break;
                case '0': out.push_back('\0'); break;
                case 'x': {
                    if (i + 2 < raw.size()) {
                        std::string hx = raw.substr(i + 1, 2);
                        try {
                            char val = static_cast<char>(std::stoul(hx, nullptr, 16));
                            out.push_back(val);
                            i += 2;
                            break;
                        } catch (...) {}
                    }
                    out.push_back('x');
                    break;
                }
                default:
                    out.push_back(next);
                    break;
            }
        } else {
            out.push_back(raw[i]);
        }
    }
    return out;
}

std::string mask_comments_and_strings(const std::string& code) {
    std::string masked = code;
    bool in_line_comment = false;
    bool in_block_comment = false;
    bool in_string = false;
    bool in_char = false;
    bool escaped = false;

    for (size_t i = 0; i < masked.size(); ++i) {
        char c = masked[i];
        char next_c = (i + 1 < masked.size()) ? masked[i + 1] : '\0';

        if (in_line_comment) {
            if (c == '\n') {
                in_line_comment = false;
            } else {
                masked[i] = ' ';
            }
            continue;
        }

        if (in_block_comment) {
            if (c == '*' && next_c == '/') {
                masked[i] = ' ';
                masked[i + 1] = ' ';
                ++i;
                in_block_comment = false;
            } else if (c != '\n' && c != '\r') {
                masked[i] = ' ';
            }
            continue;
        }

        if (in_string) {
            if (c != '\n' && c != '\r') {
                masked[i] = ' ';
            }
            if (escaped) {
                escaped = false;
            } else if (c == '\\') {
                escaped = true;
            } else if (c == '"') {
                in_string = false;
            }
            continue;
        }

        if (in_char) {
            if (c != '\n' && c != '\r') {
                masked[i] = ' ';
            }
            if (escaped) {
                escaped = false;
            } else if (c == '\\') {
                escaped = true;
            } else if (c == '\'') {
                in_char = false;
            }
            continue;
        }

        if (c == '/' && next_c == '/') {
            masked[i] = ' ';
            masked[i + 1] = ' ';
            ++i;
            in_line_comment = true;
        } else if (c == '/' && next_c == '*') {
            masked[i] = ' ';
            masked[i + 1] = ' ';
            ++i;
            in_block_comment = true;
        } else if (c == '"') {
            masked[i] = ' ';
            in_string = true;
            escaped = false;
        } else if (c == '\'') {
            masked[i] = ' ';
            in_char = true;
            escaped = false;
        }
    }

    return masked;
}

bool try_decode_hex_literal(const std::string& raw_hex, std::string& out_decoded, std::string& out_type) {
    std::string clean = trim(raw_hex);
    if (starts_with(clean, "0x") || starts_with(clean, "0X")) {
        clean = clean.substr(2);
    }
    while (!clean.empty() && (clean.back() == 'L' || clean.back() == 'l' || clean.back() == 'U' || clean.back() == 'u')) {
        clean.pop_back();
    }
    if (clean.size() < 4) return false;
    if (clean.size() % 2 != 0) clean = "0" + clean;

    std::vector<uint8_t> big_endian_bytes;
    big_endian_bytes.reserve(clean.size() / 2);
    for (size_t i = 0; i < clean.size(); i += 2) {
        try {
            uint8_t b = static_cast<uint8_t>(std::stoul(clean.substr(i, 2), nullptr, 16));
            big_endian_bytes.push_back(b);
        } catch (...) {
            return false;
        }
    }

    std::vector<uint8_t> le_bytes(big_endian_bytes.rbegin(), big_endian_bytes.rend());

    // 1. Check UTF-16 LE (restore stripped MSB 0x00 if hex literal dropped leading zero byte)
    std::vector<uint8_t> utf16_bytes = le_bytes;
    if (utf16_bytes.size() >= 3 && utf16_bytes.size() % 2 == 1) {
        utf16_bytes.push_back(0x00);
    }
    if (utf16_bytes.size() >= 4 && utf16_bytes.size() % 2 == 0) {
        std::string utf16_str;
        bool is_utf16 = true;
        for (size_t i = 0; i < utf16_bytes.size(); i += 2) {
            uint8_t ch = utf16_bytes[i];
            uint8_t high = utf16_bytes[i + 1];
            if (high != 0x00) {
                is_utf16 = false;
                break;
            }
            if (ch >= 32 && ch <= 126) {
                utf16_str.push_back(static_cast<char>(ch));
            } else if (ch == 0x00) {
                break;
            } else {
                is_utf16 = false;
                break;
            }
        }
        if (is_utf16 && utf16_str.size() >= 3) {
            out_decoded = utf16_str;
            out_type = "UTF-16 (Hidden in xmmword/constant)";
            return true;
        }
    }

    // 2. Check ASCII string
    std::string ascii_str;
    bool is_ascii = true;
    for (uint8_t b : le_bytes) {
        if (b >= 32 && b <= 126) {
            ascii_str.push_back(static_cast<char>(b));
        } else if (b == 0x00) {
            break;
        } else {
            is_ascii = false;
            break;
        }
    }
    if (is_ascii && ascii_str.size() >= 4) {
        out_decoded = ascii_str;
        out_type = "ASCII (Hidden in constant)";
        return true;
    }

    return false;
}

static int score_ascii_readability(const std::string& s, size_t& out_good_chars) {
    out_good_chars = 0;
    if (s.empty()) return -10000;

    int score = 0;
    for (size_t i = 0; i < s.size(); ++i) {
        unsigned char c = static_cast<unsigned char>(s[i]);
        if ((c < 0x20 && c != '\r' && c != '\n' && c != '\t') || c >= 0x7F) {
            return -10000;
        }
        if (std::islower(c)) {
            score += 4;
            ++out_good_chars;
        } else if (std::isupper(c)) {
            score += 3;
            ++out_good_chars;
        } else if (std::isdigit(c)) {
            score += 2;
            ++out_good_chars;
        } else if (c == ' ') {
            score += 4;
            ++out_good_chars;
        } else if (c == '.' || c == '/' || c == '\\' || c == ':' || c == '-' || c == '_') {
            score += 1;
            ++out_good_chars;
        } else if (c == '|' || c == '{' || c == '}' || c == '~' || c == '^' || c == '`' || c == '<' || c == '>' || c == '?' || c == '@') {
            score -= 6;
        } else {
            score -= 2;
        }
    }

    std::string lower = to_lower(s);
    const std::array<const char*, 12> markers = {
        "http", "://", ".exe", ".dll", ".sys", ".bat", ".mp3", ".txt", "users", "windows", "0123456789", "abcd"
    };
    for (const char* m : markers) {
        if (lower.find(m) != std::string::npos) {
            score += 15;
        }
    }
    return score;
}

std::string decode_xor_with_key(const std::string& raw_bytes, uint8_t key) {
    std::string out;
    out.reserve(raw_bytes.size());
    for (unsigned char c : raw_bytes) {
        out.push_back(static_cast<char>(c ^ key));
    }
    return out;
}

bool try_decode_xor_string(const std::string& raw_literal, std::string& out_decoded, uint8_t& out_key) {
    std::string bytes = strip_c_string_wrappers(raw_literal);
    if (bytes.size() < 8 || bytes.size() > 512) return false;

    std::string lower_orig = to_lower(bytes);
    if (lower_orig.find("http://") != std::string::npos ||
        lower_orig.find("https://") != std::string::npos ||
        lower_orig.find("\\device\\") != std::string::npos ||
        lower_orig.find("\\dosdevices\\") != std::string::npos ||
        lower_orig.find("hkey_") != std::string::npos ||
        lower_orig.find("software\\") != std::string::npos ||
        lower_orig.find(".exe") != std::string::npos ||
        lower_orig.find(".dll") != std::string::npos ||
        lower_orig.find(".sys") != std::string::npos) {
        return false;
    }

    size_t plain_good = 0;
    int plain_score = score_ascii_readability(bytes, plain_good);
    if (plain_score > 0 && plain_good * 10 >= bytes.size() * 9) {
        return false;
    }

    int best_score = plain_score;
    uint8_t best_key = 0;
    std::string best_decoded;

    for (int k = 1; k <= 255; ++k) {
        std::string cand = decode_xor_with_key(bytes, static_cast<uint8_t>(k));
        size_t cand_good = 0;
        int s = score_ascii_readability(cand, cand_good);
        if (s > best_score && cand_good * 10 >= cand.size() * 8) {
            best_score = s;
            best_key = static_cast<uint8_t>(k);
            best_decoded = std::move(cand);
        }
    }

    if (best_key != 0 && best_score >= plain_score + 18) {
        out_decoded = std::move(best_decoded);
        out_key = best_key;
        return true;
    }
    return false;
}

CtlCodeBreakdown decode_ctl_code(uint32_t code) {
    CtlCodeBreakdown b;
    b.device_type = (code >> 16) & 0xFFFF;
    b.access = (code >> 14) & 0x3;
    b.function_code = (code >> 2) & 0xFFF;
    b.method = code & 0x3;

    switch (b.device_type) {
        case 0x0001: b.device_type_name = "FILE_DEVICE_BEEP"; break;
        case 0x0002: b.device_type_name = "FILE_DEVICE_CD_ROM"; break;
        case 0x0007: b.device_type_name = "FILE_DEVICE_DISK"; break;
        case 0x0009: b.device_type_name = "FILE_DEVICE_FILE_SYSTEM"; break;
        case 0x000B: b.device_type_name = "FILE_DEVICE_KEYBOARD"; break;
        case 0x0012: b.device_type_name = "FILE_DEVICE_NETWORK"; break;
        case 0x0022: b.device_type_name = "FILE_DEVICE_UNKNOWN"; break;
        case 0x0027: b.device_type_name = "FILE_DEVICE_KS"; break;
        case 0x002D: b.device_type_name = "FILE_DEVICE_MASS_STORAGE"; break;
        case 0x0039: b.device_type_name = "FILE_DEVICE_KSEC"; break;
        default: b.device_type_name = "DEVICE_" + to_hex(b.device_type, 4, true); break;
    }

    switch (b.method) {
        case 0: b.method_name = "METHOD_BUFFERED"; break;
        case 1: b.method_name = "METHOD_IN_DIRECT"; break;
        case 2: b.method_name = "METHOD_OUT_DIRECT"; break;
        case 3: b.method_name = "METHOD_NEITHER"; break;
    }

    switch (b.access) {
        case 0: b.access_name = "FILE_ANY_ACCESS"; break;
        case 1: b.access_name = "FILE_READ_ACCESS"; break;
        case 2: b.access_name = "FILE_WRITE_ACCESS"; break;
        case 3: b.access_name = "FILE_READ_DATA|FILE_WRITE_DATA"; break;
    }

    return b;
}

std::string current_timestamp() {
    auto now = std::chrono::system_clock::now();
    std::time_t t = std::chrono::system_clock::to_time_t(now);
    std::tm tm{};
    localtime_s(&tm, &t);
    std::ostringstream ss;
    ss << std::put_time(&tm, "%Y-%m-%d %H:%M:%S");
    return ss.str();
}

std::string current_iso_date() {
    auto now = std::chrono::system_clock::now();
    std::time_t t = std::chrono::system_clock::to_time_t(now);
    std::tm tm{};
    localtime_s(&tm, &t);
    std::ostringstream ss;
    ss << std::put_time(&tm, "%Y-%m-%d");
    return ss.str();
}

static std::string bcrypt_hash_bytes(const wchar_t* alg_id, const uint8_t* data, size_t size) {
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    if (BCryptOpenAlgorithmProvider(&hAlg, alg_id, nullptr, 0) != 0) {
        return "";
    }

    DWORD hashObjSize = 0, cbData = 0, hashLen = 0;
    BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&hashObjSize), sizeof(hashObjSize), &cbData, 0);
    BCryptGetProperty(hAlg, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&hashLen), sizeof(hashLen), &cbData, 0);

    std::vector<uint8_t> hashObj(hashObjSize);
    std::vector<uint8_t> digest(hashLen);

    std::string out;
    if (BCryptCreateHash(hAlg, &hHash, hashObj.data(), hashObjSize, nullptr, 0, 0) == 0) {
        if (size == 0 || BCryptHashData(hHash, const_cast<PUCHAR>(data), static_cast<ULONG>(size), 0) == 0) {
            if (BCryptFinishHash(hHash, digest.data(), hashLen, 0) == 0) {
                std::ostringstream ss;
                ss << std::hex << std::setfill('0');
                for (uint8_t b : digest) {
                    ss << std::setw(2) << static_cast<int>(b);
                }
                out = ss.str();
            }
        }
        BCryptDestroyHash(hHash);
    }
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return out;
}

std::string calculate_sha256_bytes(const uint8_t* data, size_t size) {
    return bcrypt_hash_bytes(BCRYPT_SHA256_ALGORITHM, data, size);
}

std::string calculate_md5_bytes(const uint8_t* data, size_t size) {
    return bcrypt_hash_bytes(BCRYPT_MD5_ALGORITHM, data, size);
}

std::string calculate_sha256_file(const std::filesystem::path& path) {
    std::ifstream file(path, std::ios::binary);
    if (!file.is_open()) return "UNREADABLE";

    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) {
        return "ERROR";
    }

    DWORD hashObjSize = 0, cbData = 0, hashLen = 0;
    BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&hashObjSize), sizeof(hashObjSize), &cbData, 0);
    BCryptGetProperty(hAlg, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&hashLen), sizeof(hashLen), &cbData, 0);

    std::vector<uint8_t> hashObj(hashObjSize);
    std::vector<uint8_t> digest(hashLen);
    std::string out = "ERROR";

    if (BCryptCreateHash(hAlg, &hHash, hashObj.data(), hashObjSize, nullptr, 0, 0) == 0) {
        char buf[65536];
        bool ok = true;
        while (file.read(buf, sizeof(buf)) || file.gcount() > 0) {
            ULONG bytes = static_cast<ULONG>(file.gcount());
            if (bytes > 0 && BCryptHashData(hHash, reinterpret_cast<PUCHAR>(buf), bytes, 0) != 0) {
                ok = false;
                break;
            }
        }
        if (ok && BCryptFinishHash(hHash, digest.data(), hashLen, 0) == 0) {
            std::ostringstream ss;
            ss << std::hex << std::setfill('0');
            for (uint8_t b : digest) {
                ss << std::setw(2) << static_cast<int>(b);
            }
            out = ss.str();
        }
        BCryptDestroyHash(hHash);
    }
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return out;
}

} // namespace decomp::utils
