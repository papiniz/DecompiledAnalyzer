#include "analyzer.hpp"
#include "anti_tamper_analyzer.hpp"
#include "ai_summarizer.hpp"
#include "utils.hpp"
#include <thread>
#include <regex>
#include <unordered_set>
#include <unordered_map>
#include <algorithm>
#include <array>
#include <cstring>
#include <iostream>

namespace decomp {

namespace {

struct ApiHashEntry {
    std::string api_name;
    std::string module_name;
};

uint32_t ror13_hash(const std::string& s) {
    uint32_t h = 0;
    for (unsigned char c : s) {
        h = (h >> 13) | (h << 19);
        h += c;
    }
    return h;
}

uint32_t djb2_hash(const std::string& s) {
    uint32_t h = 5381;
    for (unsigned char c : s) {
        h = ((h << 5) + h) + c;
    }
    return h;
}

uint32_t fnv1a_32_hash(const std::string& s) {
    uint32_t h = 2166136261U;
    for (unsigned char c : s) {
        h ^= c;
        h *= 16777619U;
    }
    return h;
}

uint32_t crc32_hash(const std::string& s) {
    uint32_t crc = 0xFFFFFFFFU;
    for (unsigned char c : s) {
        crc ^= c;
        for (int b = 0; b < 8; ++b) {
            uint32_t mask = -(crc & 1U);
            crc = (crc >> 1) ^ (0xEDB88320U & mask);
        }
    }
    return ~crc;
}

struct ApiHashTables {
    std::unordered_map<uint32_t, ApiHashEntry> ror13;
    std::unordered_map<uint32_t, ApiHashEntry> djb2;
    std::unordered_map<uint32_t, ApiHashEntry> fnv1a;
    std::unordered_map<uint32_t, ApiHashEntry> crc32;

    ApiHashTables() {
        const std::vector<std::pair<const char*, const char*>> apis = {
            {"LoadLibraryA", "kernel32.dll"}, {"LoadLibraryW", "kernel32.dll"},
            {"LoadLibraryExA", "kernel32.dll"}, {"LoadLibraryExW", "kernel32.dll"},
            {"GetProcAddress", "kernel32.dll"}, {"GetModuleHandleA", "kernel32.dll"},
            {"GetModuleHandleW", "kernel32.dll"}, {"VirtualAlloc", "kernel32.dll"},
            {"VirtualAllocEx", "kernel32.dll"}, {"VirtualProtect", "kernel32.dll"},
            {"VirtualProtectEx", "kernel32.dll"}, {"VirtualFree", "kernel32.dll"},
            {"WriteProcessMemory", "kernel32.dll"}, {"ReadProcessMemory", "kernel32.dll"},
            {"CreateRemoteThread", "kernel32.dll"}, {"OpenProcess", "kernel32.dll"},
            {"CreateProcessA", "kernel32.dll"}, {"CreateProcessW", "kernel32.dll"},
            {"CreateThread", "kernel32.dll"}, {"ResumeThread", "kernel32.dll"},
            {"SuspendThread", "kernel32.dll"}, {"QueueUserAPC", "kernel32.dll"},
            {"SetThreadContext", "kernel32.dll"}, {"GetThreadContext", "kernel32.dll"},
            {"IsDebuggerPresent", "kernel32.dll"}, {"CheckRemoteDebuggerPresent", "kernel32.dll"},
            {"OutputDebugStringA", "kernel32.dll"}, {"OutputDebugStringW", "kernel32.dll"},
            {"WinExec", "kernel32.dll"}, {"ExitProcess", "kernel32.dll"},
            {"TerminateProcess", "kernel32.dll"}, {"CreateFileA", "kernel32.dll"},
            {"CreateFileW", "kernel32.dll"}, {"WriteFile", "kernel32.dll"},
            {"ReadFile", "kernel32.dll"}, {"CreateToolhelp32Snapshot", "kernel32.dll"},
            {"Process32FirstW", "kernel32.dll"}, {"Process32NextW", "kernel32.dll"},
            {"AddVectoredExceptionHandler", "kernel32.dll"},
            {"NtAllocateVirtualMemory", "ntdll.dll"}, {"NtProtectVirtualMemory", "ntdll.dll"},
            {"NtWriteVirtualMemory", "ntdll.dll"}, {"NtReadVirtualMemory", "ntdll.dll"},
            {"NtCreateThreadEx", "ntdll.dll"}, {"NtQueryInformationProcess", "ntdll.dll"},
            {"NtSetInformationThread", "ntdll.dll"}, {"NtQuerySystemInformation", "ntdll.dll"},
            {"NtMapViewOfSection", "ntdll.dll"}, {"NtUnmapViewOfSection", "ntdll.dll"},
            {"RtlCreateUserThread", "ntdll.dll"}, {"LdrLoadDll", "ntdll.dll"},
            {"LdrGetProcedureAddress", "ntdll.dll"}, {"ZwAllocateVirtualMemory", "ntdll.dll"},
            {"ZwProtectVirtualMemory", "ntdll.dll"}, {"ZwCreateSection", "ntdll.dll"},
            {"ShellExecuteA", "shell32.dll"}, {"ShellExecuteW", "shell32.dll"},
            {"URLDownloadToFileA", "urlmon.dll"}, {"URLDownloadToFileW", "urlmon.dll"},
            {"InternetOpenA", "wininet.dll"}, {"InternetOpenUrlA", "wininet.dll"},
            {"InternetReadFile", "wininet.dll"}, {"HttpOpenRequestA", "wininet.dll"},
            {"HttpSendRequestA", "wininet.dll"}, {"WinHttpOpen", "winhttp.dll"},
            {"WinHttpConnect", "winhttp.dll"}, {"WinHttpOpenRequest", "winhttp.dll"},
            {"WinHttpSendRequest", "winhttp.dll"}, {"WSAStartup", "ws2_32.dll"},
            {"WSASocketA", "ws2_32.dll"}, {"connect", "ws2_32.dll"},
            {"send", "ws2_32.dll"}, {"recv", "ws2_32.dll"},
            {"RegOpenKeyExA", "advapi32.dll"}, {"RegOpenKeyExW", "advapi32.dll"},
            {"RegSetValueExA", "advapi32.dll"}, {"RegSetValueExW", "advapi32.dll"},
            {"CreateServiceA", "advapi32.dll"}, {"CreateServiceW", "advapi32.dll"},
            {"StartServiceA", "advapi32.dll"}, {"AdjustTokenPrivileges", "advapi32.dll"},
            {"CryptEncrypt", "advapi32.dll"}, {"CryptDecrypt", "advapi32.dll"},
            {"BCryptEncrypt", "bcrypt.dll"}, {"BCryptDecrypt", "bcrypt.dll"},
            {"MessageBoxA", "user32.dll"}, {"MessageBoxW", "user32.dll"},
            {"FindWindowA", "user32.dll"}, {"SetWindowsHookExA", "user32.dll"}
        };

        for (const auto& [api, mod] : apis) {
            ApiHashEntry e{api, mod};
            ror13[ror13_hash(api)] = e;
            djb2[djb2_hash(api)] = e;
            fnv1a[fnv1a_32_hash(api)] = e;
            crc32[crc32_hash(api)] = e;
        }
    }
};

const ApiHashTables& get_api_hash_tables() {
    static const ApiHashTables tables;
    return tables;
}

bool contains_whole_word(const std::string& haystack, const std::string& needle) {
    size_t pos = 0;
    while ((pos = haystack.find(needle, pos)) != std::string::npos) {
        bool left_ok = (pos == 0 || !(std::isalnum(static_cast<unsigned char>(haystack[pos - 1])) || haystack[pos - 1] == '_'));
        bool right_ok = (pos + needle.size() >= haystack.size() || !(std::isalnum(static_cast<unsigned char>(haystack[pos + needle.size()])) || haystack[pos + needle.size()] == '_'));
        if (left_ok && right_ok) return true;
        pos += needle.size();
    }
    return false;
}

} // namespace

void DecompileAnalyzer::compute_cyclomatic_complexity(FunctionInfo& fn, const std::string& masked_body) {
    size_t complexity = 1;
    static const std::vector<std::string> word_branches = {
        "if", "while", "for", "case", "default"
    };

    for (const auto& kw : word_branches) {
        size_t pos = 0;
        while ((pos = masked_body.find(kw, pos)) != std::string::npos) {
            bool left_ok = (pos == 0 || !(std::isalnum(static_cast<unsigned char>(masked_body[pos - 1])) || masked_body[pos - 1] == '_'));
            bool right_ok = (pos + kw.size() >= masked_body.size() || !(std::isalnum(static_cast<unsigned char>(masked_body[pos + kw.size()])) || masked_body[pos + kw.size()] == '_'));
            if (left_ok && right_ok) ++complexity;
            pos += kw.size();
        }
    }

    const std::array<const char*, 3> op_branches = {"&&", "||", "?"};
    for (const char* op : op_branches) {
        size_t pos = 0;
        size_t len = std::strlen(op);
        while ((pos = masked_body.find(op, pos)) != std::string::npos) {
            ++complexity;
            pos += len;
        }
    }

    fn.cyclomatic_complexity = complexity;
}

void DecompileAnalyzer::extract_strings_from_body(FunctionInfo& fn) {
    const std::string& b = fn.body;
    size_t i = 0;
    std::unordered_set<std::string> seen;

    while (i < b.size()) {
        if (b[i] == '"' || (b[i] == 'L' && i + 1 < b.size() && b[i + 1] == '"')) {
            bool is_wide = (b[i] == 'L');
            size_t start = is_wide ? (i + 2) : (i + 1);
            size_t end = start;
            bool escaped = false;

            while (end < b.size()) {
                if (escaped) {
                    escaped = false;
                } else if (b[end] == '\\') {
                    escaped = true;
                } else if (b[end] == '"') {
                    break;
                }
                ++end;
            }

            if (end < b.size()) {
                std::string s = b.substr(start, end - start);
                if (s.size() >= 2 && seen.find(s) == seen.end()) {
                    seen.insert(s);
                    fn.strings.push_back((is_wide ? "L\"" : "\"") + s + "\"");
                }
                i = end + 1;
                continue;
            }
        }
        ++i;
    }
}

void DecompileAnalyzer::detect_callees(FunctionInfo& fn, const std::string& masked_body, const ParsedDecompilation& decomp) {
    std::unordered_set<std::string> found_callees;
    size_t len = masked_body.size();
    size_t start = 0;

    while (start < len) {
        while (start < len && !(std::isalnum(static_cast<unsigned char>(masked_body[start])) || masked_body[start] == '_')) {
            ++start;
        }
        if (start >= len) break;

        size_t end = start;
        while (end < len && (std::isalnum(static_cast<unsigned char>(masked_body[end])) || masked_body[end] == '_')) {
            ++end;
        }

        std::string token = masked_body.substr(start, end - start);
        start = end;

        if (token != fn.name) {
            auto it = decomp.function_index_by_name.find(token);
            if (it != decomp.function_index_by_name.end()) {
                if (found_callees.insert(token).second) {
                    fn.callees.push_back(token);
                }
            }
        }
    }
}

void DecompileAnalyzer::match_apis_and_capabilities(FunctionInfo& fn, const std::string& masked_body, const AnalysisConfig& cfg) {
    std::unordered_set<std::string> found_apis;
    std::unordered_set<std::string> found_caps;

    for (const auto& [category, api_list] : cfg.signatures) {
        for (const auto& api : api_list) {
            if (contains_whole_word(masked_body, api)) {
                if (found_apis.insert(api).second) {
                    fn.apis.push_back(api);
                }
                if (found_caps.insert(category).second) {
                    fn.capabilities.push_back(category);
                }
            }
        }
    }

    auto add_cap = [&](const std::string& cap) {
        if (found_caps.insert(cap).second) {
            fn.capabilities.push_back(cap);
        }
    };

    if (masked_body.find("23117") != std::string::npos ||
        masked_body.find("0x5A4D") != std::string::npos ||
        masked_body.find("0x5a4d") != std::string::npos) {
        add_cap("PE Header Validation (IMAGE_DOS_SIGNATURE 0x5A4D)");
    }
    if (contains_whole_word(masked_body, "MajorFunction")) {
        add_cap("IRP MajorFunction Registration");
        fn.is_dispatcher = true;
    }
    if (contains_whole_word(masked_body, "IoCreateDevice") && contains_whole_word(masked_body, "IoCreateSymbolicLink")) {
        add_cap("Driver Initialization & Device Object Creation");
    }
    if (contains_whole_word(masked_body, "KeStackAttachProcess")) {
        add_cap("Arbitrary Process Context Attachment (KAPC_STATE)");
    }
    if (contains_whole_word(masked_body, "MmCopyMemory") || contains_whole_word(masked_body, "MmCopyVirtualMemory")) {
        add_cap("Direct Kernel/User Virtual Memory Read-Write");
    }
    if (contains_whole_word(masked_body, "RtlCreateUserThread")) {
        add_cap("Remote User Thread Injection (RtlCreateUserThread)");
    }
}

void DecompileAnalyzer::detect_obfuscation_patterns(FunctionInfo& fn, const std::string& masked_body) {
    // 1. Software Page Table Walking (PML4 Traversal)
    if ((contains_whole_word(masked_body, "MmCopyMemory") || masked_body.find("PhysicalMemory") != std::string::npos || masked_body.find("Cr3") != std::string::npos) &&
        (masked_body.find("0x1FF") != std::string::npos || masked_body.find("0x1ff") != std::string::npos ||
         contains_whole_word(masked_body, "511") || masked_body.find(">> 39") != std::string::npos || masked_body.find(">> 12") != std::string::npos) &&
        (contains_whole_word(masked_body, "23117") || masked_body.find("0x5A4D") != std::string::npos || masked_body.find("0x5a4d") != std::string::npos)) {
        ObfuscationPattern pat;
        pat.function_name = fn.name;
        pat.address_str = fn.address_str;
        pat.address = fn.address;
        pat.technique = "PML4 / Software Page Table Walking";
        pat.evidence = "CR3 sayfa tablosu gezintisi (PML4/PDPT/PD/PT) ve 0x5A4D (MZ) PE baslik dogrulamasi";
        pat.underlying_purpose = "Isletim sistemi sanal bellek yoneticisini atlayarak fiziksel sayfalar uzerinden sanal adres cozumlemek";
        pat.deobf_action = "Fonksiyonu 'WalkPageTables_FindPEHeader' olarak adlandirin ve PTE/PDE yapilarini uygulayin.";
        fn.obfuscations.push_back(pat);
        if (fn.proposed_name.empty()) fn.proposed_name = "WalkPageTables_FindPEHeader";
    }

    // 2. Bitwise Value Masking
    if ((masked_body.find("& 0xF") != std::string::npos && masked_body.find("- 1") != std::string::npos) ||
        (masked_body.find("0xFFFFFFF0") != std::string::npos) ||
        (masked_body.find("BYTE4(") != std::string::npos && masked_body.find("<< 32") != std::string::npos)) {
        ObfuscationPattern pat;
        pat.function_name = fn.name;
        pat.address_str = fn.address_str;
        pat.address = fn.address;
        pat.technique = "Bitwise Aritmetik Deger Maskeleme";
        pat.evidence = "Bit maskeleme ve kaydirma operasyonlari ile paketlenmis durum kodlari";
        pat.underlying_purpose = "Dahili tamsayi durum kodlarini veya paketlenmis bayt alanlarini maskelemek";
        pat.deobf_action = "Bitfield union yapisi tanimlayin veya inline sabiti cozumleyin.";
        fn.obfuscations.push_back(pat);
        if (fn.proposed_name.empty()) fn.proposed_name = "Decode_BitwiseMaskedValue";
    }

    // 3. Dynamic Unexported API Pointer
    if (contains_whole_word(masked_body, "MmGetSystemRoutineAddress") ||
        contains_whole_word(masked_body, "GetProcAddress") ||
        contains_whole_word(masked_body, "LdrGetProcedureAddress")) {
        std::string resolved_api;
        for (const auto& s : fn.strings) {
            std::string clean = utils::strip_c_string_wrappers(s);
            if (clean.find("Create") != std::string::npos || clean.find("Thread") != std::string::npos ||
                clean.find("Process") != std::string::npos || clean.find("Virtual") != std::string::npos ||
                utils::starts_with(clean, "Rtl") || utils::starts_with(clean, "Nt") || utils::starts_with(clean, "Zw")) {
                resolved_api = clean;
                break;
            }
        }
        if (resolved_api.empty() && !fn.strings.empty()) resolved_api = utils::strip_c_string_wrappers(fn.strings.front());
        if (resolved_api.empty()) resolved_api = "Sistem Rutini";

        std::string assigned_ptr;
        static const std::regex ptr_assign_regex(R"((qword_[0-9a-fA-F]+|[a-zA-Z0-9_]+Ptr|[a-zA-Z0-9_]+fn|[a-zA-Z0-9_]+pfn)\s*=\s*(?:\([^)]+\)\s*)?(?:MmGetSystemRoutineAddress|GetProcAddress|LdrGetProcedureAddress))");
        std::smatch m;
        if (std::regex_search(masked_body, m, ptr_assign_regex)) {
            assigned_ptr = m[1].str();
        }

        ObfuscationPattern pat;
        pat.function_name = fn.name;
        pat.address_str = fn.address_str;
        pat.address = fn.address;
        pat.technique = "Dinamik API / Fonksiyon Gostericisi Gizleme";
        pat.evidence = "Dinamik API cozumu: '" + resolved_api + "'" + (!assigned_ptr.empty() ? (" -> " + assigned_ptr) : "");
        pat.underlying_purpose = "Kritik API rutinlerini statik IAT tablosundan gizlemek";
        pat.deobf_action = (!assigned_ptr.empty() ? (assigned_ptr + " sembolunu 'fn_" + resolved_api + "' olarak adlandirin.") : "Gostericiye uygun fonksiyon prototipini uygulayin.");
        fn.obfuscations.push_back(pat);
    }

    // 4. SIMD Unrolled Loop
    if ((masked_body.find("__m128") != std::string::npos || masked_body.find("__m256") != std::string::npos || masked_body.find("_mm_") != std::string::npos) &&
        (masked_body.find("for (") != std::string::npos || masked_body.find("while (") != std::string::npos)) {
        ObfuscationPattern pat;
        pat.function_name = fn.name;
        pat.address_str = fn.address_str;
        pat.address = fn.address;
        pat.technique = "Vektorel SIMD Dongu Acilimi (__m128 / __m256)";
        pat.evidence = "SIMD vektorel kayitlari ile acilmis blok bellek kopyalama / sifirlama donguleri";
        pat.underlying_purpose = "Derleyici optimizasyonu veya kod karmasiklastirmasi ile standart bellek operasyonlarini genisletmek";
        pat.deobf_action = "Donguyu standart memcpy / memset prototipi ile esleyin.";
        fn.obfuscations.push_back(pat);
        if (fn.proposed_name.empty()) fn.proposed_name = "simd_intrinsic_memcpy";
    }
}

void DecompileAnalyzer::detect_ioctls(FunctionInfo& fn, const std::string& masked_body) {
    // Verify realistic kernel IOCTL / IRP context before treating switch-case labels as IOCTL codes
    bool has_irp_context =
        contains_whole_word(masked_body, "IRP") ||
        contains_whole_word(masked_body, "IoControlCode") ||
        contains_whole_word(masked_body, "IoGetCurrentIrpStackLocation") ||
        contains_whole_word(masked_body, "IofCompleteRequest") ||
        contains_whole_word(masked_body, "DeviceIoControl") ||
        contains_whole_word(masked_body, "SystemBuffer") ||
        contains_whole_word(fn.signature, "IRP") ||
        (masked_body.find("+ 24") != std::string::npos && masked_body.find("LowPart") != std::string::npos);

    static const std::unordered_set<std::string> excluded_targets = {
        "if", "else", "while", "for", "switch", "case", "return", "sizeof", "goto", "break", "continue",
        "_mm_srli_si128", "_mm_slli_si128", "_mm_loadu_si128", "_mm_storeu_si128", "_mm_set1_epi8",
        "memcpy", "memset", "memmove", "qmemcpy", "free", "malloc"
    };

    auto is_plausible_ioctl_code = [&](uint32_t code) -> bool {
        if (has_irp_context && code >= 0x10000) return true;
        // Without explicit IRP context, only accept unambiguous CTL_CODE values in standard kernel range
        uint32_t dev_type = (code >> 16) & 0xFFFF;
        return has_irp_context && dev_type >= 0x01 && dev_type <= 0x8000 && code > 0xFFFF;
    };

    if (!has_irp_context) {
        return;
    }

    static const std::regex case_regex(R"(case\s+(0x[0-9a-fA-F]+|[0-9]+)u?:\s*(?:if\s*\([^)]*\)\s*v\d+\s*=\s*[^;]+;\s*else\s*)?(?:v\d+\s*=\s*)?([a-zA-Z0-9_]+)\s*\()");
    auto begin = std::sregex_iterator(masked_body.begin(), masked_body.end(), case_regex);
    auto end = std::sregex_iterator();

    std::unordered_set<uint32_t> seen_codes;
    for (std::sregex_iterator it = begin; it != end; ++it) {
        std::smatch m = *it;
        std::string raw_code = m[1].str();
        std::string target_func = m[2].str();

        if (excluded_targets.find(target_func) != excluded_targets.end()) continue;
        if (utils::starts_with(target_func, "_mm_") || utils::starts_with(target_func, "__")) continue;

        uint32_t code = 0;
        try {
            if (raw_code.rfind("0x", 0) == 0 || raw_code.rfind("0X", 0) == 0) {
                code = static_cast<uint32_t>(std::stoul(raw_code.substr(2), nullptr, 16));
            } else {
                code = static_cast<uint32_t>(std::stoul(raw_code, nullptr, 10));
            }
        } catch (...) { continue; }

        if (!is_plausible_ioctl_code(code)) continue;
        if (!seen_codes.insert(code).second) continue;

        IoctlDispatchInfo ioctl;
        ioctl.code = code;
        ioctl.hex_code = utils::to_hex(code, 8, true);
        ioctl.target_function = target_func;
        ioctl.ctl = utils::decode_ctl_code(code);
        ioctl.description = "DeviceIoControl Handler -> " + target_func +
                            " [" + ioctl.ctl.device_type_name + ", " + ioctl.ctl.method_name + "]";
        fn.ioctls.push_back(std::move(ioctl));
    }

    static const std::regex if_cmp_regex(R"(else\s+if\s*\(\s*LowPart\s*==\s*([0-9]+|0x[0-9a-fA-F]+)\s*\)\s*\{[\s\S]*?(sub_[0-9a-fA-F]+)\s*\()");
    auto if_begin = std::sregex_iterator(masked_body.begin(), masked_body.end(), if_cmp_regex);
    for (std::sregex_iterator it = if_begin; it != end; ++it) {
        std::smatch m = *it;
        std::string raw_code = m[1].str();
        std::string target_func = m[2].str();

        if (excluded_targets.find(target_func) != excluded_targets.end()) continue;

        uint32_t code = 0;
        try {
            if (raw_code.rfind("0x", 0) == 0 || raw_code.rfind("0X", 0) == 0) {
                code = static_cast<uint32_t>(std::stoul(raw_code.substr(2), nullptr, 16));
            } else {
                code = static_cast<uint32_t>(std::stoul(raw_code, nullptr, 10));
            }
        } catch (...) { continue; }

        if (!is_plausible_ioctl_code(code)) continue;
        if (!seen_codes.insert(code).second) continue;

        IoctlDispatchInfo ioctl;
        ioctl.code = code;
        ioctl.hex_code = utils::to_hex(code, 8, true);
        ioctl.target_function = target_func;
        ioctl.ctl = utils::decode_ctl_code(code);
        ioctl.description = "DeviceIoControl Handler (Direct Equality) -> " + target_func +
                            " [" + ioctl.ctl.device_type_name + ", " + ioctl.ctl.method_name + "]";
        fn.ioctls.push_back(std::move(ioctl));
    }

    if (!fn.ioctls.empty()) {
        fn.is_dispatcher = true;
        fn.capabilities.push_back("DeviceIoControl Dispatch Table (" + std::to_string(fn.ioctls.size()) + " IOCTLs)");
    }
}

void DecompileAnalyzer::detect_stack_strings(FunctionInfo& fn, std::vector<DecodedString>& out_decoded) {
    // Detect sequential char/int assignments like: v3[0] = 'h'; v3[1] = 't'; or v3[0] = 104;
    static const std::regex stack_char_regex(R"(([A-Za-z_][A-Za-z0-9_]*)\s*\[\s*([0-9]+)\s*\]\s*=\s*(?:'([^'\\]|\\.)'|(0x[0-9a-fA-F]{1,2}|[0-9]{2,3}))\s*;)");
    std::unordered_map<std::string, std::map<size_t, char>> var_chars;

    auto begin = std::sregex_iterator(fn.body.begin(), fn.body.end(), stack_char_regex);
    auto end = std::sregex_iterator();
    for (auto it = begin; it != end; ++it) {
        std::smatch m = *it;
        std::string var = m[1].str();
        size_t idx = 0;
        try { idx = std::stoul(m[2].str()); } catch (...) { continue; }
        if (idx > 256) continue;

        char ch = '\0';
        if (m[3].matched) {
            std::string raw_c = m[3].str();
            if (raw_c.size() == 1) ch = raw_c[0];
            else if (raw_c == "\\0") ch = '\0';
            else if (raw_c == "\\n") ch = '\n';
            else if (raw_c == "\\\\") ch = '\\';
        } else if (m[4].matched) {
            std::string num_s = m[4].str();
            try {
                unsigned long val = utils::starts_with(num_s, "0x") || utils::starts_with(num_s, "0X")
                    ? std::stoul(num_s.substr(2), nullptr, 16)
                    : std::stoul(num_s, nullptr, 10);
                if (val >= 32 && val <= 126) ch = static_cast<char>(val);
            } catch (...) {}
        }

        if (ch >= 32 && ch <= 126) {
            var_chars[var][idx] = ch;
        }
    }

    for (const auto& [var, chars] : var_chars) {
        if (chars.size() < 4) continue;
        std::string assembled;
        size_t prev_idx = chars.begin()->first;
        for (const auto& [idx, c] : chars) {
            if (idx > prev_idx + 2 && assembled.size() >= 4) {
                break;
            }
            assembled.push_back(c);
            prev_idx = idx;
        }
        if (assembled.size() >= 4) {
            DecodedString ds;
            ds.raw_value = var + "[0.." + std::to_string(assembled.size() - 1) + "]";
            ds.decoded_value = assembled;
            ds.encoding_type = "Stack String (Char-by-Char)";
            ds.source = "function: " + fn.name;
            ds.address_str = utils::to_hex(fn.address, 16);
            ds.purpose = AISummarizer::classify_string_role(assembled);
            out_decoded.push_back(std::move(ds));
        }
    }
}

void DecompileAnalyzer::resolve_api_hashes(FunctionInfo& fn, const std::string& masked_body) {
    const auto& tables = get_api_hash_tables();
    static const std::regex hex_const_regex(R"(\b0x([0-9a-fA-F]{7,8})[uUlL]*\b)");

    std::unordered_set<uint32_t> seen;
    auto begin = std::sregex_iterator(masked_body.begin(), masked_body.end(), hex_const_regex);
    auto end = std::sregex_iterator();

    for (auto it = begin; it != end; ++it) {
        uint32_t val = 0;
        try {
            val = static_cast<uint32_t>(std::stoul((*it)[1].str(), nullptr, 16));
        } catch (...) { continue; }

        // Skip common Windows status codes, masks, pointers, and aligned sizes
        if (val == 0xFFFFFFFFU || val == 0x80000000U || (val & 0xFFFF0000U) == 0xC0000000U ||
            (val & 0xFFFFU) == 0x0000U || !seen.insert(val).second) {
            continue;
        }

        auto check_table = [&](const std::unordered_map<uint32_t, ApiHashEntry>& tbl, const char* alg) {
            auto found = tbl.find(val);
            if (found != tbl.end()) {
                ResolvedApiHash h;
                h.function_name = fn.name;
                h.algorithm = alg;
                h.hash_value = val;
                h.api_name = found->second.api_name;
                h.module_name = found->second.module_name;
                fn.resolved_hashes.push_back(std::move(h));
            }
        };

        check_table(tables.ror13, "ROR13");
        check_table(tables.djb2, "DJB2");
        check_table(tables.fnv1a, "FNV1a-32");
        check_table(tables.crc32, "CRC32");
    }
}

void DecompileAnalyzer::propose_function_names(ParsedDecompilation& decomp) {
    // First pass: inspect DriverEntry for structural assignments (DriverUnload, MajorFunction[14])
    std::string detected_unload_fn;
    std::string detected_ioctl_disp;
    std::string detected_create_close;

    for (const auto& fn : decomp.functions) {
        if (fn.name == "DriverEntry") {
            std::smatch m;
            // e.g. *((_QWORD *)DriverObject + 13) = sub_... or DriverObject->DriverUnload = sub_...
            static const std::regex unload_re(R"((?:DriverUnload|\+\s*(?:13|104|0x68)\s*\))\s*=\s*(?:\([^)]+\)\s*)?(sub_[0-9a-fA-F]+))");
            if (std::regex_search(fn.body, m, unload_re)) {
                detected_unload_fn = m[1].str();
            }
            // MajorFunction[14] is offset +28 QWORDs (+224 bytes / 0xE0) in 64-bit DRIVER_OBJECT or MajorFunction[14]
            static const std::regex ioctl_re(R"((?:MajorFunction\s*\[\s*14\s*\]|\+\s*(?:28|224|0xE0)\s*\))\s*=\s*(?:\([^)]+\)\s*)?(sub_[0-9a-fA-F]+))");
            if (std::regex_search(fn.body, m, ioctl_re)) {
                detected_ioctl_disp = m[1].str();
            }
            static const std::regex create_re(R"((?:MajorFunction\s*\[\s*0\s*\]|\+\s*(?:14|112|0x70)\s*\))\s*=\s*(?:\([^)]+\)\s*)?(sub_[0-9a-fA-F]+))");
            if (std::regex_search(fn.body, m, create_re)) {
                detected_create_close = m[1].str();
            }
        }
    }

    for (auto& fn : decomp.functions) {
        if (fn.name == "DriverEntry") {
            fn.proposed_name = "DriverEntry";
        } else if (fn.is_dispatcher && !fn.ioctls.empty()) {
            fn.proposed_name = "IRP_MJ_DEVICE_CONTROL_Dispatcher";
        } else if (!detected_ioctl_disp.empty() && fn.name == detected_ioctl_disp) {
            fn.proposed_name = "IRP_MJ_DEVICE_CONTROL_Dispatcher";
        } else if (!detected_unload_fn.empty() && fn.name == detected_unload_fn) {
            fn.proposed_name = "DriverUnload_Handler";
        } else if (!detected_create_close.empty() && fn.name == detected_create_close && fn.line_count <= 40) {
            fn.proposed_name = "IRP_MJ_CREATE_CLOSE_Handler";
        } else if (contains_whole_word(fn.body, "IoDeleteSymbolicLink") && contains_whole_word(fn.body, "IoDeleteDevice") && fn.line_count <= 50) {
            fn.proposed_name = "DriverUnload_Handler";
        } else if (contains_whole_word(fn.body, "IofCompleteRequest") && !fn.is_dispatcher && fn.ioctls.empty() && fn.line_count <= 25) {
            fn.proposed_name = "IRP_MJ_CREATE_CLOSE_Handler";
        } else if (contains_whole_word(fn.body, "_security_init_cookie") && fn.line_count <= 25) {
            fn.proposed_name = "DriverEntry_SecurityCookieThunk";
        } else if (contains_whole_word(fn.body, "KeBugCheckEx") && fn.line_count <= 25) {
            fn.proposed_name = "Trigger_KeBugCheckEx";
        }
    }

    // Second pass: name IOCTL worker targets
    for (auto& fn : decomp.functions) {
        for (const auto& caller_name : fn.callers) {
            auto it = decomp.function_index_by_name.find(caller_name);
            if (it == decomp.function_index_by_name.end()) continue;
            const auto& caller = decomp.functions[it->second];
            for (const auto& io : caller.ioctls) {
                if (io.target_function != fn.name) continue;
                if (contains_whole_word(fn.body, "ZwAllocateVirtualMemory") || contains_whole_word(fn.body, "NtAllocateVirtualMemory")) {
                    fn.proposed_name = "Ioctl_AllocateTargetVirtualMemory";
                } else if (contains_whole_word(fn.body, "RtlCreateUserThread") || contains_whole_word(fn.body, "ZwQueryInformationThread")) {
                    fn.proposed_name = "Ioctl_InjectRemoteUserThread";
                } else if (contains_whole_word(fn.body, "ZwProtectVirtualMemory") || contains_whole_word(fn.body, "NtProtectVirtualMemory")) {
                    fn.proposed_name = "Ioctl_ZwProtectTargetVirtualMemory";
                } else if (contains_whole_word(fn.body, "MmCopyVirtualMemory")) {
                    fn.proposed_name = "Ioctl_MmCopyVirtualMemoryWorker";
                } else if (contains_whole_word(fn.body, "MmMapIoSpace")) {
                    fn.proposed_name = "Ioctl_PhysicalMapMemoryWorker";
                } else if (contains_whole_word(fn.body, "ZwCreateSection")) {
                    fn.proposed_name = "Ioctl_SectionMapMemoryWorker";
                } else if (fn.proposed_name.empty()) {
                    fn.proposed_name = "Ioctl_DispatchTarget_" + io.hex_code;
                }
            }
        }
    }

    // Third pass: ensure every non-empty proposed_name is unique across functions (for IDAPython / Ghidra)
    std::unordered_map<std::string, size_t> name_counts;
    for (const auto& fn : decomp.functions) {
        if (!fn.proposed_name.empty()) {
            name_counts[fn.proposed_name]++;
        }
    }
    for (auto& fn : decomp.functions) {
        if (!fn.proposed_name.empty() && name_counts[fn.proposed_name] > 1 && fn.proposed_name != fn.name) {
            std::string suffix = !fn.address_str.empty() ? fn.address_str : utils::to_hex(fn.address, 8, false);
            fn.proposed_name += "_" + suffix;
        }
    }

    // Fourth pass: backfill proposed_target_name on IOCTL entries
    for (auto& fn : decomp.functions) {
        for (auto& io : fn.ioctls) {
            auto it = decomp.function_index_by_name.find(io.target_function);
            if (it != decomp.function_index_by_name.end()) {
                io.proposed_target_name = decomp.functions[it->second].proposed_name;
            }
        }
    }
}

void DecompileAnalyzer::decode_global_constants(ParsedDecompilation& decomp) {
    static const std::regex hex_lit_regex(R"((0x[0-9a-fA-F]{8,32})LL?)");

    for (const auto& g : decomp.globals) {
        if (!g.value.empty()) {
            DecodedString ds;
            ds.raw_value = g.value;
            ds.decoded_value = g.value;
            ds.encoding_type = "ASCII Literal";
            ds.source = "global: " + g.name;
            ds.address_str = g.address_str;
            ds.purpose = AISummarizer::classify_string_role(g.value);
            decomp.decoded_strings.push_back(std::move(ds));
        }

        std::smatch m;
        if (std::regex_search(g.raw_line, m, hex_lit_regex)) {
            std::string hex_str = m[1].str();
            std::string decoded;
            std::string enc_type;
            if (utils::try_decode_hex_literal(hex_str, decoded, enc_type)) {
                DecodedString ds;
                ds.raw_value = hex_str;
                ds.decoded_value = decoded;
                ds.encoding_type = enc_type;
                ds.source = "global: " + g.name;
                ds.address_str = g.address_str;
                ds.purpose = "Gizli Dize Sabiti: " + AISummarizer::classify_string_role(decoded) + " (" + decoded + ")";
                decomp.decoded_strings.push_back(std::move(ds));
            }
        }
    }
}

void DecompileAnalyzer::decode_function_strings(ParsedDecompilation& decomp) {
    // 1. Identify XOR decryption helper functions (functions using '^' over byte pointer/array)
    std::unordered_set<std::string> xor_helpers;
    for (const auto& fn : decomp.functions) {
        if (fn.body.find('^') != std::string::npos &&
            (fn.body.find("while") != std::string::npos || fn.body.find("for") != std::string::npos) &&
            fn.line_count <= 80) {
            xor_helpers.insert(fn.name);
        }
    }

    std::unordered_set<std::string> already_decoded_raw;

    // 2. Match explicit call-site XOR keys inside functions calling XOR helpers
    static const std::regex call_key_regex(R"(([A-Za-z_][A-Za-z0-9_]*)\s*\([^;]*?,\s*(?:0x([0-9a-fA-F]+)|([0-9]+))[uUlL]*\s*\)\s*;)");
    for (const auto& fn : decomp.functions) {
        if (fn.strings.empty()) continue;

        uint8_t detected_call_key = 0;
        if (!xor_helpers.empty()) {
            auto begin = std::sregex_iterator(fn.body.begin(), fn.body.end(), call_key_regex);
            auto end = std::sregex_iterator();
            for (auto it = begin; it != end; ++it) {
                std::string callee = (*it)[1].str();
                if (xor_helpers.find(callee) != xor_helpers.end()) {
                    try {
                        unsigned long k = (*it)[2].matched
                            ? std::stoul((*it)[2].str(), nullptr, 16)
                            : std::stoul((*it)[3].str(), nullptr, 10);
                        if (k >= 1 && k <= 255) {
                            detected_call_key = static_cast<uint8_t>(k);
                            break;
                        }
                    } catch (...) {}
                }
            }
        }

        for (const auto& raw_lit : fn.strings) {
            std::string bytes = utils::strip_c_string_wrappers(raw_lit);
            if (bytes.size() < 4) continue;

            if (detected_call_key != 0) {
                std::string dec = utils::decode_xor_with_key(bytes, detected_call_key);
                bool all_print = !dec.empty();
                for (unsigned char c : dec) {
                    if ((c < 0x20 && c != '\r' && c != '\n' && c != '\t') || c >= 0x7F) {
                        all_print = false;
                        break;
                    }
                }
                if (all_print && already_decoded_raw.insert(raw_lit).second) {
                    DecodedString ds;
                    ds.raw_value = raw_lit;
                    ds.decoded_value = dec;
                    ds.encoding_type = "XOR (Key " + utils::to_hex(detected_call_key, 2, true) + ", Call-Site)";
                    ds.source = "function: " + fn.name;
                    ds.address_str = utils::to_hex(fn.address, 16);
                    ds.purpose = "Deobfuscated String: " + AISummarizer::classify_string_role(dec);
                    decomp.decoded_strings.push_back(std::move(ds));
                    continue;
                }
            }

            std::string heur_dec;
            uint8_t heur_key = 0;
            if (utils::try_decode_xor_string(raw_lit, heur_dec, heur_key) && already_decoded_raw.insert(raw_lit).second) {
                DecodedString ds;
                ds.raw_value = raw_lit;
                ds.decoded_value = heur_dec;
                ds.encoding_type = "XOR (Key " + utils::to_hex(heur_key, 2, true) + ", Heuristic)";
                ds.source = "function: " + fn.name;
                ds.address_str = utils::to_hex(fn.address, 16);
                ds.purpose = "Deobfuscated String: " + AISummarizer::classify_string_role(heur_dec);
                decomp.decoded_strings.push_back(std::move(ds));
            }
        }
    }
}

void DecompileAnalyzer::analyze_single_function(FunctionInfo& fn, const ParsedDecompilation& decomp, const AnalysisConfig& cfg) {
    std::string masked = utils::mask_comments_and_strings(fn.body);
    compute_cyclomatic_complexity(fn, masked);
    extract_strings_from_body(fn);
    detect_callees(fn, masked, decomp);
    match_apis_and_capabilities(fn, masked, cfg);
    detect_obfuscation_patterns(fn, masked);
    detect_ioctls(fn, masked);
    resolve_api_hashes(fn, masked);
}

void DecompileAnalyzer::analyze_all(ParsedDecompilation& decomp, const AnalysisConfig& cfg) {
    size_t total = decomp.functions.size();
    if (total == 0) return;

    size_t num_threads = cfg.workers > 0 ? cfg.workers : std::thread::hardware_concurrency();
    if (num_threads == 0) num_threads = 4;
    if (num_threads > total) num_threads = total;

    std::vector<std::thread> workers;
    size_t chunk_size = (total + num_threads - 1) / num_threads;

    for (size_t t = 0; t < num_threads; ++t) {
        size_t start_idx = t * chunk_size;
        size_t end_idx = (std::min)(start_idx + chunk_size, total);
        if (start_idx >= total) break;

        workers.emplace_back([start_idx, end_idx, &decomp, &cfg]() {
            for (size_t i = start_idx; i < end_idx; ++i) {
                analyze_single_function(decomp.functions[i], decomp, cfg);
            }
        });
    }

    for (auto& w : workers) {
        if (w.joinable()) w.join();
    }

    // Collect callers before name proposal needs caller context
    for (auto& fn : decomp.functions) fn.callers.clear();
    for (const auto& caller_fn : decomp.functions) {
        for (const auto& callee_name : caller_fn.callees) {
            auto it = decomp.function_index_by_name.find(callee_name);
            if (it != decomp.function_index_by_name.end()) {
                decomp.functions[it->second].callers.push_back(caller_fn.name);
            }
        }
    }

    decode_global_constants(decomp);
    decode_function_strings(decomp);
    for (auto& fn : decomp.functions) {
        detect_stack_strings(fn, decomp.decoded_strings);
    }

    propose_function_names(decomp);

    decomp.all_obfuscations.clear();
    decomp.all_resolved_hashes.clear();
    for (const auto& fn : decomp.functions) {
        for (const auto& obf : fn.obfuscations) {
            decomp.all_obfuscations.push_back(obf);
        }
        for (const auto& h : fn.resolved_hashes) {
            decomp.all_resolved_hashes.push_back(h);
        }
    }

    decomp.anti_tamper = AntiTamperAnalyzer::analyze_source(decomp);
}

} // namespace decomp
