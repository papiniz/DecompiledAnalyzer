#pragma once

#include "types.hpp"
#include "utils.hpp"
#include <iostream>
#include <fstream>
#include <sstream>
#include <algorithm>

namespace decomp {

class ConfigManager {
public:
    static std::string normalize_signature_category(const std::string& raw_cat) {
        std::string low = utils::to_lower(utils::trim(raw_cat));
        if (low == "evasion") return "Evasion & Anti-Analysis";
        if (low == "injection") return "Code Injection & Thread Execution";
        if (low == "persistence") return "Persistence & Service Control";
        if (low == "cryptography") return "Cryptography & Encoding";
        return utils::trim(raw_cat);
    }

    static AnalysisConfig load_config(const std::string& config_path) {
        AnalysisConfig cfg;
        set_default_signatures(cfg);

        if (config_path.empty() || !std::filesystem::exists(config_path)) {
            return cfg;
        }

        std::string content;
        if (!utils::read_file(config_path, content)) {
            return cfg;
        }

        std::istringstream stream(content);
        std::string line;
        std::string current_section;
        std::string current_category;
        std::string current_export_key;

        while (std::getline(stream, line)) {
            std::string trimmed = utils::trim(line);
            if (trimmed.empty() || trimmed[0] == '#') continue;

            if (trimmed == "signatures:") {
                current_section = "signatures";
                current_category.clear();
                continue;
            } else if (trimmed == "engine:") {
                current_section = "engine";
                continue;
            } else if (trimmed == "export:") {
                current_section = "export";
                current_export_key.clear();
                continue;
            }

            if (current_section == "engine") {
                if (utils::starts_with(trimmed, "parallel_workers:")) {
                    try {
                        cfg.workers = std::stoul(utils::trim(trimmed.substr(17)));
                    } catch (...) {}
                } else if (utils::starts_with(trimmed, "max_function_lines:")) {
                    try {
                        cfg.max_chunk_lines = std::stoul(utils::trim(trimmed.substr(19)));
                    } catch (...) {}
                } else if (utils::starts_with(trimmed, "chunk_strategy:")) {
                    cfg.chunk_strategy = strip_quotes(utils::trim(trimmed.substr(15)));
                } else if (utils::starts_with(trimmed, "strip_ida_comments:")) {
                    std::string val = utils::to_lower(utils::trim(trimmed.substr(19)));
                    cfg.strip_comments = (val == "true" || val == "1" || val == "yes");
                } else if (utils::starts_with(trimmed, "default_delay_seconds:")) {
                    try {
                        uint32_t d = static_cast<uint32_t>(std::stoul(utils::trim(trimmed.substr(22))));
                        if (d >= 1 && d <= 300) cfg.default_delay_seconds = d;
                    } catch (...) {}
                } else if (utils::starts_with(trimmed, "decompiler_path:")) {
                    cfg.decompiler_path = strip_quotes(utils::trim(trimmed.substr(16)));
                }
            } else if (current_section == "signatures") {
                if (trimmed.back() == ':') {
                    current_category = normalize_signature_category(trimmed.substr(0, trimmed.size() - 1));
                    cfg.signatures[current_category];
                } else if (trimmed[0] == '-' && !current_category.empty()) {
                    std::string sig = strip_quotes(utils::trim(trimmed.substr(1)));
                    if (!sig.empty()) {
                        auto& list = cfg.signatures[current_category];
                        if (std::find(list.begin(), list.end(), sig) == list.end()) {
                            list.push_back(sig);
                        }
                    }
                }
            } else if (current_section == "export") {
                if (utils::starts_with(trimmed, "format:")) {
                    current_export_key = "format";
                    cfg.export_markdown = false;
                    cfg.export_json = false;
                    cfg.export_html = false;
                } else if (utils::starts_with(trimmed, "include_full_callgraph:")) {
                    current_export_key.clear();
                    std::string val = utils::to_lower(utils::trim(trimmed.substr(23)));
                    cfg.include_full_callgraph = (val == "true" || val == "1" || val == "yes");
                } else if (trimmed[0] == '-' && current_export_key == "format") {
                    std::string fmt = utils::to_lower(strip_quotes(utils::trim(trimmed.substr(1))));
                    if (fmt == "markdown" || fmt == "md") cfg.export_markdown = true;
                    else if (fmt == "json") cfg.export_json = true;
                    else if (fmt == "html") cfg.export_html = true;
                }
            }
        }

        return cfg;
    }

    static bool save_config(const std::string& config_path, const AnalysisConfig& cfg) {
        std::ostringstream ss;
        ss << "engine:\n";
        ss << "  parallel_workers: " << cfg.workers << "\n";
        ss << "  chunk_strategy: \"" << cfg.chunk_strategy << "\"\n";
        ss << "  max_function_lines: " << cfg.max_chunk_lines << "\n";
        ss << "  strip_ida_comments: " << (cfg.strip_comments ? "true" : "false") << "\n";
        ss << "  default_delay_seconds: " << cfg.default_delay_seconds << "\n";
        if (!cfg.decompiler_path.empty()) {
            ss << "  decompiler_path: \"" << cfg.decompiler_path << "\"\n";
        }
        ss << "\nsignatures:\n";
        for (const auto& [cat, apis] : cfg.signatures) {
            ss << "  " << cat << ":\n";
            for (const auto& api : apis) {
                ss << "    - \"" << api << "\"\n";
            }
        }
        ss << "\nexport:\n";
        ss << "  format:\n";
        if (cfg.export_markdown) ss << "    - \"markdown\"\n";
        if (cfg.export_json) ss << "    - \"json\"\n";
        if (cfg.export_html) ss << "    - \"html\"\n";
        ss << "  include_full_callgraph: " << (cfg.include_full_callgraph ? "true" : "false") << "\n";
        return utils::write_file(config_path, ss.str());
    }

private:
    static std::string strip_quotes(std::string s) {
        if (s.size() >= 2 && ((s.front() == '"' && s.back() == '"') || (s.front() == '\'' && s.back() == '\''))) {
            return s.substr(1, s.size() - 2);
        }
        return s;
    }

    static void set_default_signatures(AnalysisConfig& cfg) {
        cfg.signatures["Kernel & Driver Control"] = {
            "IoCreateDevice", "IoCreateSymbolicLink", "IoDeleteDevice", "IoDeleteSymbolicLink",
            "IofCompleteRequest", "IoGetCurrentProcess", "KeBugCheckEx", "KeInvalidateAllCaches"
        };
        cfg.signatures["Process Attachment & Memory Access"] = {
            "KeStackAttachProcess", "KeUnstackDetachProcess", "MmCopyVirtualMemory", "MmCopyMemory",
            "MmMapIoSpace", "MmUnmapIoSpace", "MmGetPhysicalAddress", "MmGetSystemRoutineAddress",
            "PsLookupProcessByProcessId", "PsLookupThreadByThreadId", "PsGetProcessSectionBaseAddress",
            "ObReferenceObjectByHandle", "ObOpenObjectByPointer", "ObfDereferenceObject"
        };
        cfg.signatures["Virtual Memory Allocation & Protection"] = {
            "ZwAllocateVirtualMemory", "ZwProtectVirtualMemory", "ZwMapViewOfSection", "ZwCreateSection",
            "VirtualAllocEx", "VirtualAlloc", "VirtualProtect", "VirtualProtectEx",
            "WriteProcessMemory", "ReadProcessMemory"
        };
        cfg.signatures["Code Injection & Thread Execution"] = {
            "RtlCreateUserThread", "CreateRemoteThread", "QueueUserAPC", "SetWindowsHookEx",
            "ZwQueryInformationThread", "ZwWaitForSingleObject", "ZwCreateFile", "ZwClose"
        };
        cfg.signatures["Evasion & Anti-Analysis"] = {
            "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
            "OutputDebugString", "OutputDebugStringA", "OutputDebugStringW", "ZwQuerySystemInformation"
        };
        cfg.signatures["Persistence & Service Control"] = {
            "RegSetValueExA", "RegSetValueExW", "CreateServiceA", "CreateServiceW"
        };
        cfg.signatures["Cryptography & Encoding"] = {
            "CryptEncrypt", "CryptDecrypt", "BCryptEncrypt", "BCryptDecrypt",
            "CryptGenRandom", "CryptAcquireContext"
        };
    }
};

} // namespace decomp
