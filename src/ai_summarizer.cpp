#include "ai_summarizer.hpp"
#include "utils.hpp"
#include <algorithm>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

namespace decomp {

namespace {

void add_unique(std::vector<std::string>& vec, const std::string& val, size_t max_items = 256) {
    if (val.empty() || vec.size() >= max_items) return;
    if (std::find(vec.begin(), vec.end(), val) == vec.end()) {
        vec.push_back(val);
    }
}

bool has_api_token(const ParsedDecompilation& decomp, const std::string& needle_lower) {
    for (const auto& f : decomp.functions) {
        for (const auto& a : f.apis) {
            if (utils::to_lower(a).find(needle_lower) != std::string::npos) return true;
        }
    }
    return false;
}

bool has_capability_token(const ParsedDecompilation& decomp, const std::string& cap) {
    for (const auto& f : decomp.functions) {
        for (const auto& c : f.capabilities) {
            if (utils::to_lower(c).find(utils::to_lower(cap)) != std::string::npos) return true;
        }
    }
    return false;
}

std::string build_unique_proposed_name(const FunctionInfo& f,
                                       std::unordered_map<std::string, int>& used_names) {
    std::string base = f.proposed_name.empty() ? f.name : f.proposed_name;
    base = utils::sanitize_identifier(base);
    if (base.empty()) base = "sub_unknown";

    int& count = used_names[base];
    count++;
    if (count == 1) {
        return base;
    }
    if (!f.address_str.empty()) {
        return base + "_" + utils::sanitize_identifier(f.address_str);
    }
    return base + "_" + std::to_string(count);
}

std::vector<std::pair<std::string, std::string>> build_deduped_renames(const ParsedDecompilation& decomp) {
    std::vector<std::pair<std::string, std::string>> result;
    std::unordered_map<std::string, int> used_names;

    for (const auto& f : decomp.functions) {
        if (f.address == 0) continue;
        std::string desired = f.proposed_name;
        if (desired.empty() || desired == f.name) continue;
        std::string unique_name = build_unique_proposed_name(f, used_names);
        result.emplace_back(f.address_str, unique_name);
    }
    return result;
}

} // namespace

std::string AISummarizer::classify_string_role(const std::string& raw_string) {
    std::string clean = utils::strip_c_string_wrappers(raw_string);
    std::string low = utils::to_lower(clean);
    if (clean.empty()) return "Empty";

    if (low.find("\\device\\") != std::string::npos ||
        low.find("\\dosdevices\\") != std::string::npos ||
        low.find("\\global??\\") != std::string::npos ||
        low.find("\\\\.\\") != std::string::npos) {
        return "Device / Symbolic Link";
    }
    if (low.find("\\registry\\") != std::string::npos ||
        low.find("hkey_") != std::string::npos ||
        low.find("currentcontrolset") != std::string::npos ||
        low.find("software\\microsoft") != std::string::npos) {
        return "Registry Path";
    }
    if (low.find("http://") != std::string::npos ||
        low.find("https://") != std::string::npos ||
        low.find("ws://") != std::string::npos ||
        low.find("user-agent") != std::string::npos) {
        return "Network Indicator / URL";
    }
    if (low.find(".exe") != std::string::npos ||
        low.find(".dll") != std::string::npos ||
        low.find(".sys") != std::string::npos) {
        return "Target Binary / Module";
    }
    if (low.find("c:\\") != std::string::npos ||
        low.find("\\system32\\") != std::string::npos ||
        low.find("\\drivers\\") != std::string::npos ||
        low.find("%appdata%") != std::string::npos) {
        return "Filesystem Path";
    }
    if (low.find("smbios") != std::string::npos ||
        low.find("machineguid") != std::string::npos ||
        low.find("physicaldrive") != std::string::npos ||
        low.find("serialnumber") != std::string::npos ||
        low.find("hwid") != std::string::npos) {
        return "Hardware / System Identifier";
    }
    if (low.find("pdb") != std::string::npos) {
        return "PDB Debug Path";
    }
    return "General String";
}

SemanticAnalysisProfile AISummarizer::build_profile(const ParsedDecompilation& decomp) {
    SemanticAnalysisProfile prof;
    prof.target_name = decomp.target_name.empty() ? decomp.source_filename : decomp.target_name;
    prof.compiler_info = decomp.compiler_info.empty() ? "Unknown / Hex-Rays or Ghidra C" : decomp.compiler_info;
    prof.decoded_strings = decomp.decoded_strings;
    prof.resolved_hashes = decomp.all_resolved_hashes;
    prof.obfuscations = decomp.all_obfuscations;

    if (decomp.max_address > 0xFFFFFFFFULL ||
        decomp.source_filename.find("64") != std::string::npos ||
        decomp.header_comments.find("x86_64") != std::string::npos) {
        prof.architecture_hint = "x64 (64-bit)";
    } else if (decomp.max_address > 0) {
        prof.architecture_hint = "x86 (32-bit)";
    } else {
        prof.architecture_hint = "Unknown Architecture";
    }

    auto classify_and_store = [&](const std::string& clean) {
        if (clean.size() < 3) return;
        std::string role = classify_string_role(clean);
        if (role == "Device / Symbolic Link") add_unique(prof.detected_devices, clean);
        else if (role == "Registry Path") add_unique(prof.detected_registry_paths, clean);
        else if (role == "Target Binary / Module") add_unique(prof.detected_target_apps, clean);
        else if (role == "Filesystem Path") add_unique(prof.detected_file_paths, clean);
        else if (role == "Network Indicator / URL") add_unique(prof.detected_network_indicators, clean);
        else if (role == "Hardware / System Identifier") add_unique(prof.notable_strings, clean);
        else if (clean.size() >= 6 && clean.size() <= 96) add_unique(prof.notable_strings, clean, 40);
    };

    for (const auto& f : decomp.functions) {
        for (const auto& s : f.strings) {
            classify_and_store(utils::strip_c_string_wrappers(s));
        }
        for (const auto& io : f.ioctls) {
            prof.all_ioctls.push_back(io);
        }
        if (f.is_entry_point || f.is_dispatcher || !f.ioctls.empty() || !f.obfuscations.empty() ||
            f.proposed_name != f.name || f.cyclomatic_complexity >= 10) {
            std::string role;
            if (f.is_entry_point) role = "Entry Point";
            else if (f.is_dispatcher) role = "IOCTL / Command Dispatcher";
            else if (!f.ioctls.empty()) role = "IOCTL Handler (" + std::to_string(f.ioctls.size()) + " codes)";
            else if (!f.resolved_hashes.empty()) role = "Dynamic API Hash Resolver";
            else if (!f.obfuscations.empty()) role = f.obfuscations.front().technique;
            else role = "High Complexity (" + std::to_string(f.cyclomatic_complexity) + " branches)";

            if (prof.important_functions.size() < 40) {
                prof.important_functions.emplace_back(
                    f.name + (f.proposed_name != f.name && !f.proposed_name.empty() ? (" -> " + f.proposed_name) : ""),
                    role
                );
            }
        }
    }

    for (const auto& ds : decomp.decoded_strings) {
        classify_and_store(ds.decoded_value);
    }

    // Behavioral Domain Inference (strictly based on observed artifacts, zero hardcoded target names)
    bool has_kernel_apis = has_api_token(decomp, "iocreatedevice") ||
                           has_api_token(decomp, "iocreatesymboliclink") ||
                           has_api_token(decomp, "exallocatepool") ||
                           has_api_token(decomp, "mmcopy") ||
                           has_api_token(decomp, "zwquerysysteminformation") ||
                           has_api_token(decomp, "kestackattachprocess");
    bool has_sys_ext = utils::to_lower(prof.target_name).find(".sys") != std::string::npos;
    bool has_driver_entry = (decomp.function_index_by_name.find("DriverEntry") != decomp.function_index_by_name.end());

    bool has_hwid_artifacts = !prof.notable_strings.empty() &&
        (has_api_token(decomp, "getvolumeinformation") ||
         has_api_token(decomp, "getadapters") ||
         has_api_token(decomp, "regsetvalue") ||
         has_api_token(decomp, "deviceiocontrol"));

    bool has_injection_apis = has_api_token(decomp, "virtualalloc") ||
                              has_api_token(decomp, "writeprocessmemory") ||
                              has_api_token(decomp, "createremotethread") ||
                              has_api_token(decomp, "ntmapviewofsection");

    bool has_network_apis = has_api_token(decomp, "internetopen") ||
                            has_api_token(decomp, "winhttp") ||
                            has_api_token(decomp, "wsastartup") ||
                            has_api_token(decomp, "connect") ||
                            !prof.detected_network_indicators.empty();

    bool has_anti_tamper = decomp.anti_tamper.has_anti_tamper ||
                           !prof.obfuscations.empty() ||
                           !prof.resolved_hashes.empty();

    if (has_kernel_apis || has_sys_ext || has_driver_entry || !prof.detected_devices.empty()) {
        prof.domain = BinaryDomainType::KernelDriver;
        prof.domain_label = "Windows Kernel-Mode Driver (WDM / KMDF)";
        prof.primary_purpose_summary =
            "Kernel driver initializing " +
            (prof.detected_devices.empty() ? "device dispatch routines" : ("device " + prof.detected_devices.front())) +
            " with " + std::to_string(prof.all_ioctls.size()) + " decoded IOCTL dispatch entry/entries across " +
            std::to_string(decomp.functions.size()) + " analyzed functions.";
    } else if (has_hwid_artifacts && has_anti_tamper) {
        prof.domain = BinaryDomainType::SystemSpooferUtility;
        prof.domain_label = "Protected System / Hardware-ID Utility";
        prof.primary_purpose_summary =
            "User-mode utility interacting with system/volume/registry identifiers while using " +
            std::to_string(prof.decoded_strings.size()) + " obfuscated/decoded strings.";
    } else if (has_injection_apis) {
        prof.domain = BinaryDomainType::ProcessInjectorOrLoader;
        prof.domain_label = "Memory Loader / Process Manipulation Binary";
        prof.primary_purpose_summary =
            "Contains virtual memory allocation and cross-process execution primitives across " +
            std::to_string(decomp.functions.size()) + " functions.";
    } else if (has_network_apis) {
        prof.domain = BinaryDomainType::NetworkClientOrC2;
        prof.domain_label = "Networked Client / HTTP or Socket Binary";
        prof.primary_purpose_summary =
            "Establishes WinINet/WinHTTP/Winsock connections with " +
            std::to_string(prof.detected_network_indicators.size()) + " extracted network indicator(s).";
    } else if (has_anti_tamper) {
        prof.domain = BinaryDomainType::CrackMeOrProtectedApp;
        prof.domain_label = "Obfuscated / Anti-Tamper Protected Application";
        prof.primary_purpose_summary =
            "Applies anti-debug, string obfuscation, or dynamic hash resolution techniques (" +
            std::to_string(decomp.anti_tamper.findings.size()) + " anti-tamper indicators).";
    } else {
        prof.domain = BinaryDomainType::UsermodeApplication;
        prof.domain_label = "Standard User-Mode PE Binary / C Module";
        prof.primary_purpose_summary =
            "Standard compiled module consisting of " + std::to_string(decomp.functions.size()) +
            " functions and " + std::to_string(decomp.globals.size()) + " global symbols.";
    }

    // Build concrete key findings
    prof.key_findings.push_back(
        "Parsed " + std::to_string(decomp.functions.size()) + " functions (" +
        std::to_string(decomp.total_source_lines) + " source lines), compiler: " + prof.compiler_info
    );
    if (!prof.all_ioctls.empty()) {
        prof.key_findings.push_back(
            "Identified " + std::to_string(prof.all_ioctls.size()) +
            " genuine IRP-validated IOCTL code(s) with CTL_CODE field decoding."
        );
    }
    if (!prof.decoded_strings.empty()) {
        prof.key_findings.push_back(
            "Recovered " + std::to_string(prof.decoded_strings.size()) +
            " hidden string(s) via UTF-16LE hex/xmmword unpacking, stack-string reconstruction, and XOR brute-force/callsite analysis."
        );
    }
    if (!prof.resolved_hashes.empty()) {
        prof.key_findings.push_back(
            "Resolved " + std::to_string(prof.resolved_hashes.size()) +
            " dynamic Windows API hash constant(s) (ROR13/DJB2/FNV1a/CRC32)."
        );
    }
    if (!decomp.parser_warnings.empty()) {
        prof.key_findings.push_back(
            "Parser reported " + std::to_string(decomp.parser_warnings.size()) +
            " warning(s) — inspect summary or ozet.md."
        );
    }
    if (has_capability_token(decomp, "Anti-Debug")) {
        prof.security_risks.push_back("Contains active debugger/VM detection probes.");
    }
    if (has_capability_token(decomp, "Memory") || has_kernel_apis) {
        prof.security_risks.push_back("Performs low-level kernel/virtual memory manipulation.");
    }
    if (!prof.decoded_strings.empty() || !prof.resolved_hashes.empty()) {
        prof.security_risks.push_back("Static indicators are partially obscured by XOR/stack/hash obfuscation.");
    }

    return prof;
}

std::string AISummarizer::generate_ozet_markdown(const ParsedDecompilation& decomp) {
    return generate_ozet_markdown(decomp, build_profile(decomp));
}

std::string AISummarizer::generate_ozet_markdown(const ParsedDecompilation& decomp,
                                                  const SemanticAnalysisProfile& prof) {
    std::ostringstream ss;

    ss << "# " << prof.target_name << " — Technical Reverse Engineering Summary\n\n";
    ss << "## 1. Executive Overview\n\n";
    ss << "| Property | Value |\n";
    ss << "| :--- | :--- |\n";
    ss << "| **Target** | `" << prof.target_name << "` |\n";
    ss << "| **Classification** | " << prof.domain_label << " |\n";
    ss << "| **Architecture Hint** | " << prof.architecture_hint << " |\n";
    ss << "| **Decompiler / Compiler** | `" << prof.compiler_info << "` |\n";
    ss << "| **Functions** | " << decomp.functions.size() << " |\n";
    ss << "| **Globals** | " << decomp.globals.size() << " |\n";
    ss << "| **Source Lines** | " << decomp.total_source_lines << " |\n";
    ss << "| **Anti-Tamper Risk** | " << decomp.anti_tamper.risk_score << "/100 ("
       << decomp.anti_tamper.findings.size() << " findings) |\n\n";

    ss << "**Behavioral Summary:** " << prof.primary_purpose_summary << "\n\n";

    if (!decomp.parser_warnings.empty()) {
        ss << "### Parser Diagnostics\n\n";
        for (const auto& w : decomp.parser_warnings) {
            ss << "- `" << w << "`\n";
        }
        ss << "\n";
    }

    ss << "## 2. Key Technical Findings\n\n";
    for (const auto& kf : prof.key_findings) {
        ss << "- " << kf << "\n";
    }
    for (const auto& sr : prof.security_risks) {
        ss << "- **Risk:** " << sr << "\n";
    }
    ss << "\n";

    if (!prof.detected_devices.empty() || !prof.detected_registry_paths.empty() ||
        !prof.detected_target_apps.empty() || !prof.detected_network_indicators.empty() ||
        !prof.notable_strings.empty()) {
        ss << "## 3. Extracted Artifacts & Strings\n\n";
        if (!prof.detected_devices.empty()) {
            ss << "### Device & Symbolic Links\n";
            for (const auto& d : prof.detected_devices) ss << "- `" << d << "`\n";
            ss << "\n";
        }
        if (!prof.detected_registry_paths.empty()) {
            ss << "### Registry Paths\n";
            for (const auto& r : prof.detected_registry_paths) ss << "- `" << r << "`\n";
            ss << "\n";
        }
        if (!prof.detected_target_apps.empty()) {
            ss << "### Referenced Modules / Executables\n";
            for (const auto& a : prof.detected_target_apps) ss << "- `" << a << "`\n";
            ss << "\n";
        }
        if (!prof.detected_network_indicators.empty()) {
            ss << "### Network Indicators\n";
            for (const auto& n : prof.detected_network_indicators) ss << "- `" << n << "`\n";
            ss << "\n";
        }
        if (!prof.notable_strings.empty()) {
            ss << "### Notable Strings (Sample)\n";
            size_t lim = std::min<size_t>(prof.notable_strings.size(), 25);
            for (size_t i = 0; i < lim; ++i) {
                ss << "- `" << prof.notable_strings[i] << "`\n";
            }
            ss << "\n";
        }
    }

    if (!prof.all_ioctls.empty()) {
        ss << "## 4. IOCTL Dispatch Table & CTL_CODE Breakdown\n\n";
        ss << "| IOCTL Code | DeviceType | Function | Method | Access | Handler / Target |\n";
        ss << "| :--- | :--- | :--- | :--- | :--- | :--- |\n";
        for (const auto& io : prof.all_ioctls) {
            std::string dev = io.ctl.device_type_name.empty()
                ? utils::to_hex(io.ctl.device_type, 4)
                : (io.ctl.device_type_name + " (" + utils::to_hex(io.ctl.device_type, 2) + ")");
            std::string target = io.target_function;
            if (!io.proposed_target_name.empty()) target += " -> `" + io.proposed_target_name + "`";
            ss << "| `" << io.hex_code << "` | `" << dev << "` | `" << utils::to_hex(io.ctl.function_code, 3)
               << "` | `" << io.ctl.method_name << "` | `" << io.ctl.access_name
               << "` | " << target << " |\n";
        }
        ss << "\n";
    }

    if (!prof.decoded_strings.empty()) {
        ss << "## 5. Deobfuscated / Decoded Strings (" << prof.decoded_strings.size() << ")\n\n";
        ss << "| Type | Location | Decoded Plaintext | Purpose |\n";
        ss << "| :--- | :--- | :--- | :--- |\n";
        size_t lim = std::min<size_t>(prof.decoded_strings.size(), 80);
        for (size_t i = 0; i < lim; ++i) {
            const auto& ds = prof.decoded_strings[i];
            ss << "| `" << ds.encoding_type << "` | `" << ds.source << "` | `"
               << ds.decoded_value << "` | " << ds.purpose << " |\n";
        }
        ss << "\n";
    }

    if (!prof.resolved_hashes.empty()) {
        ss << "## 6. Resolved Dynamic API Hashes (" << prof.resolved_hashes.size() << ")\n\n";
        ss << "| Function | Algorithm | Hash | Module!API |\n";
        ss << "| :--- | :--- | :--- | :--- |\n";
        for (const auto& rh : prof.resolved_hashes) {
            ss << "| `" << rh.function_name << "` | `" << rh.algorithm << "` | `"
               << utils::to_hex(rh.hash_value, 8) << "` | `" << rh.module_name << "!" << rh.api_name << "` |\n";
        }
        ss << "\n";
    }

    if (!prof.important_functions.empty()) {
        ss << "## 7. Significant Functions & Heuristic Renaming\n\n";
        ss << "| Function / Proposed Name | Role / Evidence |\n";
        ss << "| :--- | :--- |\n";
        for (const auto& pair : prof.important_functions) {
            ss << "| `" << pair.first << "` | " << pair.second << " |\n";
        }
        ss << "\n";
    }

    if (decomp.anti_tamper.has_anti_tamper) {
        ss << "## 8. Anti-Tamper & Evasion Detections\n\n";
        ss << "| Severity | Category | Finding | Location | Evidence |\n";
        ss << "| :--- | :--- | :--- | :--- | :--- |\n";
        for (const auto& f : decomp.anti_tamper.findings) {
            ss << "| **" << f.severity << "** | " << f.category << " | " << f.name
               << " | `" << f.location << "` | `" << f.evidence << "` |\n";
        }
        ss << "\n";
    }

    return ss.str();
}

std::string AISummarizer::generate_triage_markdown(const ParsedDecompilation& decomp) {
    return generate_triage_markdown(decomp, build_profile(decomp));
}

std::string AISummarizer::generate_triage_markdown(const ParsedDecompilation& decomp,
                                                    const SemanticAnalysisProfile& prof) {
    std::ostringstream ss;
    ss << "# " << prof.target_name << " — Quick Reverse Engineering Triage & Automation Pack\n\n";
    ss << "Use the generated script files in `analysis/` (`ida_rename.py`, `ghidra_rename.py`, "
       << "`binja_rename.py`, `x64dbg_labels.txt`, `detection.yar`) directly inside your toolset.\n\n";

    ss << "## 1. High-Priority Entry Points & Targets\n\n";
    for (const auto& f : decomp.functions) {
        if (f.is_entry_point || f.is_dispatcher || !f.ioctls.empty() || !f.resolved_hashes.empty()) {
            ss << "- `" << f.name << "` @ `" << f.address_str << "`";
            if (!f.proposed_name.empty() && f.proposed_name != f.name) {
                ss << " -> **`" << f.proposed_name << "`**";
            }
            if (!f.capabilities.empty()) {
                ss << " [" << f.capabilities.front() << "]";
            }
            ss << "\n";
        }
    }
    ss << "\n";

    if (!prof.all_ioctls.empty()) {
        std::string enum_name = utils::sanitize_identifier(prof.target_name);
        ss << "## 2. C/C++ IOCTL Enum Header\n\n```cpp\n";
        ss << "enum " << enum_name << "_IOCTL_CODES {\n";
        std::unordered_set<std::string> seen_names;
        for (size_t i = 0; i < prof.all_ioctls.size(); ++i) {
            const auto& io = prof.all_ioctls[i];
            std::string item = io.proposed_target_name.empty()
                ? ("IOCTL_" + utils::to_hex(io.code, 8, false))
                : utils::sanitize_identifier(io.proposed_target_name);
            if (!seen_names.insert(item).second) {
                item += "_" + utils::to_hex(io.code, 8, false);
            }
            ss << "    " << item << " = " << io.hex_code
               << (i + 1 < prof.all_ioctls.size() ? "," : "") << "\n";
        }
        ss << "};\n```\n\n";
    }

    ss << "## 3. IDAPython Preview (`analysis/ida_rename.py`)\n\n```python\n";
    ss << generate_idapython_script(decomp, prof);
    ss << "```\n\n";

    ss << "## 4. YARA Rule Preview (`analysis/detection.yar`)\n\n```yara\n";
    ss << generate_yara_rule(decomp, prof);
    ss << "```\n";

    return ss.str();
}

std::string AISummarizer::generate_idapython_script(const ParsedDecompilation& decomp,
                                                    const SemanticAnalysisProfile& prof) {
    auto renames = build_deduped_renames(decomp);
    std::ostringstream ss;
    ss << "# Auto-generated IDAPython annotation script for " << prof.target_name << "\n";
    ss << "import idaapi\nimport idc\n\n";
    ss << "RENAMES = {\n";
    for (const auto& r : renames) {
        ss << "    " << r.first << ": \"" << r.second << "\",\n";
    }
    ss << "}\n\n";
    ss << "COMMENTS = {\n";
    for (const auto& f : decomp.functions) {
        if (f.address == 0) continue;
        if (!f.capabilities.empty() || !f.resolved_hashes.empty() || !f.ioctls.empty()) {
            std::ostringstream c;
            if (!f.capabilities.empty()) c << "Caps: " << f.capabilities.front();
            if (!f.ioctls.empty()) c << " | IOCTLs: " << f.ioctls.size();
            if (!f.resolved_hashes.empty()) c << " | APIs: " << f.resolved_hashes.front().api_name;
            ss << "    " << f.address_str << ": \"" << utils::yara_escape(c.str()) << "\",\n";
        }
    }
    ss << "}\n\n";
    ss << "for ea, new_name in RENAMES.items():\n";
    ss << "    idc.set_name(ea, new_name, idc.SN_NOWARN | idc.SN_FORCE)\n";
    ss << "for ea, text in COMMENTS.items():\n";
    ss << "    idc.set_func_cmt(ea, text, 0)\n";
    ss << "print(f\"[DecompiledAnalyser] Applied {len(RENAMES)} renames and {len(COMMENTS)} comments.\")\n";
    return ss.str();
}

std::string AISummarizer::generate_ghidra_script(const ParsedDecompilation& decomp,
                                                   const SemanticAnalysisProfile& prof) {
    auto renames = build_deduped_renames(decomp);
    std::ostringstream ss;
    ss << "# Auto-generated Ghidra Jython script for " << prof.target_name << "\n";
    ss << "#@category DecompiledAnalyser\n";
    ss << "from ghidra.program.model.symbol import SourceType\n\n";
    ss << "renames = {\n";
    for (const auto& r : renames) {
        ss << "    " << r.first << ": \"" << r.second << "\",\n";
    }
    ss << "}\n\n";
    ss << "fm = currentProgram.getFunctionManager()\n";
    ss << "applied = 0\n";
    ss << "for ea, new_name in renames.items():\n";
    ss << "    addr = toAddr(ea)\n";
    ss << "    fn = fm.getFunctionAt(addr)\n";
    ss << "    if fn is not None:\n";
    ss << "        fn.setName(new_name, SourceType.USER_DEFINED)\n";
    ss << "        applied += 1\n";
    ss << "print(\"[DecompiledAnalyser] Ghidra renamed {} functions.\".format(applied))\n";
    return ss.str();
}

std::string AISummarizer::generate_binja_script(const ParsedDecompilation& decomp,
                                                  const SemanticAnalysisProfile& prof) {
    auto renames = build_deduped_renames(decomp);
    std::ostringstream ss;
    ss << "# Auto-generated Binary Ninja Python snippet for " << prof.target_name << "\n";
    ss << "# Run inside Binary Ninja Python Console (expects `bv` variable)\n";
    ss << "renames = {\n";
    for (const auto& r : renames) {
        ss << "    " << r.first << ": \"" << r.second << "\",\n";
    }
    ss << "}\n\n";
    ss << "count = 0\n";
    ss << "for ea, new_name in renames.items():\n";
    ss << "    fn = bv.get_function_at(ea)\n";
    ss << "    if fn is not None:\n";
    ss << "        fn.name = new_name\n";
    ss << "        count += 1\n";
    ss << "print(f\"[DecompiledAnalyser] Binary Ninja renamed {count} functions.\")\n";
    return ss.str();
}

std::string AISummarizer::generate_x64dbg_script(const ParsedDecompilation& decomp,
                                                   const SemanticAnalysisProfile& prof) {
    auto renames = build_deduped_renames(decomp);
    std::ostringstream ss;
    ss << "// Auto-generated x64dbg script for " << prof.target_name << "\n";
    for (const auto& r : renames) {
        ss << "lblset " << r.first << ", " << r.second << "\n";
    }
    for (const auto& f : decomp.functions) {
        if (f.address == 0) continue;
        if (!f.ioctls.empty()) {
            ss << "cmtset " << f.address_str << ", \"IOCTL Handler (" << f.ioctls.front().hex_code << ")\"\n";
        } else if (!f.resolved_hashes.empty()) {
            ss << "cmtset " << f.address_str << ", \"Resolves " << f.resolved_hashes.front().api_name << "\"\n";
        }
    }
    return ss.str();
}

std::string AISummarizer::generate_yara_rule(const ParsedDecompilation& decomp,
                                               const SemanticAnalysisProfile& prof) {
    std::string safe_rule = utils::sanitize_identifier("Detect_" + prof.target_name);
    std::vector<std::pair<std::string, std::string>> yara_strings;
    std::unordered_set<std::string> seen;

    auto add_str = [&](const std::string&, const std::string& raw, const std::string& mods) {
        if (yara_strings.size() >= 12) return;
        std::string clean = utils::strip_c_string_wrappers(raw);
        if (clean.size() < 4 || clean.size() > 120) return;
        std::string escaped = utils::yara_escape(clean);
        if (!seen.insert(escaped).second) return;
        std::string id = "$s" + std::to_string(yara_strings.size() + 1);
        yara_strings.emplace_back(id, "\"" + escaped + "\"" + mods);
    };

    for (const auto& d : prof.detected_devices) add_str("dev", d, " ascii wide nocase");
    for (const auto& r : prof.detected_registry_paths) add_str("reg", r, " ascii wide nocase");
    for (const auto& a : prof.detected_target_apps) add_str("mod", a, " ascii wide nocase");
    for (const auto& ds : prof.decoded_strings) add_str("dec", ds.decoded_value, " ascii wide");
    for (const auto& n : prof.notable_strings) add_str("str", n, " ascii wide");

    // Fallback: include first 2 IOCTLs as little-endian hex bytes if very few strings
    std::vector<std::pair<std::string, std::string>> yara_hex;
    for (size_t i = 0; i < prof.all_ioctls.size() && i < 3; ++i) {
        uint32_t c = prof.all_ioctls[i].code;
        std::ostringstream hx;
        hx << "{ "
           << std::uppercase << std::hex << std::setfill('0')
           << std::setw(2) << (c & 0xFF) << " "
           << std::setw(2) << ((c >> 8) & 0xFF) << " "
           << std::setw(2) << ((c >> 16) & 0xFF) << " "
           << std::setw(2) << ((c >> 24) & 0xFF) << " }";
        yara_hex.emplace_back("$ioctl_" + std::to_string(i + 1), hx.str());
    }

    std::ostringstream ss;
    ss << "rule " << safe_rule << " {\n";
    ss << "    meta:\n";
    ss << "        author = \"DecompiledAnalyser\"\n";
    ss << "        date = \"" << utils::current_iso_date() << "\"\n";
    ss << "        classification = \"" << utils::yara_escape(prof.domain_label) << "\"\n";
    ss << "        functions = " << decomp.functions.size() << "\n";
    ss << "    strings:\n";

    if (yara_strings.empty() && yara_hex.empty()) {
        ss << "        $mz = { 4D 5A }\n";
    } else {
        for (const auto& kv : yara_strings) {
            ss << "        " << kv.first << " = " << kv.second << "\n";
        }
        for (const auto& kv : yara_hex) {
            ss << "        " << kv.first << " = " << kv.second << "\n";
        }
    }

    ss << "    condition:\n";
    if (!yara_strings.empty() && !yara_hex.empty()) {
        size_t req = std::min<size_t>(2, yara_strings.size());
        ss << "        " << req << " of ($s*) or any of ($ioctl_*)\n";
    } else if (!yara_strings.empty()) {
        size_t req = std::min<size_t>(2, yara_strings.size());
        ss << "        " << req << " of ($s*)\n";
    } else if (!yara_hex.empty()) {
        ss << "        any of ($ioctl_*)\n";
    } else {
        ss << "        $mz at 0\n";
    }
    ss << "}\n";
    return ss.str();
}

} // namespace decomp
