#include "anti_tamper_analyzer.hpp"
#include "utils.hpp"
#include <algorithm>
#include <set>
#include <tuple>

namespace decomp {

namespace {

uint32_t score_severity(const std::string& sev) {
    if (sev == "HIGH") return 25;
    if (sev == "MEDIUM") return 15;
    return 5;
}

void finalize_report(AntiTamperReport& report) {
    // Deduplicate on (category, name, location)
    std::set<std::tuple<std::string, std::string, std::string>> seen;
    std::vector<AntiTamperFinding> unique_findings;
    uint32_t score = 0;

    for (const auto& f : report.findings) {
        auto key = std::make_tuple(f.category, f.name, f.location);
        if (seen.insert(key).second) {
            unique_findings.push_back(f);
            score += score_severity(f.severity);
        }
    }

    report.findings = std::move(unique_findings);
    report.risk_score = std::min(score, 100U);
    report.has_anti_tamper = !report.findings.empty();
}

bool contains_any_ci(const std::string& haystack_lower, const std::vector<std::string>& needles) {
    for (const auto& n : needles) {
        if (haystack_lower.find(n) != std::string::npos) return true;
    }
    return false;
}

} // namespace

AntiTamperReport AntiTamperAnalyzer::analyze_source(const ParsedDecompilation& decomp) {
    AntiTamperReport report;

    struct SourcePattern {
        const char* token;
        const char* category;
        const char* name;
        const char* severity;
        const char* desc;
    };

    static const SourcePattern patterns[] = {
        {"IsDebuggerPresent", "Debugger Detection", "IsDebuggerPresent Call", "HIGH",
         "Checks Process Environment Block (PEB.BeingDebugged) for attached user-mode debuggers."},
        {"CheckRemoteDebuggerPresent", "Debugger Detection", "CheckRemoteDebuggerPresent Call", "HIGH",
         "Queries kernel debug port via NtQueryInformationProcess to detect attached debuggers."},
        {"NtQueryInformationProcess", "Debugger Detection", "NtQueryInformationProcess Query", "HIGH",
         "Direct NT syscall often used to query ProcessDebugPort (0x7), ProcessDebugObjectHandle (0x1E), or ProcessDebugFlags (0x1F)."},
        {"NtSetInformationThread", "Debugger Detection", "NtSetInformationThread / HideFromDebugger", "HIGH",
         "Often invoked with ThreadHideFromDebugger (0x11) to detach or crash debuggers on thread events."},
        {"NtQuerySystemInformation", "Debugger Detection", "NtQuerySystemInformation Check", "MEDIUM",
         "Queries kernel/system state (e.g., SystemKernelDebuggerInformation 0x23) for kernel debuggers."},
        {"ZwQuerySystemInformation", "Debugger Detection", "ZwQuerySystemInformation Check", "MEDIUM",
         "Kernel-mode system query often checking debugger presence or loaded driver modules."},
        {"OutputDebugString", "Debugger Detection", "OutputDebugString Debugger Probe", "LOW",
         "Uses GetLastError delta behavior after OutputDebugStringA/W to detect active debuggers."},
        {"AddVectoredExceptionHandler", "Debugger Detection", "Vectored Exception Handler (VEH)", "MEDIUM",
         "Registers VEH handler; commonly used to intercept INT3/SINGLE_STEP breakpoints or anti-tamper traps."},
        {"SetUnhandledExceptionFilter", "Debugger Detection", "Unhandled Exception Filter Trap", "MEDIUM",
         "Captures unhandled exceptions to alter control flow or hinder debugging."},
        {"__rdtsc", "Timing Check", "RDTSC Hardware Timing", "MEDIUM",
         "Reads CPU time-stamp counter to measure execution delta and detect single-stepping."},
        {"QueryPerformanceCounter", "Timing Check", "QueryPerformanceCounter Delta", "MEDIUM",
         "High-resolution monotonic timer used to detect instruction-level stepping delays."},
        {"KeQueryPerformanceCounter", "Timing Check", "Kernel Performance Counter Timing", "MEDIUM",
         "Kernel high-resolution timer that can measure execution latency under hypervisors or debuggers."},
        {"GetTickCount", "Timing Check", "GetTickCount Timing Probe", "LOW",
         "Millisecond uptime check frequently used for coarse anti-debug timing deltas."},
        {"PAGE_GUARD", "Memory Protection", "PAGE_GUARD Protection Manipulation", "HIGH",
         "Applies or toggles guard-page faults to break memory dumping or trap unauthorized scans."},
        {"PAGE_NOACCESS", "Memory Protection", "PAGE_NOACCESS Region Locking", "HIGH",
         "Restricts region read access against external process dumpers."},
        {"NtUnmapViewOfSection", "Anti-Dump", "NtUnmapViewOfSection Call", "HIGH",
         "Unmaps memory sections; used in process hollowing or post-init anti-dump scrubbing."}
    };

    const std::vector<std::string> dbg_window_keywords = {
        "x64dbg", "x32dbg", "ollydbg", "windbg", "idaq", "processhacker", "cheat engine", "scylla"
    };

    for (const auto& func : decomp.functions) {
        std::string masked = utils::mask_comments_and_strings(func.body);

        for (const auto& pat : patterns) {
            if (masked.find(pat.token) != std::string::npos) {
                report.findings.push_back({
                    pat.category,
                    pat.name,
                    func.name + " (" + func.address_str + ")",
                    std::string("Matched token: ") + pat.token,
                    pat.severity,
                    pat.desc
                });
            }
        }

        // Context-aware FindWindow debugger/tool check
        if (masked.find("FindWindow") != std::string::npos) {
            for (const auto& raw_s : func.strings) {
                std::string s_lower = utils::to_lower(utils::strip_c_string_wrappers(raw_s));
                if (contains_any_ci(s_lower, dbg_window_keywords)) {
                    report.findings.push_back({
                        "Debugger Detection",
                        "FindWindow Debugger Scan",
                        func.name + " (" + func.address_str + ")",
                        "FindWindow paired with string: " + utils::strip_c_string_wrappers(raw_s),
                        "HIGH",
                        "Enumerates known debugger or RE tool window titles/classes."
                    });
                    break;
                }
            }
        }

        // API hash resolution or string encryption detected by analyzer
        if (!func.resolved_hashes.empty()) {
            report.findings.push_back({
                "Import Obfuscation",
                "Hashed Dynamic API Resolution",
                func.name + " (" + func.address_str + ")",
                "Resolved " + std::to_string(func.resolved_hashes.size()) + " API hash constant(s)",
                "HIGH",
                "Uses hash-based Export Address Table walking instead of standard IAT imports."
            });
        }
        for (const auto& obf : func.obfuscations) {
            if (obf.technique.find("XOR") != std::string::npos ||
                obf.technique.find("Stack") != std::string::npos ||
                obf.technique.find("Control-Flow") != std::string::npos) {
                report.findings.push_back({
                    "Anti-Dump",
                    obf.technique,
                    func.name + " (" + func.address_str + ")",
                    obf.evidence,
                    "MEDIUM",
                    obf.underlying_purpose
                });
            }
        }
    }

    finalize_report(report);
    return report;
}

AntiTamperReport AntiTamperAnalyzer::analyze_pe(const PEAnalysisResult& pe) {
    AntiTamperReport report;
    if (!pe.is_valid_pe) return report;

    static const std::vector<std::string> packer_section_tokens = {
        "upx", "vmp", "themida", "aspack", "enigma", "mpress", "petite", ".pack", ".nsp", ".adata"
    };

    for (const auto& sec : pe.sections) {
        if (sec.entropy >= 7.2) {
            report.findings.push_back({
                "Packed Indicator",
                "High-Entropy Section",
                "Section " + sec.name,
                "Shannon Entropy = " + std::to_string(sec.entropy).substr(0, 4),
                "HIGH",
                "Entropy >= 7.2 strongly indicates packed, encrypted, or compressed code/payloads."
            });
        }

        std::string sec_lower = utils::to_lower(sec.name);
        for (const auto& tok : packer_section_tokens) {
            if (sec_lower.find(tok) != std::string::npos) {
                report.findings.push_back({
                    "Packed Indicator",
                    "Packer / Protector Section Name",
                    "Section " + sec.name,
                    "Matched section token '" + tok + "'",
                    "HIGH",
                    "Section naming convention associated with commercial packers or protectors."
                });
                break;
            }
        }

        if (sec.permissions == "RWX") {
            report.findings.push_back({
                "Memory Protection",
                "Writable & Executable (RWX) Section",
                "Section " + sec.name,
                "Characteristics=" + utils::to_hex(sec.characteristics, 8),
                "HIGH",
                "Section allows both code execution and in-place self-modification (unpacking stubs)."
            });
        }

        if (sec.raw_data_size > 0 && sec.virtual_size > sec.raw_data_size * 3 && sec.virtual_size > 0x8000) {
            report.findings.push_back({
                "Packed Indicator",
                "Virtual/Raw Size Discrepancy",
                "Section " + sec.name,
                "VirtualSize=" + utils::to_hex(sec.virtual_size, 8) + " vs RawSize=" + utils::to_hex(sec.raw_data_size, 8),
                "MEDIUM",
                "Large zero-backed virtual expansion commonly used by unpacking stubs at runtime."
            });
        }
    }

    if (!pe.packer_matches.empty()) {
        for (const auto& match : pe.packer_matches) {
            report.findings.push_back({
                "Packed Indicator",
                "Packer Heuristic Match",
                "PE Header / Sections",
                match,
                "HIGH",
                "Static structural fingerprint matching known packer or protector layout."
            });
        }
    }

    if (pe.imports.size() <= 1 && !pe.is_dotnet) {
        report.findings.push_back({
            "Import Obfuscation",
            "Minimal Static Import Table",
            "Import Directory",
            "Only " + std::to_string(pe.imports.size()) + " imported DLL(s)",
            "HIGH",
            "Typical for packed binaries resolving APIs dynamically via LoadLibrary/GetProcAddress or PEB walking."
        });
    }

    if (!pe.tls_callbacks.empty()) {
        report.findings.push_back({
            "Debugger Detection",
            "TLS Callbacks Present",
            "TLS Directory",
            std::to_string(pe.tls_callbacks.size()) + " callback(s); first=" + utils::to_hex(pe.tls_callbacks.front(), 16),
            "HIGH",
            "TLS callbacks execute before the AddressOfEntryPoint and are frequently used for pre-EP anti-debug checks."
        });
    }

    if (pe.has_overlay && pe.overlay_entropy >= 7.0) {
        report.findings.push_back({
            "Packed Indicator",
            "High-Entropy PE Overlay",
            "File Offset " + utils::to_hex(pe.overlay_offset, 8),
            "Size=" + std::to_string(pe.overlay_size) + " bytes, Entropy=" + std::to_string(pe.overlay_entropy).substr(0, 4),
            "MEDIUM",
            "Appended encrypted/compressed data outside mapped PE sections."
        });
    }

    // Check if entry point falls outside first executable section or in last section
    if (!pe.sections.empty() && pe.entry_point_rva != 0) {
        for (size_t i = 0; i < pe.sections.size(); ++i) {
            const auto& sec = pe.sections[i];
            uint32_t span = std::max(sec.virtual_size, sec.raw_data_size);
            if (pe.entry_point_rva >= sec.virtual_address && pe.entry_point_rva < sec.virtual_address + span) {
                if (i > 0 && (sec.entropy >= 6.8 || sec.name.find("text") == std::string::npos)) {
                    report.findings.push_back({
                        "Packed Indicator",
                        "Non-Standard Entry Point Section",
                        "Section " + sec.name + " (OEP RVA " + utils::to_hex(pe.entry_point_rva, 8) + ")",
                        "Entry point resides in section #" + std::to_string(i) + " instead of primary .text",
                        "MEDIUM",
                        "Protectors often redirect AddressOfEntryPoint to an appended stub section."
                    });
                }
                break;
            }
        }
    }

    finalize_report(report);
    return report;
}

AntiTamperReport AntiTamperAnalyzer::analyze_runtime_memory(const std::vector<MemoryRegionItem>& regions) {
    AntiTamperReport report;
    size_t unbacked_rwx_count = 0;
    size_t guard_count = 0;
    size_t unbacked_pe_count = 0;

    for (const auto& reg : regions) {
        std::string addr = utils::to_hex(reg.base_address, 16);

        if (reg.has_pe_header && reg.type == "PRIVATE") {
            if (unbacked_pe_count < 10) {
                report.findings.push_back({
                    "Process Integrity",
                    "Unbacked PE Header in Private Memory",
                    addr,
                    "Region size=" + std::to_string(reg.size) + " bytes, prot=" + reg.protection,
                    "HIGH",
                    "MZ/PE header found in MEM_PRIVATE region; strong indicator of manual mapping or reflective injection."
                });
            }
            unbacked_pe_count++;
        }

        bool is_rwx = (reg.protection.rfind("RWX", 0) == 0) ||
                      (reg.protection.find("PAGE_EXECUTE_READWRITE") != std::string::npos);
        if (is_rwx && reg.mapped_module.empty()) {
            if (unbacked_rwx_count < 10) {
                report.findings.push_back({
                    "Memory Protection",
                    "Unbacked RWX Memory Region",
                    addr,
                    "Size=" + std::to_string(reg.size) + " bytes, Type=" + reg.type + ", Prot=" + reg.protection,
                    "HIGH",
                    "Anonymous RWX page without a backing file on disk; typical of JIT stubs, unpacked shellcode, or manual mapping."
                });
            }
            unbacked_rwx_count++;
        }

        if (reg.has_guard || reg.protection.find("GUARD") != std::string::npos) {
            if (guard_count < 10) {
                report.findings.push_back({
                    "Anti-Dump",
                    "PAGE_GUARD Watchpoint / Anti-Dump Region",
                    addr,
                    "Protection=" + reg.protection + ", Size=" + std::to_string(reg.size),
                    "MEDIUM",
                    "Guard-page traps on memory reads can detect external scanners or memory dumpers."
                });
            }
            guard_count++;
        }
    }

    if (unbacked_rwx_count > 10) {
        report.findings.push_back({
            "Memory Protection",
            "Excessive Unbacked RWX Regions",
            "Process Virtual Memory",
            std::to_string(unbacked_rwx_count) + " total unbacked RWX regions detected",
            "MEDIUM",
            "High count of unbacked executable-writable regions (JIT or multi-stage unpacking)."
        });
    }

    finalize_report(report);
    return report;
}

AntiTamperReport AntiTamperAnalyzer::merge_reports(const std::vector<AntiTamperReport>& reports) {
    AntiTamperReport merged;
    for (const auto& r : reports) {
        merged.findings.insert(merged.findings.end(), r.findings.begin(), r.findings.end());
    }
    finalize_report(merged);
    return merged;
}

} // namespace decomp
