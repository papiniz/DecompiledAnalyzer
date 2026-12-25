#include "types.hpp"
#include "analysis_pipeline.hpp"
#include "config.hpp"
#include "memory_dumper.hpp"
#include "pe_reconstructor.hpp"
#include "process_manager.hpp"
#include "sandbox_manager.hpp"
#include "tui.hpp"
#include "utils.hpp"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <filesystem>
#include <iomanip>
#include <iostream>
#include <string>

static void print_usage(const char* prog) {
    std::cout << "DecompiledAnalyser - Reverse Engineering, PE Inspection & Live Memory Acquisition Tool\n\n"
              << "Usage:\n"
              << "  " << prog << " [options] | [target_file]\n\n"
              << "Modes:\n"
              << "  --interactive            Launch interactive TUI (default if no arguments)\n"
              << "  -i, --input <file.c>     Analyze Hex-Rays/Ghidra decompiled C/C++ output\n"
              << "  --pe-analyze <binary>    Static PE inspection (.exe/.dll/.sys) without executing\n"
              << "  --analyze-exe <target>   Launch PE in isolated session, monitor, dump & rebuild PE\n"
              << "  --dump-pid <pid>         Delayed acquisition & dump of a running PID\n"
              << "  --reconstruct-pid <pid>  Immediate Scylla-style IAT/PE reconstruction from PID\n"
              << "  --inspect-pid <pid>      Print modules, threads & memory map summary of PID\n"
              << "  --list-processes         Enumerate running processes\n"
              << "  --list-windows           Enumerate visible top-level windows\n"
              << "  --history                List analyzed targets inside output directory\n"
              << "  --generate-wsb <exe>     Generate Windows Sandbox (.wsb) config for target\n\n"
              << "Options:\n"
              << "  -o, --output <dir>       Output directory (default: ./output)\n"
              << "  -d, --delay <sec>        Acquisition delay seconds (default: config or 18)\n"
              << "  -w, --workers <n>        Worker threads (0 = hardware_concurrency)\n"
              << "  -c, --config <yaml>      Config file path (default: config.yaml)\n"
              << "  --oep <hex>              Optional custom OEP VA/RVA for --reconstruct-pid\n"
              << "  --no-reconstruct         Skip PE reconstruction during dump/sandbox runs\n"
              << "  -h, --help               Show this help\n";
}

int main(int argc, char* argv[]) {
    decomp::ConsoleInterface::init_console_utf8();

    std::string input_file;
    std::string analyze_exe;
    std::string pe_analyze;
    std::string wsb_target;
    std::string output_dir = "./output";
    std::string config_file = "config.yaml";
    uint32_t delay_seconds = 0;
    bool delay_explicit = false;
    size_t cli_workers = 0;
    uint32_t dump_pid = 0;
    uint32_t reconstruct_pid = 0;
    uint32_t inspect_pid = 0;
    uint64_t custom_oep = 0;
    bool reconstruct_pe = true;
    bool list_processes = false;
    bool list_windows = false;
    bool show_history = false;
    bool force_interactive = false;
    bool pause_on_exit = false;
    std::string positional_file;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "-h" || arg == "--help") {
            print_usage(argv[0]);
            return 0;
        } else if ((arg == "-i" || arg == "--input") && i + 1 < argc) {
            input_file = argv[++i];
        } else if (arg == "--analyze-exe" && i + 1 < argc) {
            analyze_exe = argv[++i];
        } else if (arg == "--pe-analyze" && i + 1 < argc) {
            pe_analyze = argv[++i];
        } else if (arg == "--generate-wsb" && i + 1 < argc) {
            wsb_target = argv[++i];
        } else if ((arg == "-o" || arg == "--output") && i + 1 < argc) {
            output_dir = argv[++i];
        } else if ((arg == "-c" || arg == "--config") && i + 1 < argc) {
            config_file = argv[++i];
        } else if ((arg == "-d" || arg == "--delay") && i + 1 < argc) {
            try { delay_seconds = static_cast<uint32_t>(std::stoul(argv[++i])); delay_explicit = true; } catch (...) {}
        } else if ((arg == "-w" || arg == "--workers") && i + 1 < argc) {
            try { cli_workers = std::stoul(argv[++i]); } catch (...) {}
        } else if (arg == "--dump-pid" && i + 1 < argc) {
            try { dump_pid = static_cast<uint32_t>(std::stoul(argv[++i])); } catch (...) {}
        } else if (arg == "--reconstruct-pid" && i + 1 < argc) {
            try { reconstruct_pid = static_cast<uint32_t>(std::stoul(argv[++i])); } catch (...) {}
        } else if (arg == "--inspect-pid" && i + 1 < argc) {
            try { inspect_pid = static_cast<uint32_t>(std::stoul(argv[++i])); } catch (...) {}
        } else if (arg == "--oep" && i + 1 < argc) {
            try { custom_oep = std::stoull(argv[++i], nullptr, 0); } catch (...) {}
        } else if (arg == "--no-reconstruct") {
            reconstruct_pe = false;
        } else if (arg == "--list-processes") {
            list_processes = true;
        } else if (arg == "--list-windows") {
            list_windows = true;
        } else if (arg == "--history") {
            show_history = true;
        } else if (arg == "--interactive") {
            force_interactive = true;
        } else if (arg == "--pause-on-exit") {
            pause_on_exit = true;
        } else if (!arg.empty() && arg[0] != '-') {
            positional_file = arg;
        }
    }

    auto cfg = decomp::ConfigManager::load_config(config_file);
    if (cli_workers > 0) cfg.workers = cli_workers;
    if (!delay_explicit) delay_seconds = cfg.default_delay_seconds;

    if (!positional_file.empty() && input_file.empty() && pe_analyze.empty() && analyze_exe.empty()) {
        std::string ext = decomp::utils::to_lower(std::filesystem::path(positional_file).extension().string());
        if (ext == ".exe" || ext == ".dll" || ext == ".sys") {
            pe_analyze = positional_file;
        } else {
            input_file = positional_file;
        }
    }

    bool any_cli = !input_file.empty() || !analyze_exe.empty() || !pe_analyze.empty() ||
                   !wsb_target.empty() || dump_pid != 0 || reconstruct_pid != 0 ||
                   inspect_pid != 0 || list_processes || list_windows || show_history;

    if (argc == 1 || force_interactive || !any_cli) {
        return decomp::ConsoleInterface::run_interactive_tui(cfg, config_file);
    }

    struct PauseGuard {
        bool enabled;
        ~PauseGuard() {
            if (enabled) {
                std::cout << "\nPress Enter to close...";
                std::string dummy;
                std::getline(std::cin, dummy);
            }
        }
    } pause_guard{pause_on_exit};

    if (list_processes) {
        auto procs = decomp::ProcessManager::enumerate_processes();
        std::cout << "PID      Arch          Memory       Threads  Name\n";
        for (const auto& p : procs) {
            std::cout << std::left << std::setw(8) << p.pid << " "
                      << std::setw(13) << p.architecture << " "
                      << std::setw(12) << decomp::ProcessManager::format_bytes(p.memory_bytes) << " "
                      << std::setw(8) << p.thread_count << " " << p.name << "\n";
        }
        return 0;
    }

    if (list_windows) {
        auto wins = decomp::ProcessManager::enumerate_windows();
        for (const auto& w : wins) {
            std::cout << "PID " << std::setw(6) << w.pid << " [" << w.process_name << "] " << w.title << "\n";
        }
        return 0;
    }

    if (show_history) {
        auto hist = decomp::AnalysisPipeline::list_session_history(output_dir);
        for (const auto& h : hist) {
            std::cout << std::left << std::setw(28) << h.target_name << "  "
                      << std::setw(16) << h.timestamp << "  "
                      << (h.has_ozet ? "[OZET]" : "")
                      << (h.has_static ? "[PE]" : "")
                      << (h.has_dump ? "[DMP]" : "")
                      << (h.has_reconstructed_pe ? "[REBUILT]" : "") << "\n";
        }
        return 0;
    }

    if (inspect_pid != 0) {
        std::vector<decomp::ModuleInfo> mods;
        std::vector<decomp::MemoryRegionItem> regs;
        std::vector<decomp::ThreadInfoItem> thrs;
        std::string err;
        if (!decomp::ProcessManager::inspect_process(inspect_pid, mods, regs, thrs, err)) {
            std::cerr << "Error: " << err << "\n";
            return 1;
        }
        std::cout << "PID " << inspect_pid << ": " << mods.size() << " modules, "
                  << regs.size() << " regions, " << thrs.size() << " threads\n";
        for (size_t i = 0; i < std::min<size_t>(mods.size(), 25); ++i) {
            std::cout << "  " << decomp::utils::to_hex(mods[i].base_address, 16)
                      << "  " << mods[i].name << " (" << mods[i].path << ")\n";
        }
        return 0;
    }

    if (!wsb_target.empty()) {
        std::filesystem::path wsb_out = std::filesystem::path(output_dir) /
            (decomp::utils::sanitize_filename(std::filesystem::path(wsb_target).stem().string()) + ".wsb");
        if (decomp::SandboxManager::generate_wsb_file(wsb_target, wsb_out, output_dir)) {
            std::cout << "Generated Windows Sandbox configuration: " << wsb_out.string() << "\n";
            return 0;
        }
        std::cerr << "Failed to generate .wsb file.\n";
        return 1;
    }

    if (!pe_analyze.empty()) {
        decomp::PEAnalysisResult pe;
        std::filesystem::path sdir;
        std::string err;
        if (!decomp::AnalysisPipeline::run_pe_static_analysis(pe_analyze, output_dir, pe, sdir, err)) {
            std::cerr << "PE Analysis failed: " << err << "\n";
            return 1;
        }
        std::cout << "PE Static Analysis -> " << sdir.string() << "\n"
                  << "  Architecture: " << pe.architecture << " | " << pe.subsystem << "\n"
                  << "  SHA-256:      " << pe.sha256_hash << "\n"
                  << "  Imphash:      " << (pe.imphash.empty() ? "-" : pe.imphash) << "\n"
                  << "  Signature:    " << pe.signature_status
                  << (pe.signature_signer.empty() ? "" : (" (" + pe.signature_signer + ")")) << "\n"
                  << "  Sections:     " << pe.sections.size()
                  << " | Imports: " << pe.imports.size()
                  << " DLLs | Exports: " << pe.exports.size() << "\n"
                  << "  Anti-Tamper:  " << pe.anti_tamper.risk_score << "/100 (" << pe.anti_tamper.findings.size() << " findings)\n";
        return 0;
    }

    if (reconstruct_pid != 0) {
        decomp::ProcessManager::enable_debug_privilege();
        std::vector<decomp::ModuleInfo> mods;
        std::vector<decomp::MemoryRegionItem> regs;
        std::vector<decomp::ThreadInfoItem> thrs;
        std::string err;
        if (!decomp::ProcessManager::inspect_process(reconstruct_pid, mods, regs, thrs, err) || mods.empty()) {
            std::cerr << "Failed to inspect PID " << reconstruct_pid << ": " << err << "\n";
            return 1;
        }
        HANDLE hProc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, reconstruct_pid);
        if (!hProc) {
            std::cerr << "OpenProcess failed for PID " << reconstruct_pid << "\n";
            return 1;
        }
        std::string tname = mods.front().name;
        std::filesystem::path rdir = std::filesystem::path(output_dir) / decomp::utils::sanitize_filename(tname) / "runtime";
        std::filesystem::path out_pe = rdir / (decomp::utils::sanitize_filename(tname) + "_reconstructed.exe");
        auto rec = decomp::PEReconstructor::reconstruct_from_process(hProc, reconstruct_pid, mods.front().base_address, out_pe, custom_oep);
        decomp::PEReconstructor::export_reconstruction_report_json(rec, rdir / "reconstruction_report.json");
        CloseHandle(hProc);

        std::cout << "PE Reconstruction (" << (rec.success ? "SUCCESS" : "FAILED") << ")\n"
                  << "  Output:       " << out_pe.string() << "\n"
                  << "  Method:       " << rec.iat_scan_method << "\n"
                  << "  Imports:      " << rec.resolved_imports_count << " resolved across "
                  << rec.reconstructed_imports.size() << " modules\n"
                  << "  Validation:   " << rec.validation_summary << "\n";
        return rec.success ? 0 : 1;
    }

    if (dump_pid != 0) {
        decomp::AcquisitionOptions opts;
        opts.target_pid = dump_pid;
        opts.delay_seconds = delay_seconds;
        opts.reconstruct_pe = reconstruct_pe;
        opts.output_dir = output_dir;
        auto res = decomp::MemoryDumper::acquire_delayed(opts, [](uint32_t el, uint32_t tot, const std::string& msg) {
            std::cout << "[T+" << el << "/" << tot << "s] " << msg << "\n";
        });
        if (!res.success) {
            std::cerr << "Dump failed: " << res.error_message << "\n";
            return 1;
        }
        std::cout << "Dump Complete: " << res.dump_file_path << "\n"
                  << "SHA-256: " << res.validation.sha256_hash << "\n";
        if (!res.reconstructed_exe_path.empty()) {
            std::cout << "Reconstructed PE: " << res.reconstructed_exe_path << "\n";
        }
        return 0;
    }

    if (!analyze_exe.empty()) {
        decomp::AcquisitionResult acq;
        decomp::PEAnalysisResult pe;
        std::string d_note;
        bool ok = decomp::AnalysisPipeline::run_sandbox_acquisition(
            analyze_exe, output_dir, delay_seconds, reconstruct_pe, cfg, acq, pe, d_note,
            [](uint32_t el, uint32_t tot, const std::string& msg) {
                std::cout << "[T+" << el << "/" << tot << "s] " << msg << "\n";
            });
        if (!ok) {
            std::cerr << "Sandbox session failed: " << acq.error_message << "\n";
            return 1;
        }
        std::cout << "Sandbox Session Complete -> " << acq.dump_file_path << "\n"
                  << "Reconstructed PE: " << (acq.reconstructed_exe_path.empty() ? "-" : acq.reconstructed_exe_path) << "\n"
                  << "Anti-Tamper Risk: " << acq.anti_tamper.risk_score << "/100\n"
                  << "Decompiler Note:  " << d_note << "\n";
        return 0;
    }

    if (!input_file.empty()) {
        decomp::ParsedDecompilation decomp;
        std::filesystem::path target_dir;
        std::string err;
        bool ok = decomp::AnalysisPipeline::run_static_decompilation_analysis(
            input_file, output_dir, cfg, decomp, target_dir, err,
            [](const std::string& msg) { std::cout << "[*] " << msg << "\n"; });
        if (!ok) {
            std::cerr << "Error: " << err << "\n";
            return 1;
        }
        std::cout << "Done! Analyzed " << decomp.functions.size() << " functions, "
                  << decomp.decoded_strings.size() << " decoded strings, "
                  << decomp.all_resolved_hashes.size() << " API hashes.\n"
                  << "Outputs written to: " << target_dir.string() << "\n";
        return 0;
    }

    return 0;
}
