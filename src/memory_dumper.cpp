#include "memory_dumper.hpp"
#include "anti_tamper_analyzer.hpp"
#include "dump_validator.hpp"
#include "memory_map_builder.hpp"
#include "pe_reconstructor.hpp"
#include "process_manager.hpp"
#include "utils.hpp"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <dbghelp.h>

#include <chrono>
#include <sstream>
#include <thread>
#include <unordered_set>

namespace decomp {

namespace {

std::string build_runtime_events_json(const std::vector<RuntimeEvent>& events) {
    std::ostringstream ss;
    ss << "{\n  \"runtime_events\": [\n";
    for (size_t i = 0; i < events.size(); ++i) {
        const auto& e = events[i];
        ss << "    {\"timestamp\": \"" << utils::json_escape(e.timestamp) << "\", "
           << "\"elapsed_seconds\": " << e.elapsed_seconds << ", "
           << "\"event_type\": \"" << utils::json_escape(e.event_type) << "\", "
           << "\"details\": \"" << utils::json_escape(e.details) << "\"}"
           << (i + 1 < events.size() ? "," : "") << "\n";
    }
    ss << "  ]\n}\n";
    return ss.str();
}

std::string build_anti_tamper_json(const AntiTamperReport& report) {
    std::ostringstream ss;
    ss << "{\n  \"has_anti_tamper\": " << (report.has_anti_tamper ? "true" : "false")
       << ",\n  \"risk_score\": " << report.risk_score << ",\n  \"findings\": [\n";
    for (size_t i = 0; i < report.findings.size(); ++i) {
        const auto& f = report.findings[i];
        ss << "    {\"severity\": \"" << utils::json_escape(f.severity) << "\", "
           << "\"category\": \"" << utils::json_escape(f.category) << "\", "
           << "\"name\": \"" << utils::json_escape(f.name) << "\", "
           << "\"location\": \"" << utils::json_escape(f.location) << "\", "
           << "\"evidence\": \"" << utils::json_escape(f.evidence) << "\"}"
           << (i + 1 < report.findings.size() ? "," : "") << "\n";
    }
    ss << "  ]\n}\n";
    return ss.str();
}

std::string build_metadata_json(const AcquisitionResult& res) {
    std::ostringstream ss;
    ss << "{\n";
    ss << "  \"success\": " << (res.success ? "true" : "false") << ",\n";
    ss << "  \"target_name\": \"" << utils::json_escape(res.target_name) << "\",\n";
    ss << "  \"pid\": " << res.pid << ",\n";
    ss << "  \"architecture\": \"" << utils::json_escape(res.architecture) << "\",\n";
    ss << "  \"acquisition_type\": \"" << utils::json_escape(res.acquisition_type) << "\",\n";
    ss << "  \"delay_used_seconds\": " << res.delay_used_seconds << ",\n";
    ss << "  \"dump_file_path\": \"" << utils::json_escape(res.dump_file_path) << "\",\n";
    ss << "  \"reconstructed_exe_path\": \"" << utils::json_escape(res.reconstructed_exe_path) << "\",\n";
    ss << "  \"total_modules\": " << res.total_modules << ",\n";
    ss << "  \"total_regions\": " << res.total_regions << ",\n";
    ss << "  \"runtime_events_count\": " << res.runtime_events.size() << ",\n";
    ss << "  \"validation\": {\n";
    ss << "    \"is_valid\": " << (res.validation.is_valid ? "true" : "false") << ",\n";
    ss << "    \"file_size_bytes\": " << res.validation.file_size_bytes << ",\n";
    ss << "    \"stream_count\": " << res.validation.stream_count << ",\n";
    ss << "    \"sha256\": \"" << utils::json_escape(res.validation.sha256_hash) << "\",\n";
    ss << "    \"status\": \"" << utils::json_escape(res.validation.status_message) << "\"\n";
    ss << "  },\n";
    ss << "  \"anti_tamper_risk_score\": " << res.anti_tamper.risk_score << "\n";
    ss << "}\n";
    return ss.str();
}

} // namespace

bool MemoryDumper::create_process_minidump(
    uint32_t pid,
    const std::filesystem::path& output_dmp_path,
    bool full_memory,
    std::string& out_error,
    bool* out_is_full_dump
) {
    out_error.clear();
    if (out_is_full_dump) *out_is_full_dump = false;

    ProcessManager::enable_debug_privilege();

    HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_DUP_HANDLE, FALSE, pid);
    if (!hProcess) {
        hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
        if (!hProcess) {
            out_error = "OpenProcess failed for PID " + std::to_string(pid) +
                        " (Win32 error " + std::to_string(GetLastError()) + ").";
            return false;
        }
    }

    if (output_dmp_path.has_parent_path()) {
        std::filesystem::create_directories(output_dmp_path.parent_path());
    }

    HANDLE hFile = CreateFileW(output_dmp_path.wstring().c_str(), GENERIC_WRITE, 0, nullptr,
                               CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) {
        out_error = "CreateFileW failed for dump output (Win32 error " + std::to_string(GetLastError()) + ").";
        CloseHandle(hProcess);
        return false;
    }

    MINIDUMP_TYPE full_flags = static_cast<MINIDUMP_TYPE>(
        MiniDumpWithFullMemory | MiniDumpWithHandleData | MiniDumpWithThreadInfo |
        MiniDumpWithUnloadedModules | MiniDumpWithFullMemoryInfo | MiniDumpWithDataSegs
    );
    MINIDUMP_TYPE partial_flags = static_cast<MINIDUMP_TYPE>(
        MiniDumpWithDataSegs | MiniDumpWithHandleData | MiniDumpWithThreadInfo
    );

    BOOL ok = FALSE;
    bool actual_full = false;
    if (full_memory) {
        ok = MiniDumpWriteDump(hProcess, pid, hFile, full_flags, nullptr, nullptr, nullptr);
        if (ok) {
            actual_full = true;
        } else {
            // Rewind empty/partial output and retry with non-full flags
            SetFilePointer(hFile, 0, nullptr, FILE_BEGIN);
            SetEndOfFile(hFile);
            ok = MiniDumpWriteDump(hProcess, pid, hFile, partial_flags, nullptr, nullptr, nullptr);
        }
    } else {
        ok = MiniDumpWriteDump(hProcess, pid, hFile, partial_flags, nullptr, nullptr, nullptr);
    }

    if (!ok) {
        out_error = "MiniDumpWriteDump failed (Win32 error " + std::to_string(GetLastError()) + ").";
    }
    if (out_is_full_dump) *out_is_full_dump = actual_full;

    CloseHandle(hFile);
    CloseHandle(hProcess);
    return ok == TRUE;
}

AcquisitionResult MemoryDumper::acquire_delayed(
    const AcquisitionOptions& opts,
    std::function<void(uint32_t elapsed, uint32_t total, const std::string& msg)> progress_callback,
    std::function<bool()> cancel_checker
) {
    AcquisitionResult res;
    res.pid = opts.target_pid;
    res.target_name = opts.target_name.empty() ? ("pid_" + std::to_string(opts.target_pid)) : opts.target_name;
    res.delay_used_seconds = opts.delay_seconds;

    ProcessManager::enable_debug_privilege();

    auto log_msg = [&](uint32_t elapsed, const std::string& stage, const std::string& msg) {
        res.logs.push_back({utils::current_timestamp(), elapsed, msg, stage});
        if (progress_callback) {
            progress_callback(elapsed, opts.delay_seconds, msg);
        }
    };

    // Resolve architecture / name from ProcessManager if missing
    for (const auto& p : ProcessManager::enumerate_processes()) {
        if (p.pid == opts.target_pid) {
            if (opts.target_name.empty()) res.target_name = p.name;
            res.architecture = p.architecture;
            break;
        }
    }

    namespace fs = std::filesystem;
    fs::path out_dir = fs::path(opts.output_dir) / utils::sanitize_filename(res.target_name);
    fs::path runtime_dir = out_dir / "runtime";
    fs::create_directories(runtime_dir);

    auto record_event = [&](uint32_t elapsed, const std::string& type, const std::string& details) {
        res.runtime_events.push_back({utils::current_timestamp(), elapsed, type, details});
        log_msg(elapsed, "MONITOR", "[" + type + "] " + details);
    };

    // Baseline inspection before waiting
    std::vector<ModuleInfo> prev_mods;
    std::vector<MemoryRegionItem> prev_regs;
    std::vector<ThreadInfoItem> prev_threads;
    std::string inspect_err;
    if (!ProcessManager::inspect_process(opts.target_pid, prev_mods, prev_regs, prev_threads, inspect_err)) {
        res.error_message = inspect_err;
        return res;
    }

    std::unordered_set<std::string> known_mods;
    for (const auto& m : prev_mods) known_mods.insert(m.name + "@" + utils::to_hex(m.base_address, 16));
    std::unordered_set<uint32_t> known_tids;
    for (const auto& t : prev_threads) known_tids.insert(t.tid);
    std::unordered_set<uint64_t> known_rwx;
    size_t prev_total_mem = 0;
    for (const auto& r : prev_regs) {
        prev_total_mem += r.size;
        if ((r.protection.rfind("RWX", 0) == 0 && r.mapped_module.empty()) || r.has_pe_header) {
            known_rwx.insert(r.base_address);
        }
    }

    log_msg(0, "BASELINE", "Baseline captured: " + std::to_string(prev_mods.size()) + " modules, " +
                           std::to_string(prev_threads.size()) + " threads, " +
                           ProcessManager::format_bytes(prev_total_mem) + " committed.");

    // Real 1-second runtime delta monitoring loop
    for (uint32_t sec = 1; sec <= opts.delay_seconds; ++sec) {
        for (int slice = 0; slice < 5; ++slice) {
            if (cancel_checker && cancel_checker()) {
                res.error_message = "Acquisition cancelled by user.";
                return res;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(200));
        }

        // Verify target still alive
        HANDLE hCheck = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, opts.target_pid);
        DWORD exit_code = 0;
        bool alive = (hCheck != nullptr && GetExitCodeProcess(hCheck, &exit_code) && exit_code == STILL_ACTIVE);
        if (hCheck) CloseHandle(hCheck);
        if (!alive) {
            record_event(sec, "PROCESS_EXITED", "Target process exited before delay completion.");
            res.error_message = "Target process terminated during observation window at T+" + std::to_string(sec) + "s.";
            return res;
        }

        std::vector<ModuleInfo> cur_mods;
        std::vector<MemoryRegionItem> cur_regs;
        std::vector<ThreadInfoItem> cur_threads;
        std::string cur_err;
        if (!ProcessManager::inspect_process(opts.target_pid, cur_mods, cur_regs, cur_threads, cur_err)) {
            continue;
        }

        std::unordered_set<std::string> cur_mod_keys;
        for (const auto& m : cur_mods) {
            std::string key = m.name + "@" + utils::to_hex(m.base_address, 16);
            cur_mod_keys.insert(key);
            if (known_mods.insert(key).second) {
                record_event(sec, "MODULE_LOADED", m.name + " at " + utils::to_hex(m.base_address, 16) +
                                                   " (" + ProcessManager::format_bytes(m.size) + ")");
            }
        }
        for (const auto& old_m : prev_mods) {
            std::string key = old_m.name + "@" + utils::to_hex(old_m.base_address, 16);
            if (cur_mod_keys.find(key) == cur_mod_keys.end()) {
                record_event(sec, "MODULE_UNLOADED", old_m.name + " (" + utils::to_hex(old_m.base_address, 16) + ")");
                known_mods.erase(key);
            }
        }

        for (const auto& t : cur_threads) {
            if (known_tids.insert(t.tid).second) {
                record_event(sec, "THREAD_CREATED", "TID " + std::to_string(t.tid) +
                                                    " start=" + utils::to_hex(t.start_address, 16));
            }
        }

        size_t cur_total_mem = 0;
        for (const auto& r : cur_regs) {
            cur_total_mem += r.size;
            if (((r.protection.rfind("RWX", 0) == 0 && r.mapped_module.empty()) || r.has_pe_header) &&
                known_rwx.insert(r.base_address).second) {
                record_event(sec, r.has_pe_header ? "PRIVATE_PE_MAPPED" : "REGION_RWX",
                             utils::to_hex(r.base_address, 16) + " size=" + ProcessManager::format_bytes(r.size) +
                             " prot=" + r.protection);
            }
        }

        long long delta = static_cast<long long>(cur_total_mem) - static_cast<long long>(prev_total_mem);
        if (delta > 2 * 1024 * 1024 || delta < -(2 * 1024 * 1024)) {
            record_event(sec, "MEMORY_DELTA", "Committed memory changed by " +
                                              std::string(delta > 0 ? "+" : "-") +
                                              ProcessManager::format_bytes(static_cast<size_t>(delta > 0 ? delta : -delta)));
        }

        prev_mods = std::move(cur_mods);
        prev_threads = std::move(cur_threads);
        prev_total_mem = cur_total_mem;

        if (progress_callback) {
            progress_callback(sec, opts.delay_seconds, "Monitoring delta events...");
        }
    }

    // Final inspection & MiniDump capture
    std::vector<ThreadInfoItem> final_threads;
    ProcessManager::inspect_process(opts.target_pid, res.modules, res.regions, final_threads, inspect_err);
    res.total_modules = res.modules.size();
    res.total_regions = res.regions.size();

    fs::path dmp_path = runtime_dir / (utils::sanitize_filename(res.target_name) + ".dmp");
    res.dump_file_path = dmp_path.string();

    log_msg(opts.delay_seconds, "DUMP", "Writing MiniDump to " + dmp_path.filename().string() + "...");
    bool is_full = false;
    std::string dump_err;
    if (!create_process_minidump(opts.target_pid, dmp_path, opts.full_memory, dump_err, &is_full)) {
        res.error_message = dump_err;
        return res;
    }
    res.acquisition_type = is_full ? "full_memory" : "partial_fallback";

    if (opts.validate_dump) {
        res.validation = DumpValidator::validate_dump_file(dmp_path);
        res.total_memory_dumped = static_cast<size_t>(res.validation.file_size_bytes);
    }

    if (opts.generate_memory_map) {
        MemoryMapBuilder::export_memory_map(res.regions, res.modules, runtime_dir);
        res.memory_map_txt_path = (runtime_dir / "memory.map").string();
        res.memory_map_json_path = (runtime_dir / "memory_map.json").string();
    }

    // Runtime Anti-Tamper analysis
    res.anti_tamper = AntiTamperAnalyzer::analyze_runtime_memory(res.regions);
    fs::path at_path = runtime_dir / "anti_tamper.json";
    utils::write_file(at_path, build_anti_tamper_json(res.anti_tamper));
    res.anti_tamper_json_path = at_path.string();

    // Scylla-style PE Reconstruction from live process memory
    if (opts.reconstruct_pe && !res.modules.empty()) {
        uint64_t main_base = res.modules.front().base_address;
        std::string lower_target = utils::to_lower(res.target_name);
        for (const auto& m : res.modules) {
            if (utils::to_lower(m.name) == lower_target || utils::ends_with(utils::to_lower(m.name), ".exe")) {
                main_base = m.base_address;
                break;
            }
        }
        HANDLE hProc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, opts.target_pid);
        if (hProc) {
            fs::path rec_exe = runtime_dir / (utils::sanitize_filename(res.target_name) + "_reconstructed.exe");
            fs::path rec_json = runtime_dir / "reconstruction_report.json";
            res.reconstruction = PEReconstructor::reconstruct_from_process(hProc, opts.target_pid, main_base, rec_exe);
            PEReconstructor::export_reconstruction_report_json(res.reconstruction, rec_json);
            if (res.reconstruction.success) {
                res.reconstructed_exe_path = rec_exe.string();
            }
            res.reconstruction_report_json_path = rec_json.string();
            CloseHandle(hProc);
        }
    }

    // Write runtime events, log, metadata.json
    fs::path events_path = runtime_dir / "runtime_events.json";
    utils::write_file(events_path, build_runtime_events_json(res.runtime_events));
    res.runtime_events_json_path = events_path.string();

    std::ostringstream log_ss;
    for (const auto& l : res.logs) {
        log_ss << "[" << l.timestamp << "] [T+" << l.elapsed_seconds << "s] [" << l.stage << "] " << l.message << "\n";
    }
    fs::path log_path = runtime_dir / "acquisition.log";
    utils::write_file(log_path, log_ss.str());
    res.log_file_path = log_path.string();

    fs::path meta_path = runtime_dir / "metadata.json";
    res.metadata_json_path = meta_path.string();
    res.success = true;
    utils::write_file(meta_path, build_metadata_json(res));

    return res;
}

} // namespace decomp
