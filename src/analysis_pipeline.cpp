#include "analysis_pipeline.hpp"
#include "analyzer.hpp"
#include "callgraph.hpp"
#include "decompile_manager.hpp"
#include "parser.hpp"
#include "pe_analyzer.hpp"
#include "reporter.hpp"
#include "sandbox_manager.hpp"
#include "utils.hpp"

#include <algorithm>
#include <cstdio>

namespace decomp {

bool AnalysisPipeline::run_static_decompilation_analysis(
    const std::filesystem::path& input_c_file,
    const std::filesystem::path& output_root_dir,
    const AnalysisConfig& cfg,
    ParsedDecompilation& out_decomp,
    std::filesystem::path& out_target_dir,
    std::string& out_error,
    std::function<void(const std::string&)> status_cb
) {
    namespace fs = std::filesystem;
    out_error.clear();

    if (!fs::exists(input_c_file)) {
        out_error = "Input file not found: " + input_c_file.string();
        return false;
    }

    if (status_cb) status_cb("Parsing decompiled C AST...");
    if (!DecompileParser::parse_file(input_c_file, out_decomp, &cfg)) {
        out_error = "Failed to parse decompiled file: " + input_c_file.string();
        return false;
    }

    if (status_cb) status_cb("Analyzing functions, IOCTLs, XOR/stack strings, API hashes...");
    DecompileAnalyzer::analyze_all(out_decomp, cfg);

    if (status_cb) status_cb("Resolving cross-references & call graph...");
    CallGraphBuilder::build_and_resolve(out_decomp);

    std::string target_folder = utils::sanitize_filename(
        out_decomp.target_name.empty() ? input_c_file.stem().string() : out_decomp.target_name
    );
    out_target_dir = output_root_dir / target_folder;

    if (status_cb) status_cb("Generating reports, HTML viewer & multi-tool scripts...");
    if (!Reporter::generate_all_artifacts(out_decomp, out_target_dir, &cfg)) {
        out_error = "Failed to write report artifacts to " + out_target_dir.string();
        return false;
    }

    return true;
}

bool AnalysisPipeline::run_pe_static_analysis(
    const std::filesystem::path& pe_path,
    const std::filesystem::path& output_root_dir,
    PEAnalysisResult& out_pe,
    std::filesystem::path& out_static_dir,
    std::string& out_error
) {
    namespace fs = std::filesystem;
    out_error.clear();
    if (!fs::exists(pe_path)) {
        out_error = "Target file not found: " + pe_path.string();
        return false;
    }
    if (!PEAnalyzer::analyze_pe_file(pe_path, out_pe)) {
        out_error = "Not a valid PE executable/DLL/SYS: " + pe_path.string();
        return false;
    }

    out_static_dir = output_root_dir / utils::sanitize_filename(pe_path.filename().string()) / "static";
    if (!PEAnalyzer::export_analysis_artifacts(out_pe, out_static_dir)) {
        out_error = "Failed to export static PE artifacts to " + out_static_dir.string();
        return false;
    }
    return true;
}

bool AnalysisPipeline::run_sandbox_acquisition(
    const std::filesystem::path& target_exe,
    const std::filesystem::path& output_root_dir,
    uint32_t delay_seconds,
    bool reconstruct_pe,
    const AnalysisConfig& cfg,
    AcquisitionResult& out_acq,
    PEAnalysisResult& out_pe,
    std::string& out_decompile_note,
    std::function<void(uint32_t elapsed, uint32_t total, const std::string& msg)> progress_cb,
    std::function<bool()> cancel_checker
) {
    out_decompile_note.clear();
    bool ok = SandboxManager::start_sandbox_session(
        target_exe, delay_seconds, out_acq, out_pe, progress_cb, cancel_checker, reconstruct_pe, output_root_dir
    );
    if (!ok) return false;

    // Optional automated headless decompilation bridge
    if (DecompileManager::is_configured(cfg)) {
        namespace fs = std::filesystem;
        fs::path binary_for_decomp = !out_acq.reconstructed_exe_path.empty()
                                         ? fs::path(out_acq.reconstructed_exe_path)
                                         : target_exe;
        fs::path target_out = output_root_dir / utils::sanitize_filename(target_exe.filename().string());
        auto dr = DecompileManager::try_headless_decompile(binary_for_decomp, target_out / "decompiled", cfg);
        out_decompile_note = dr.message;
        if (dr.success && fs::exists(dr.output_c_path)) {
            ParsedDecompilation decomp;
            fs::path dummy_dir;
            std::string parse_err;
            run_static_decompilation_analysis(dr.output_c_path, target_out / "decompiled_report", cfg, decomp, dummy_dir, parse_err);
        }
    } else {
        out_decompile_note = "Headless decompiler not configured; static PE + runtime reconstruction completed.";
    }
    return true;
}

std::vector<SessionHistoryItem> AnalysisPipeline::list_session_history(
    const std::filesystem::path& output_root_dir
) {
    namespace fs = std::filesystem;
    std::vector<SessionHistoryItem> items;
    std::error_code ec;
    if (!fs::exists(output_root_dir, ec) || !fs::is_directory(output_root_dir, ec)) {
        return items;
    }

    for (const auto& entry : fs::directory_iterator(output_root_dir, ec)) {
        if (!entry.is_directory(ec)) continue;
        SessionHistoryItem item;
        item.target_name = entry.path().filename().string();
        item.dir_path = entry.path().string();

        fs::path ozet = entry.path() / "ozet.md";
        fs::path triage = entry.path() / "triage.md";
        fs::path rt_dir = entry.path() / "runtime";
        fs::path static_dir = entry.path() / "static";

        item.has_ozet = fs::exists(ozet, ec);
        item.has_triage = fs::exists(triage, ec);
        item.has_static = fs::exists(static_dir / "pe_analysis.json", ec);
        item.has_memory_map = fs::exists(rt_dir / "memory.map", ec);
        item.has_anti_tamper = fs::exists(entry.path() / "analysis" / "anti_tamper.json", ec) ||
                               fs::exists(rt_dir / "anti_tamper.json", ec) ||
                               fs::exists(static_dir / "anti_tamper.json", ec) ||
                               fs::exists(entry.path() / "anti_tamper_unified.json", ec);

        if (fs::exists(rt_dir, ec) && fs::is_directory(rt_dir, ec)) {
            for (const auto& f : fs::directory_iterator(rt_dir, ec)) {
                std::string fn = f.path().filename().string();
                if (utils::ends_with(fn, ".dmp")) {
                    item.has_dump = true;
                    item.dump_size_bytes = fs::file_size(f.path(), ec);
                } else if (utils::ends_with(fn, "_reconstructed.exe")) {
                    item.has_reconstructed_pe = true;
                }
            }
        }

        // Format last_write_time cleanly without throwing on MinGW chrono clocks
        auto ftime = fs::last_write_time(entry.path(), ec);
        if (!ec) {
            auto sctp = std::chrono::time_point_cast<std::chrono::system_clock::duration>(
                ftime - fs::file_time_type::clock::now() + std::chrono::system_clock::now()
            );
            std::time_t tt = std::chrono::system_clock::to_time_t(sctp);
            std::tm tm_loc{};
            localtime_s(&tm_loc, &tt);
            char buf[32]{};
            std::snprintf(buf, sizeof(buf), "%04d-%02d-%02d %02d:%02d",
                          tm_loc.tm_year + 1900, tm_loc.tm_mon + 1, tm_loc.tm_mday,
                          tm_loc.tm_hour, tm_loc.tm_min);
            item.timestamp = buf;
        }
        items.push_back(std::move(item));
    }

    std::sort(items.begin(), items.end(), [](const SessionHistoryItem& a, const SessionHistoryItem& b) {
        return a.timestamp > b.timestamp;
    });
    return items;
}

} // namespace decomp
