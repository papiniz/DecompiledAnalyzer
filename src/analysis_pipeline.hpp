#pragma once

#include "types.hpp"
#include <filesystem>
#include <functional>
#include <string>
#include <vector>

namespace decomp {

class AnalysisPipeline {
public:
    static bool run_static_decompilation_analysis(
        const std::filesystem::path& input_c_file,
        const std::filesystem::path& output_root_dir,
        const AnalysisConfig& cfg,
        ParsedDecompilation& out_decomp,
        std::filesystem::path& out_target_dir,
        std::string& out_error,
        std::function<void(const std::string&)> status_cb = nullptr
    );

    static bool run_pe_static_analysis(
        const std::filesystem::path& pe_path,
        const std::filesystem::path& output_root_dir,
        PEAnalysisResult& out_pe,
        std::filesystem::path& out_static_dir,
        std::string& out_error
    );

    static bool run_sandbox_acquisition(
        const std::filesystem::path& target_exe,
        const std::filesystem::path& output_root_dir,
        uint32_t delay_seconds,
        bool reconstruct_pe,
        const AnalysisConfig& cfg,
        AcquisitionResult& out_acq,
        PEAnalysisResult& out_pe,
        std::string& out_decompile_note,
        std::function<void(uint32_t elapsed, uint32_t total, const std::string& msg)> progress_cb = nullptr,
        std::function<bool()> cancel_checker = nullptr
    );

    static std::vector<SessionHistoryItem> list_session_history(
        const std::filesystem::path& output_root_dir
    );
};

} // namespace decomp
