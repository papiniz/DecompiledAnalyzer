#pragma once

#include "types.hpp"
#include <filesystem>
#include <functional>
#include <string>
#include <cstdint>

namespace decomp {

class SandboxManager {
public:
    static bool start_sandbox_session(
        const std::filesystem::path& target_exe_path,
        uint32_t delay_seconds,
        AcquisitionResult& out_acq,
        PEAnalysisResult& out_pe,
        std::function<void(uint32_t elapsed, uint32_t total, const std::string& msg)> progress_callback = nullptr,
        std::function<bool()> cancel_checker = nullptr,
        bool reconstruct_pe = true,
        const std::filesystem::path& output_dir = "./output"
    );

    static void cleanup_session(SandboxSession& session);

    static bool generate_wsb_file(
        const std::filesystem::path& target_exe_path,
        const std::filesystem::path& wsb_out_path,
        const std::filesystem::path& host_shared_dir = "./output"
    );
};

} // namespace decomp
