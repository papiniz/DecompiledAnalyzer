#pragma once

#include "types.hpp"
#include <filesystem>
#include <string>

namespace decomp {

struct DecompileResult {
    bool attempted = false;
    bool success = false;
    std::string backend_used;
    std::filesystem::path output_c_path;
    std::string message;
};

class DecompileManager {
public:
    static bool is_configured(const AnalysisConfig& cfg);
    static DecompileResult try_headless_decompile(
        const std::filesystem::path& binary_path,
        const std::filesystem::path& output_dir,
        const AnalysisConfig& cfg
    );
};

} // namespace decomp
