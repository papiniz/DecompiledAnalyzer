#pragma once

#include "types.hpp"
#include <filesystem>
#include <cstdint>

namespace decomp {

class PEAnalyzer {
public:
    static bool analyze_pe_file(const std::filesystem::path& pe_path, PEAnalysisResult& out_result);
    static bool export_analysis_artifacts(const PEAnalysisResult& pe, const std::filesystem::path& static_dir);
    static double calculate_entropy(const uint8_t* data, size_t size);
};

} // namespace decomp
