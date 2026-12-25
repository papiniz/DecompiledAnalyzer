#pragma once

#include "types.hpp"
#include "ai_summarizer.hpp"
#include <filesystem>
#include <string>

namespace decomp {

class Reporter {
public:
    static bool generate_all_artifacts(
        const ParsedDecompilation& decomp,
        const std::filesystem::path& output_dir,
        const AnalysisConfig* cfg = nullptr
    );

    static std::string generate_html_report(
        const ParsedDecompilation& decomp,
        const SemanticAnalysisProfile& prof
    );
};

} // namespace decomp
