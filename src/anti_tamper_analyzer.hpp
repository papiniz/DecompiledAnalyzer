#pragma once

#include "types.hpp"
#include <vector>

namespace decomp {

class AntiTamperAnalyzer {
public:
    static AntiTamperReport analyze_source(const ParsedDecompilation& decomp);
    static AntiTamperReport analyze_pe(const PEAnalysisResult& pe);
    static AntiTamperReport analyze_runtime_memory(const std::vector<MemoryRegionItem>& regions);
    static AntiTamperReport merge_reports(const std::vector<AntiTamperReport>& reports);
};

} // namespace decomp
