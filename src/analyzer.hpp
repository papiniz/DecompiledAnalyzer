#pragma once

#include "types.hpp"
#include <vector>
#include <string>

namespace decomp {

class DecompileAnalyzer {
public:
    static void analyze_all(ParsedDecompilation& decomp, const AnalysisConfig& cfg);

private:
    static void analyze_single_function(FunctionInfo& fn, const ParsedDecompilation& decomp, const AnalysisConfig& cfg);
    static void detect_ioctls(FunctionInfo& fn, const std::string& masked_body);
    static void compute_cyclomatic_complexity(FunctionInfo& fn, const std::string& masked_body);
    static void extract_strings_from_body(FunctionInfo& fn);
    static void match_apis_and_capabilities(FunctionInfo& fn, const std::string& masked_body, const AnalysisConfig& cfg);
    static void detect_callees(FunctionInfo& fn, const std::string& masked_body, const ParsedDecompilation& decomp);
    static void detect_obfuscation_patterns(FunctionInfo& fn, const std::string& masked_body);
    static void detect_stack_strings(FunctionInfo& fn, std::vector<DecodedString>& out_decoded);
    static void resolve_api_hashes(FunctionInfo& fn, const std::string& masked_body);
    static void propose_function_names(ParsedDecompilation& decomp);
    static void decode_global_constants(ParsedDecompilation& decomp);
    static void decode_function_strings(ParsedDecompilation& decomp);
};

} // namespace decomp
