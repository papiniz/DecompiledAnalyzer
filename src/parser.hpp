#pragma once

#include "types.hpp"
#include <string>
#include <vector>
#include <filesystem>

namespace decomp {

class DecompileParser {
public:
    static bool parse_file(const std::filesystem::path& file_path, ParsedDecompilation& out_result, const AnalysisConfig* cfg = nullptr);

private:
    static void parse_function_signature(const std::string& sig_line, FunctionInfo& fn);
    static void extract_global_items(const std::string& data_block, std::vector<GlobalItem>& out_globals);
    static uint64_t parse_hex_address(const std::string& str);
    static bool is_control_keyword(const std::string& trimmed_line);
};

} // namespace decomp
