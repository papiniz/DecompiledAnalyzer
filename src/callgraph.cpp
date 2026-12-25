#include "callgraph.hpp"
#include "utils.hpp"
#include <sstream>
#include <unordered_map>
#include <unordered_set>

namespace decomp {

void CallGraphBuilder::build_and_resolve(ParsedDecompilation& decomp) {
    // Clear callers first
    for (auto& fn : decomp.functions) {
        fn.callers.clear();
        fn.is_entry_point = false;
    }

    // Map callees -> callers
    for (const auto& caller_fn : decomp.functions) {
        for (const auto& callee_name : caller_fn.callees) {
            auto it = decomp.function_index_by_name.find(callee_name);
            if (it != decomp.function_index_by_name.end()) {
                decomp.functions[it->second].callers.push_back(caller_fn.name);
            }
        }
    }

    // Resolve Entry Points
    for (auto& fn : decomp.functions) {
        if (fn.callers.empty() ||
            fn.name == "DriverEntry" ||
            fn.name == "DllMain" ||
            fn.name == "main" ||
            fn.name == "wWinMain" ||
            fn.name == "_start") {
            fn.is_entry_point = true;
        }
    }
}

std::string CallGraphBuilder::export_to_json(const ParsedDecompilation& decomp) {
    std::ostringstream ss;
    ss << "{\n  \"nodes\": [\n";

    for (size_t i = 0; i < decomp.functions.size(); ++i) {
        const auto& fn = decomp.functions[i];
        ss << "    {\n";
        ss << "      \"id\": \"" << utils::json_escape(fn.name) << "\",\n";
        ss << "      \"name\": \"" << utils::json_escape(fn.name) << "\",\n";
        ss << "      \"address\": \"" << utils::to_hex(fn.address, 16) << "\",\n";
        ss << "      \"line_count\": " << fn.line_count << ",\n";
        ss << "      \"complexity\": " << fn.cyclomatic_complexity << ",\n";
        ss << "      \"is_entry\": " << (fn.is_entry_point ? "true" : "false") << ",\n";
        ss << "      \"is_dispatcher\": " << (fn.is_dispatcher ? "true" : "false") << ",\n";
        ss << "      \"caller_count\": " << fn.callers.size() << ",\n";
        ss << "      \"callee_count\": " << fn.callees.size() << "\n";
        ss << "    }" << (i + 1 < decomp.functions.size() ? "," : "") << "\n";
    }

    ss << "  ],\n  \"edges\": [\n";

    bool first_edge = true;
    for (const auto& fn : decomp.functions) {
        for (const auto& callee : fn.callees) {
            if (!first_edge) ss << ",\n";
            first_edge = false;
            ss << "    {\n";
            ss << "      \"source\": \"" << utils::json_escape(fn.name) << "\",\n";
            ss << "      \"target\": \"" << utils::json_escape(callee) << "\"\n";
            ss << "    }";
        }
    }

    ss << "\n  ]\n}\n";
    return ss.str();
}

} // namespace decomp

