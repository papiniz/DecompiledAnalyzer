#pragma once

#include "types.hpp"
#include <string>

namespace decomp {

class CallGraphBuilder {
public:
    static void build_and_resolve(ParsedDecompilation& decomp);
    static std::string export_to_json(const ParsedDecompilation& decomp);
};

} // namespace decomp

