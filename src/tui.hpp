#pragma once

#include "types.hpp"
#include <string>

namespace decomp {

class ConsoleInterface {
public:
    static void init_console_utf8();
    static int run_interactive_tui(AnalysisConfig& cfg, const std::string& config_path = "config.yaml");
};

} // namespace decomp
