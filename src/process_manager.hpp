#pragma once

#include "types.hpp"
#include <vector>
#include <string>
#include <cstdint>

namespace decomp {

class ProcessManager {
public:
    static bool enable_debug_privilege();
    static std::vector<ProcessEntry> enumerate_processes();
    static std::vector<WindowEntry> enumerate_windows();
    static bool inspect_process(
        uint32_t pid,
        std::vector<ModuleInfo>& out_modules,
        std::vector<MemoryRegionItem>& out_regions,
        std::vector<ThreadInfoItem>& out_threads,
        std::string& out_error
    );
    static std::string format_bytes(size_t bytes);
};

} // namespace decomp
