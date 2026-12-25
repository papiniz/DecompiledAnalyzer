#pragma once

#include "types.hpp"
#include <filesystem>
#include <vector>

namespace decomp {

class MemoryMapBuilder {
public:
    static bool export_memory_map(
        const std::vector<MemoryRegionItem>& regions,
        const std::vector<ModuleInfo>& modules,
        const std::filesystem::path& output_dir
    );
};

} // namespace decomp
