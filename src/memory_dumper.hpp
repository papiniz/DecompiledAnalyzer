#pragma once

#include "types.hpp"
#include <filesystem>
#include <functional>
#include <string>
#include <cstdint>

namespace decomp {

class MemoryDumper {
public:
    static AcquisitionResult acquire_delayed(
        const AcquisitionOptions& opts,
        std::function<void(uint32_t elapsed, uint32_t total, const std::string& msg)> progress_callback = nullptr,
        std::function<bool()> cancel_checker = nullptr
    );

    static bool create_process_minidump(
        uint32_t pid,
        const std::filesystem::path& output_dmp_path,
        bool full_memory,
        std::string& out_error,
        bool* out_is_full_dump = nullptr
    );
};

} // namespace decomp
