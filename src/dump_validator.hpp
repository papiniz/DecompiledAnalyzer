#pragma once

#include "types.hpp"
#include <filesystem>
#include <string>

namespace decomp {

class DumpValidator {
public:
    static DumpValidationResult validate_dump_file(const std::filesystem::path& dump_path);
    static std::string calculate_file_hash_simple(const std::filesystem::path& file_path);
    static std::string calculate_file_sha256(const std::filesystem::path& file_path);
};

} // namespace decomp
