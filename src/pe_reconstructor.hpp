#pragma once

#include "types.hpp"
#include <filesystem>
#include <vector>
#include <string>
#include <cstdint>

namespace decomp {

class PEReconstructor {
public:
    static PEReconstructionResult reconstruct_from_process(
        void* hProcess,
        uint32_t pid,
        uint64_t base_address,
        const std::filesystem::path& output_pe_path,
        uint64_t custom_oep = 0
    );

    static std::vector<OEPCandidate> find_oep_candidates(
        void* hProcess,
        uint32_t pid,
        uint64_t base_address,
        uint32_t pe_entry_point_rva
    );

    static bool scan_and_rebuild_iat(
        void* hProcess,
        uint32_t pid,
        uint64_t base_address,
        const std::vector<uint8_t>& headers_buf,
        bool is64,
        std::vector<ReconstructedImportModule>& out_modules,
        size_t& out_resolved,
        size_t& out_unresolved,
        std::string& out_method,
        std::vector<std::string>& out_warnings
    );

    static bool validate_reconstructed_pe(
        const std::filesystem::path& pe_path,
        std::string& out_summary
    );

    static bool export_reconstruction_report_json(
        const PEReconstructionResult& rec,
        const std::filesystem::path& json_path
    );
};

} // namespace decomp
