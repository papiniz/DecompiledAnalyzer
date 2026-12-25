#include "dump_validator.hpp"
#include "utils.hpp"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <dbghelp.h>
#include <fstream>

namespace decomp {

std::string DumpValidator::calculate_file_sha256(const std::filesystem::path& file_path) {
    return utils::calculate_sha256_file(file_path);
}

std::string DumpValidator::calculate_file_hash_simple(const std::filesystem::path& file_path) {
    return utils::calculate_sha256_file(file_path);
}

DumpValidationResult DumpValidator::validate_dump_file(const std::filesystem::path& dump_path) {
    DumpValidationResult res;
    res.format = "MiniDump (MDMP)";

    std::error_code ec;
    if (!std::filesystem::exists(dump_path, ec)) {
        res.status_message = "Dump file does not exist.";
        return res;
    }

    res.file_size_bytes = std::filesystem::file_size(dump_path, ec);
    if (ec || res.file_size_bytes < sizeof(MINIDUMP_HEADER)) {
        res.status_message = "File is smaller than MINIDUMP_HEADER (" + std::to_string(res.file_size_bytes) + " bytes).";
        return res;
    }

    std::ifstream f(dump_path, std::ios::binary);
    if (!f.is_open()) {
        res.status_message = "Failed to open dump file for reading.";
        return res;
    }

    MINIDUMP_HEADER hdr{};
    f.read(reinterpret_cast<char*>(&hdr), sizeof(hdr));
    constexpr uint32_t MDMP_MAGIC = 0x504D444DU;
    if (!f || hdr.Signature != MDMP_MAGIC) {
        res.status_message = "Invalid MiniDump magic signature (expected MDMP).";
        return res;
    }

    res.stream_count = hdr.NumberOfStreams;
    res.sha256_hash = calculate_file_sha256(dump_path);

    if (hdr.NumberOfStreams > 0) {
        if (hdr.NumberOfStreams > 1024) {
            res.validation_notes.push_back("Unusually large stream count: " + std::to_string(hdr.NumberOfStreams));
        }
        uint64_t dir_offset = hdr.StreamDirectoryRva;
        uint64_t dir_bytes = static_cast<uint64_t>(hdr.NumberOfStreams) * sizeof(MINIDUMP_DIRECTORY);
        if (dir_offset >= res.file_size_bytes || dir_bytes > res.file_size_bytes - dir_offset) {
            res.status_message = "Corrupted MiniDump: stream directory exceeds file bounds.";
            res.validation_notes.push_back("StreamDirectoryRva + size exceeds file_size_bytes");
            return res;
        }

        f.seekg(static_cast<std::streamoff>(dir_offset), std::ios::beg);
        uint32_t max_read = std::min<uint32_t>(hdr.NumberOfStreams, 1024);
        size_t oob_streams = 0;

        for (uint32_t i = 0; i < max_read; ++i) {
            MINIDUMP_DIRECTORY dir{};
            f.read(reinterpret_cast<char*>(&dir), sizeof(dir));
            if (!f) break;

            uint64_t loc_end = static_cast<uint64_t>(dir.Location.Rva) + dir.Location.DataSize;
            if (loc_end > res.file_size_bytes) {
                oob_streams++;
            }

            switch (dir.StreamType) {
                case ThreadListStream:
                case ThreadExListStream:
                    res.has_thread_streams = true;
                    break;
                case ModuleListStream:
                    res.has_module_streams = true;
                    break;
                case MemoryListStream:
                case Memory64ListStream:
                    res.has_memory_streams = true;
                    break;
                default:
                    break;
            }
        }

        if (oob_streams > 0) {
            res.validation_notes.push_back(std::to_string(oob_streams) + " stream(s) have truncated/out-of-bounds payloads.");
        }
    }

    res.is_valid = res.has_module_streams || res.has_memory_streams || res.has_thread_streams;
    if (res.is_valid && res.has_memory_streams && res.has_module_streams) {
        res.status_message = "Valid MDMP (" + std::to_string(res.stream_count) + " streams, Module + Memory + Thread)";
    } else if (res.is_valid) {
        res.status_message = "Partial MDMP (" + std::to_string(res.stream_count) + " streams)";
    } else {
        res.status_message = "MDMP header valid but core streams missing.";
    }
    return res;
}

} // namespace decomp
