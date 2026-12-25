#include "memory_map_builder.hpp"
#include "process_manager.hpp"
#include "utils.hpp"
#include <sstream>

namespace decomp {

bool MemoryMapBuilder::export_memory_map(
    const std::vector<MemoryRegionItem>& regions,
    const std::vector<ModuleInfo>& modules,
    const std::filesystem::path& output_dir
) {
    namespace fs = std::filesystem;
    fs::create_directories(output_dir);

    // 1. memory.map (human-readable raw address map)
    {
        std::ostringstream ss;
        ss << "=== LOADED MODULES (" << modules.size() << ") ===\n";
        for (const auto& m : modules) {
            ss << utils::to_hex(m.base_address, 16) << " - "
               << utils::to_hex(m.base_address + m.size, 16) << "  "
               << ProcessManager::format_bytes(m.size) << "  "
               << m.name << " (" << m.path << ")\n";
        }
        ss << "\n=== COMMITTED MEMORY REGIONS (" << regions.size() << ") ===\n";
        ss << "BaseAddress         EndAddress          Size        State   Type     Prot          Flags         MappedModule\n";
        for (const auto& r : regions) {
            std::string flags;
            if (r.has_guard) flags += "GUARD ";
            if (r.has_pe_header) flags += "PE_HDR ";
            if (flags.empty()) flags = "-";

            ss << utils::to_hex(r.base_address, 16) << "  "
               << utils::to_hex(r.base_address + r.size, 16) << "  "
               << std::left << std::setw(11) << ProcessManager::format_bytes(r.size) << " "
               << std::setw(7) << r.state << " "
               << std::setw(8) << r.type << " "
               << std::setw(13) << r.protection << " "
               << std::setw(13) << flags << " "
               << r.mapped_module << "\n";
        }
        utils::write_file(output_dir / "memory.map", ss.str());
    }

    // 2. memory_map.json
    {
        std::ostringstream ss;
        ss << "{\n  \"modules\": [\n";
        for (size_t i = 0; i < modules.size(); ++i) {
            const auto& m = modules[i];
            ss << "    {\"name\": \"" << utils::json_escape(m.name) << "\", "
               << "\"path\": \"" << utils::json_escape(m.path) << "\", "
               << "\"base\": \"" << utils::to_hex(m.base_address, 16) << "\", "
               << "\"size\": " << m.size << "}"
               << (i + 1 < modules.size() ? "," : "") << "\n";
        }
        ss << "  ],\n  \"regions\": [\n";
        for (size_t i = 0; i < regions.size(); ++i) {
            const auto& r = regions[i];
            ss << "    {\"base\": \"" << utils::to_hex(r.base_address, 16) << "\", "
               << "\"size\": " << r.size << ", "
               << "\"state\": \"" << r.state << "\", "
               << "\"type\": \"" << r.type << "\", "
               << "\"protection\": \"" << utils::json_escape(r.protection) << "\", "
               << "\"has_guard\": " << (r.has_guard ? "true" : "false") << ", "
               << "\"has_pe_header\": " << (r.has_pe_header ? "true" : "false") << ", "
               << "\"mapped_module\": \"" << utils::json_escape(r.mapped_module) << "\"}"
               << (i + 1 < regions.size() ? "," : "") << "\n";
        }
        ss << "  ]\n}\n";
        utils::write_file(output_dir / "memory_map.json", ss.str());
    }

    // 3. memory_map.md
    {
        std::ostringstream ss;
        ss << "# Virtual Memory & Module Map\n\n";
        ss << "## Loaded Modules (" << modules.size() << ")\n\n";
        ss << "| Base Address | Size | Module | Path |\n";
        ss << "| :--- | :--- | :--- | :--- |\n";
        for (const auto& m : modules) {
            ss << "| `" << utils::to_hex(m.base_address, 16) << "` | " << ProcessManager::format_bytes(m.size)
               << " | `" << m.name << "` | `" << m.path << "` |\n";
        }
        ss << "\n## Notable / Non-Standard Regions (Unbacked Exec / Guard / PE Headers)\n\n";
        ss << "| Base Address | Size | Type | Protection | Flags |\n";
        ss << "| :--- | :--- | :--- | :--- | :--- |\n";
        for (const auto& r : regions) {
            if ((r.is_executable && r.mapped_module.empty()) || r.has_guard || r.has_pe_header) {
                std::string flags;
                if (r.has_guard) flags += "GUARD ";
                if (r.has_pe_header) flags += "PE_HEADER ";
                if (flags.empty()) flags = "UNBACKED_EXEC";
                ss << "| `" << utils::to_hex(r.base_address, 16) << "` | "
                   << ProcessManager::format_bytes(r.size) << " | " << r.type
                   << " | `" << r.protection << "` | " << flags << " |\n";
            }
        }
        utils::write_file(output_dir / "memory_map.md", ss.str());
    }

    return true;
}

} // namespace decomp
