#pragma once

#include <string>
#include <vector>
#include <unordered_map>
#include <unordered_set>
#include <cstdint>
#include <chrono>

namespace decomp {

// --- Decompiler & AST Types ---

struct CtlCodeBreakdown {
    uint32_t device_type = 0;
    std::string device_type_name;
    uint32_t function_code = 0;
    uint32_t method = 0;
    std::string method_name;
    uint32_t access = 0;
    std::string access_name;
};

struct IoctlDispatchInfo {
    uint32_t code = 0;
    std::string hex_code;
    std::string target_function;
    uint32_t min_in_size = 0;
    uint32_t min_out_size = 0;
    std::string description;
    std::string proposed_target_name;
    CtlCodeBreakdown ctl;
};

struct ObfuscationPattern {
    std::string function_name;
    std::string address_str;
    uint64_t address = 0;
    std::string technique;
    std::string evidence;
    std::string underlying_purpose;
    std::string deobf_action;
};

struct DecodedString {
    std::string raw_value;
    std::string decoded_value;
    std::string encoding_type;
    std::string source;
    std::string address_str;
    std::string purpose;
};

struct ResolvedApiHash {
    std::string function_name;
    std::string algorithm;
    uint32_t hash_value = 0;
    std::string api_name;
    std::string module_name;
};

// --- Anti-Tamper & Anti-Dumper Types ---

struct AntiTamperFinding {
    std::string category;      // "Debugger Detection", "Timing Check", "Memory Protection", "Process Integrity", "Packed Indicator", "Import Obfuscation", "Anti-Dump"
    std::string name;
    std::string location;
    std::string evidence;
    std::string severity;      // "HIGH", "MEDIUM", "LOW"
    std::string description;
};

struct AntiTamperReport {
    bool has_anti_tamper = false;
    uint32_t risk_score = 0;   // 0 - 100
    std::vector<AntiTamperFinding> findings;
};

struct FunctionInfo {
    std::string name;
    std::string proposed_name;
    std::string address_str;
    uint64_t address = 0;
    std::string signature;
    std::string return_type;
    std::string calling_convention;
    std::vector<std::string> parameters;
    std::string body;
    std::string trailing_comments;
    size_t start_line = 0;
    size_t end_line = 0;
    size_t line_count = 0;
    size_t cyclomatic_complexity = 1;

    std::vector<std::string> callees;
    std::vector<std::string> callers;
    std::vector<std::string> apis;
    std::vector<std::string> strings;
    std::vector<uint64_t> constants;
    std::vector<std::string> capabilities;
    std::vector<IoctlDispatchInfo> ioctls;
    std::vector<ObfuscationPattern> obfuscations;
    std::vector<ResolvedApiHash> resolved_hashes;

    bool is_entry_point = false;
    bool is_dispatcher = false;
};

struct GlobalItem {
    std::string name;
    std::string type;
    std::string address_str;
    uint64_t address = 0;
    std::string value;
    std::string raw_line;
};

struct ParsedDecompilation {
    std::string source_filename;
    std::string target_name;
    std::string compiler_info;
    std::string header_comments;
    std::vector<std::string> includes;
    std::vector<std::string> forward_declarations;
    std::vector<GlobalItem> globals;
    std::string data_declarations_raw;
    std::string footer_comments;
    std::vector<FunctionInfo> functions;
    std::unordered_map<std::string, size_t> function_index_by_name;
    std::vector<std::string> parser_warnings;

    std::vector<DecodedString> decoded_strings;
    std::vector<ObfuscationPattern> all_obfuscations;
    std::vector<ResolvedApiHash> all_resolved_hashes;
    AntiTamperReport anti_tamper;

    uint64_t min_address = 0xFFFFFFFFFFFFFFFFULL;
    uint64_t max_address = 0;
    size_t total_source_lines = 0;
};

// --- Live Process & Window Types ---

struct ProcessEntry {
    uint32_t pid = 0;
    uint32_t parent_pid = 0;
    std::string name;
    std::string exe_path;
    std::string architecture; // "x64", "x86", "x86 (WoW64)", "ARM64"
    size_t memory_bytes = 0;  // WorkingSetSize
    size_t private_bytes = 0;
    uint32_t thread_count = 0;
    uint32_t module_count = 0;
    std::string start_time;
    std::string status = "Running";
    bool is_accessible = true;
};

struct WindowEntry {
    void* hwnd = nullptr;
    uint32_t pid = 0;
    std::string title;
    std::string class_name;
    std::string process_name;
    std::string exe_path;
    bool is_visible = true;
};

struct ModuleInfo {
    std::string name;
    std::string path;
    uint64_t base_address = 0;
    size_t size = 0;
};

struct ThreadInfoItem {
    uint32_t tid = 0;
    uint32_t owner_pid = 0;
    int32_t base_priority = 0;
    uint64_t start_address = 0;
    uint64_t creation_time_raw = 0;
};

struct MemoryRegionItem {
    uint64_t base_address = 0;
    size_t size = 0;
    std::string state;      // "COMMIT", "RESERVE", "FREE"
    std::string protection; // "R", "RW", "RX", "RWX", etc. (plus "|GUARD" if PAGE_GUARD)
    std::string type;       // "IMAGE", "MAPPED", "PRIVATE"
    std::string mapped_module;
    bool is_readable = false;
    bool is_executable = false;
    bool has_guard = false;
    bool has_pe_header = false;
    double entropy = 0.0;
};

// --- Acquisition & Memory Dump Types ---

struct AcquisitionOptions {
    uint32_t target_pid = 0;
    std::string target_name;
    std::string target_path;
    uint32_t delay_seconds = 18;
    bool full_memory = true;
    bool generate_memory_map = true;
    bool validate_dump = true;
    bool reconstruct_pe = true;
    std::string output_dir = "./output";
};

struct RuntimeObservationLog {
    std::string timestamp;
    uint32_t elapsed_seconds = 0;
    std::string message;
    std::string stage;
};

struct RuntimeEvent {
    std::string timestamp;
    uint32_t elapsed_seconds = 0;
    std::string event_type; // "MODULE_LOADED", "MODULE_UNLOADED", "THREAD_CREATED", "REGION_RWX", "MEMORY_DELTA"
    std::string details;
};

struct DumpValidationResult {
    bool is_valid = false;
    std::string format; // "MiniDump (MDMP)"
    uint32_t stream_count = 0;
    uint64_t file_size_bytes = 0;
    std::string sha256_hash;
    bool has_memory_streams = false;
    bool has_module_streams = false;
    bool has_thread_streams = false;
    std::string status_message;
    std::vector<std::string> validation_notes;
};

// --- PE Reconstruction Types (Scylla-Like Engine) ---

struct ReconstructedImportFunction {
    std::string function_name;
    uint16_t ordinal = 0;
    uint64_t iat_rva = 0;
    uint64_t target_va = 0;
    bool is_by_ordinal = false;
    bool resolved = false;
};

struct ReconstructedImportModule {
    std::string module_name;
    uint32_t first_thunk_rva = 0;
    uint32_t original_first_thunk_rva = 0;
    std::vector<ReconstructedImportFunction> functions;
};

struct OEPCandidate {
    uint64_t address = 0;
    uint32_t rva = 0;
    std::string reason;
    float confidence = 0.0f; // 0.0 to 1.0
};

struct SectionReconstructionInfo {
    std::string name;
    uint32_t virtual_address = 0;
    uint32_t virtual_size = 0;
    uint32_t raw_address = 0;
    uint32_t raw_size = 0;
    uint32_t characteristics = 0;
    size_t bytes_read = 0;
    bool partial_read = false;
    bool valid = false;
};

struct PEReconstructionResult {
    bool success = false;
    std::string error_message;
    std::string output_path;
    uint64_t original_base = 0;
    uint32_t original_entry_point = 0;
    uint32_t reconstructed_entry_point = 0;
    std::string iat_scan_method;
    uint32_t rebuilt_import_dir_rva = 0;
    uint32_t rebuilt_import_dir_size = 0;
    std::vector<OEPCandidate> oep_candidates;
    std::vector<ReconstructedImportModule> reconstructed_imports;
    std::vector<SectionReconstructionInfo> sections;
    std::vector<std::string> warnings;
    size_t total_sections_reconstructed = 0;
    size_t resolved_imports_count = 0;
    size_t unresolved_imports_count = 0;
    bool pe_valid = false;
    std::string validation_summary;
};

struct AcquisitionResult {
    bool success = false;
    std::string target_name;
    uint32_t pid = 0;
    std::string architecture;
    std::string acquisition_type = "full_memory";
    std::string dump_file_path;
    std::string metadata_json_path;
    std::string memory_map_txt_path;
    std::string memory_map_json_path;
    std::string log_file_path;
    std::string reconstructed_exe_path;
    std::string reconstruction_report_json_path;
    std::string anti_tamper_json_path;
    std::string runtime_events_json_path;
    size_t total_regions = 0;
    size_t total_modules = 0;
    size_t total_memory_dumped = 0;
    uint32_t delay_used_seconds = 0;
    std::vector<RuntimeObservationLog> logs;
    std::vector<RuntimeEvent> runtime_events;
    std::vector<MemoryRegionItem> regions;
    std::vector<ModuleInfo> modules;
    DumpValidationResult validation;
    PEReconstructionResult reconstruction;
    AntiTamperReport anti_tamper;
    std::string error_message;
};

// --- PE Analysis Types ---

struct PESectionInfo {
    std::string name;
    uint32_t virtual_address = 0;
    uint32_t virtual_size = 0;
    uint32_t raw_data_size = 0;
    uint32_t raw_data_ptr = 0;
    uint32_t characteristics = 0;
    std::string permissions; // "RX", "RW", "R", "RWX"
    double entropy = 0.0;
};

struct PEImportItem {
    std::string module_name;
    std::vector<std::string> functions;
};

struct PEExportItem {
    std::string function_name;
    uint32_t ordinal = 0;
    uint32_t rva = 0;
    bool is_forwarded = false;
    std::string forward_target;
};

struct PEAnalysisResult {
    bool is_valid_pe = false;
    std::string file_path;
    uint64_t file_size_bytes = 0;
    std::string sha256_hash;
    std::string imphash;
    std::string architecture; // "x64 (AMD64)" or "x86 (i386)"
    uint64_t image_base = 0;
    uint32_t entry_point_rva = 0;
    uint32_t size_of_image = 0;
    uint32_t size_of_headers = 0;
    std::string subsystem;
    uint16_t dll_characteristics = 0;
    bool has_aslr = false;
    bool has_dep = false;
    bool has_cfg = false;
    bool has_seh = false;
    uint32_t time_date_stamp = 0;
    std::string timestamp_str;
    std::string pdb_path;
    bool rich_header_present = false;
    bool has_overlay = false;
    uint64_t overlay_offset = 0;
    uint64_t overlay_size = 0;
    double overlay_entropy = 0.0;
    bool is_dotnet = false;
    bool is_signed = false;
    std::string signature_status;
    std::string signature_signer;
    std::vector<uint64_t> tls_callbacks;
    std::vector<std::string> packer_matches;
    std::vector<PESectionInfo> sections;
    std::vector<PEImportItem> imports;
    std::vector<PEExportItem> exports;
    std::vector<std::string> extracted_strings;
    std::vector<std::string> utf16_strings;
    AntiTamperReport anti_tamper;
    std::vector<OEPCandidate> oep_candidates;
};

// --- Sandbox Session Types ---

struct SandboxSession {
    std::string session_id;
    std::string target_exe_path;
    std::string workspace_dir;
    uint32_t spawned_pid = 0;
    void* hProcess = nullptr;
    void* hJob = nullptr;
    bool is_running = false;
    bool restricted_token_applied = false;
    uint32_t exit_code = 0;
    std::chrono::system_clock::time_point start_time;
    std::string status;
    std::string isolation_summary;
};

// --- Session History ---

struct SessionHistoryItem {
    std::string target_name;
    std::string dir_path;
    bool has_dump = false;
    bool has_reconstructed_pe = false;
    bool has_memory_map = false;
    bool has_ozet = false;
    bool has_triage = false;
    bool has_static = false;
    bool has_anti_tamper = false;
    std::string timestamp;
    uint64_t dump_size_bytes = 0;
};

// --- Engine Configuration ---

struct AnalysisConfig {
    size_t workers = 0; // 0 = hardware_concurrency
    std::string chunk_strategy = "ast_function_boundary";
    size_t max_chunk_lines = 2000;
    bool strip_comments = false;
    uint32_t default_delay_seconds = 18;
    std::string decompiler_path;
    bool export_markdown = true;
    bool export_json = true;
    bool export_html = true;
    bool include_full_callgraph = true;
    std::unordered_map<std::string, std::vector<std::string>> signatures;
};

} // namespace decomp
