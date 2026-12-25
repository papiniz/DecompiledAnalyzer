#pragma once

#include "types.hpp"
#include <string>
#include <vector>

namespace decomp {

enum class BinaryDomainType {
    Unknown,
    KernelDriver,
    SystemSpooferUtility,
    NetworkClientOrC2,
    ProcessInjectorOrLoader,
    CryptoOrPackerStub,
    UsermodeApplication,
    CrackMeOrProtectedApp
};

struct SemanticAnalysisProfile {
    std::string target_name;
    BinaryDomainType domain = BinaryDomainType::Unknown;
    std::string domain_label;
    std::string architecture_hint;
    std::string compiler_info;
    std::string primary_purpose_summary;
    std::vector<std::string> key_findings;
    std::vector<std::string> detected_devices;
    std::vector<std::string> detected_registry_paths;
    std::vector<std::string> detected_target_apps;
    std::vector<std::string> detected_file_paths;
    std::vector<std::string> detected_network_indicators;
    std::vector<std::string> notable_strings;
    std::vector<std::string> security_risks;
    std::vector<IoctlDispatchInfo> all_ioctls;
    std::vector<DecodedString> decoded_strings;
    std::vector<ResolvedApiHash> resolved_hashes;
    std::vector<ObfuscationPattern> obfuscations;
    std::vector<std::pair<std::string, std::string>> important_functions; // name -> role/note
};

class AISummarizer {
public:
    static SemanticAnalysisProfile build_profile(const ParsedDecompilation& decomp);
    static std::string classify_string_role(const std::string& raw_string);

    static std::string generate_ozet_markdown(const ParsedDecompilation& decomp);
    static std::string generate_ozet_markdown(const ParsedDecompilation& decomp, const SemanticAnalysisProfile& prof);

    static std::string generate_triage_markdown(const ParsedDecompilation& decomp);
    static std::string generate_triage_markdown(const ParsedDecompilation& decomp, const SemanticAnalysisProfile& prof);

    static std::string generate_idapython_script(const ParsedDecompilation& decomp, const SemanticAnalysisProfile& prof);
    static std::string generate_ghidra_script(const ParsedDecompilation& decomp, const SemanticAnalysisProfile& prof);
    static std::string generate_binja_script(const ParsedDecompilation& decomp, const SemanticAnalysisProfile& prof);
    static std::string generate_x64dbg_script(const ParsedDecompilation& decomp, const SemanticAnalysisProfile& prof);
    static std::string generate_yara_rule(const ParsedDecompilation& decomp, const SemanticAnalysisProfile& prof);
};

} // namespace decomp
