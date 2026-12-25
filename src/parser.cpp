#include "parser.hpp"
#include "utils.hpp"
#include <fstream>
#include <sstream>
#include <regex>
#include <iostream>
#include <unordered_set>

namespace decomp {

uint64_t DecompileParser::parse_hex_address(const std::string& str) {
    if (str.empty()) return 0;
    try {
        size_t idx = 0;
        if (str.rfind("0x", 0) == 0 || str.rfind("0X", 0) == 0) {
            return std::stoull(str.substr(2), &idx, 16);
        }
        return std::stoull(str, &idx, 16);
    } catch (...) {
        return 0;
    }
}

bool DecompileParser::is_control_keyword(const std::string& trimmed_line) {
    static const std::unordered_set<std::string> non_func_prefixes = {
        "if", "else", "for", "while", "switch", "do", "try", "catch",
        "__try", "__except", "__finally", "__wind", "__unwind",
        "struct", "union", "enum", "class", "namespace", "typedef", "return", "extern"
    };

    size_t i = 0;
    while (i < trimmed_line.size() && (std::isalnum(static_cast<unsigned char>(trimmed_line[i])) || trimmed_line[i] == '_')) {
        ++i;
    }
    if (i == 0) return false;
    std::string first_word = trimmed_line.substr(0, i);
    return non_func_prefixes.find(first_word) != non_func_prefixes.end();
}

void DecompileParser::parse_function_signature(const std::string& sig_line, FunctionInfo& fn) {
    fn.signature = utils::trim(sig_line);

    size_t paren_open = fn.signature.find('(');
    size_t paren_close = fn.signature.rfind(')');

    if (paren_open == std::string::npos) {
        fn.name = fn.signature;
        return;
    }

    std::string pre_paren = utils::trim(fn.signature.substr(0, paren_open));
    std::string params_str = (paren_close != std::string::npos && paren_close > paren_open)
                             ? fn.signature.substr(paren_open + 1, paren_close - paren_open - 1)
                             : "";

    std::istringstream param_stream(params_str);
    std::string param_token;
    while (std::getline(param_stream, param_token, ',')) {
        std::string p = utils::trim(param_token);
        if (!p.empty() && p != "void") {
            fn.parameters.push_back(p);
        }
    }

    std::istringstream token_stream(pre_paren);
    std::vector<std::string> tokens;
    std::string tok;
    while (token_stream >> tok) {
        tokens.push_back(tok);
    }

    if (tokens.empty()) {
        fn.name = "unknown_func";
        return;
    }

    std::string name_candidate = tokens.back();
    while (!name_candidate.empty() && (name_candidate.front() == '*' || name_candidate.front() == '&')) {
        name_candidate = name_candidate.substr(1);
    }
    fn.name = name_candidate.empty() ? "unknown_func" : name_candidate;
    tokens.pop_back();

    std::vector<std::string> ret_tokens;
    for (const auto& t : tokens) {
        if (t == "__stdcall" || t == "__fastcall" || t == "__cdecl" || t == "__thiscall" || t == "__vectorcall" || t == "__usercall" || t == "__userpurge") {
            fn.calling_convention = t;
        } else if (t == "__noreturn" || t == "inline" || t == "static" || t == "extern") {
            // attribute
        } else {
            ret_tokens.push_back(t);
        }
    }

    std::ostringstream ret_ss;
    for (size_t i = 0; i < ret_tokens.size(); ++i) {
        if (i > 0) ret_ss << " ";
        ret_ss << ret_tokens[i];
    }
    fn.return_type = ret_ss.str();
    if (fn.return_type.empty()) fn.return_type = "void";

    if (fn.address == 0 && (fn.name.rfind("sub_", 0) == 0 || fn.name.rfind("FUN_", 0) == 0)) {
        fn.address_str = fn.name.substr(4);
        fn.address = parse_hex_address(fn.address_str);
    }
}

void DecompileParser::extract_global_items(const std::string& data_block, std::vector<GlobalItem>& out_globals) {
    std::istringstream ss(data_block);
    std::string line;
    static const std::regex hex_addr_regex("(?:0x|byte_|word_|dword_|qword_|xmmword_|unk_|off_|DAT_)([0-9a-fA-F]{6,16})");

    while (std::getline(ss, line)) {
        std::string trimmed = utils::trim(line);
        if (trimmed.empty()) continue;

        GlobalItem item;
        item.raw_line = trimmed;

        size_t quote_start = trimmed.find('"');
        size_t quote_end = trimmed.rfind('"');
        if (quote_start != std::string::npos && quote_end > quote_start) {
            item.value = trimmed.substr(quote_start + 1, quote_end - quote_start - 1);
        }

        std::smatch m;
        if (std::regex_search(trimmed, m, hex_addr_regex)) {
            item.address_str = m[1].str();
            item.address = parse_hex_address(item.address_str);
        }

        size_t eq_pos = trimmed.find('=');
        size_t end_id = (eq_pos != std::string::npos) ? eq_pos : trimmed.find(';');
        if (end_id != std::string::npos) {
            std::string pre = utils::trim(trimmed.substr(0, end_id));
            size_t last_space = pre.find_last_of(" \t*");
            if (last_space != std::string::npos) {
                item.name = utils::trim(pre.substr(last_space + 1));
                item.type = utils::trim(pre.substr(0, last_space));
            } else {
                item.name = pre;
            }
        }

        if (!item.name.empty()) {
            out_globals.push_back(std::move(item));
        }
    }
}

static std::string strip_line_ida_comments(const std::string& line) {
    // Strip trailing Hex-Rays auto-comments like " // rax" or " // [rsp+20h]" while preserving string literals
    bool in_str = false;
    bool in_chr = false;
    bool esc = false;
    for (size_t i = 0; i + 1 < line.size(); ++i) {
        char c = line[i];
        if (in_str) {
            if (esc) esc = false;
            else if (c == '\\') esc = true;
            else if (c == '"') in_str = false;
            continue;
        }
        if (in_chr) {
            if (esc) esc = false;
            else if (c == '\\') esc = true;
            else if (c == '\'') in_chr = false;
            continue;
        }
        if (c == '"') { in_str = true; esc = false; }
        else if (c == '\'') { in_chr = true; esc = false; }
        else if (c == '/' && line[i + 1] == '/') {
            return utils::trim(line.substr(0, i));
        }
    }
    return line;
}

bool DecompileParser::parse_file(const std::filesystem::path& file_path, ParsedDecompilation& out_result, const AnalysisConfig* cfg) {
    std::ifstream infile(file_path);
    if (!infile.is_open()) {
        std::cerr << "[-] Dosya acilamadi: " << file_path << "\n";
        return false;
    }

    bool strip_comments = (cfg != nullptr && cfg->strip_comments);

    out_result.source_filename = file_path.filename().string();
    out_result.target_name = file_path.stem().string();

    std::vector<std::string> lines;
    std::string line;
    while (std::getline(infile, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        lines.push_back(std::move(line));
    }
    out_result.total_source_lines = lines.size();

    static const std::regex func_sep_regex(R"(^//-----\s*\(([0-9a-fA-F]+)\)\s*-*)");
    static const std::regex ghidra_sep_regex(R"(^/\*\s*Function:\s*([A-Za-z0-9_@$:]+)(?:.*?(?:0x|ram:)([0-9a-fA-F]+))?)");

    enum class SectionState {
        Header,
        FunctionDeclarations,
        DataDeclarations,
        Functions,
        Footer
    };

    SectionState state = SectionState::Header;
    std::ostringstream header_ss;
    std::ostringstream data_ss;

    size_t i = 0;
    while (i < lines.size()) {
        const std::string& cur_line = lines[i];
        std::string trimmed = utils::trim(cur_line);

        if (state == SectionState::Header) {
            if (trimmed.find("Detected compiler:") != std::string::npos ||
                trimmed.find("Hex-Rays decompiler") != std::string::npos ||
                trimmed.find("Binary Ninja") != std::string::npos ||
                trimmed.find("Ghidra") != std::string::npos) {
                if (!out_result.compiler_info.empty()) out_result.compiler_info += " | ";
                out_result.compiler_info += trimmed;
            }
        }

        std::smatch match;
        bool is_func_sep = std::regex_search(cur_line, match, func_sep_regex);
        bool is_ghidra_sep = !is_func_sep && std::regex_search(cur_line, match, ghidra_sep_regex);
        bool is_generic_func = false;
        std::string generic_sig;
        size_t generic_brace_line = 0;

        if (!is_func_sep && !is_ghidra_sep && !trimmed.empty() &&
            !utils::starts_with(trimmed, "//") && !utils::starts_with(trimmed, "/*") &&
            !utils::starts_with(trimmed, "*") && !utils::starts_with(trimmed, "#") &&
            !is_control_keyword(trimmed) && trimmed.find('(') != std::string::npos) {
            std::string test_acc;
            for (size_t look = i; look < (std::min)(lines.size(), i + 15); ++look) {
                std::string look_line = strip_line_ida_comments(lines[look]);
                test_acc += " " + look_line;
                size_t semicolon = test_acc.find(';');
                size_t open_brace = test_acc.find('{');
                if (open_brace != std::string::npos && (semicolon == std::string::npos || open_brace < semicolon)) {
                    is_generic_func = true;
                    generic_sig = test_acc.substr(0, open_brace);
                    generic_brace_line = look;
                    break;
                }
                if (semicolon != std::string::npos) {
                    break;
                }
            }
        }

        if (is_func_sep || is_ghidra_sep || is_generic_func) {
            state = SectionState::Functions;
            FunctionInfo fn;

            if (is_func_sep) {
                std::string addr_str = match[1].str();
                uint64_t addr = parse_hex_address(addr_str);
                fn.address_str = addr_str;
                fn.address = addr;
                fn.start_line = i + 1;

                if (addr > 0) {
                    if (addr < out_result.min_address) out_result.min_address = addr;
                    if (addr > out_result.max_address) out_result.max_address = addr;
                }

                ++i;
                std::string sig_accumulator;
                while (i < lines.size()) {
                    const std::string& l = lines[i];
                    size_t brace_idx = l.find('{');
                    if (brace_idx != std::string::npos) {
                        sig_accumulator += " " + l.substr(0, brace_idx);
                        break;
                    }
                    sig_accumulator += " " + strip_line_ida_comments(l);
                    ++i;
                }
                parse_function_signature(sig_accumulator, fn);
            } else if (is_ghidra_sep) {
                if (match.size() > 2 && match[2].matched) {
                    fn.address_str = match[2].str();
                    fn.address = parse_hex_address(fn.address_str);
                }
                fn.start_line = i + 1;
                ++i;
                while (i < lines.size() && (utils::trim(lines[i]).empty() || utils::starts_with(utils::trim(lines[i]), "/*") || utils::starts_with(utils::trim(lines[i]), "*"))) {
                    ++i;
                }
                std::string sig_accumulator;
                while (i < lines.size()) {
                    const std::string& l = lines[i];
                    size_t brace_idx = l.find('{');
                    if (brace_idx != std::string::npos) {
                        sig_accumulator += " " + l.substr(0, brace_idx);
                        break;
                    }
                    sig_accumulator += " " + l;
                    ++i;
                }
                parse_function_signature(sig_accumulator, fn);
            } else {
                fn.start_line = i + 1;
                parse_function_signature(generic_sig, fn);
                if (fn.address > 0) {
                    if (fn.address < out_result.min_address) out_result.min_address = fn.address;
                    if (fn.address > out_result.max_address) out_result.max_address = fn.address;
                }
                i = generic_brace_line;
            }

            std::ostringstream body_ss;
            int brace_depth = 0;
            bool saw_opening_brace = false;
            bool inside_string = false;
            bool inside_char = false;
            bool inside_block_comment = false;
            bool escaped = false;
            size_t body_start_line = i;

            while (i < lines.size()) {
                const std::string& bline = lines[i];

                // Resynchronize if we hit the next Hex-Rays separator before closing braces
                if (i > body_start_line && std::regex_search(bline, func_sep_regex)) {
                    out_result.parser_warnings.push_back(
                        "Resynchronized boundary before '" + fn.name + "' at line " + std::to_string(i + 1)
                    );
                    fn.end_line = i;
                    break;
                }

                if (strip_comments && saw_opening_brace) {
                    body_ss << strip_line_ida_comments(bline) << "\n";
                } else {
                    body_ss << bline << "\n";
                }

                bool closed_this_line = false;
                for (size_t c_idx = 0; c_idx < bline.size(); ++c_idx) {
                    char c = bline[c_idx];
                    char next_c = (c_idx + 1 < bline.size()) ? bline[c_idx + 1] : '\0';

                    if (inside_block_comment) {
                        if (c == '*' && next_c == '/') {
                            inside_block_comment = false;
                            ++c_idx;
                        }
                        continue;
                    }

                    if (inside_string) {
                        if (escaped) {
                            escaped = false;
                        } else if (c == '\\') {
                            escaped = true;
                        } else if (c == '"') {
                            inside_string = false;
                        }
                        continue;
                    }

                    if (inside_char) {
                        if (escaped) {
                            escaped = false;
                        } else if (c == '\\') {
                            escaped = true;
                        } else if (c == '\'') {
                            inside_char = false;
                        }
                        continue;
                    }

                    if (c == '/' && next_c == '/') {
                        break; // Line comment
                    }
                    if (c == '/' && next_c == '*') {
                        inside_block_comment = true;
                        ++c_idx;
                        continue;
                    }
                    if (c == '"') {
                        inside_string = true;
                        escaped = false;
                        continue;
                    }
                    if (c == '\'') {
                        inside_char = true;
                        escaped = false;
                        continue;
                    }

                    if (c == '{') {
                        ++brace_depth;
                        saw_opening_brace = true;
                    } else if (c == '}') {
                        --brace_depth;
                        if (saw_opening_brace && brace_depth <= 0) {
                            closed_this_line = true;
                            break;
                        }
                    }
                }

                // In C/C++, an unescaped string literal without trailing backslash cannot span across lines
                if (inside_string && !escaped) {
                    inside_string = false;
                }
                if (inside_char && !escaped) {
                    inside_char = false;
                }

                if (closed_this_line) {
                    fn.end_line = i + 1;
                    ++i;
                    break;
                }
                ++i;
            }

            if (fn.end_line == 0) {
                fn.end_line = lines.size();
            }

            fn.body = body_ss.str();
            fn.line_count = (fn.end_line >= fn.start_line) ? (fn.end_line - fn.start_line + 1) : 0;

            std::ostringstream trail_ss;
            while (i < lines.size()) {
                std::string t = utils::trim(lines[i]);
                if (std::regex_search(lines[i], func_sep_regex) || std::regex_search(lines[i], ghidra_sep_regex)) {
                    break;
                }
                if (utils::starts_with(t, "//") && !utils::starts_with(t, "// nfuncs=") && !utils::starts_with(t, "// ALL OK")) {
                    trail_ss << lines[i] << "\n";
                    ++i;
                } else {
                    break;
                }
            }
            fn.trailing_comments = trail_ss.str();

            if (!fn.name.empty()) {
                out_result.function_index_by_name[fn.name] = out_result.functions.size();
                out_result.functions.push_back(std::move(fn));
            }
            continue;
        }

        if (trimmed.find("Function declarations") != std::string::npos) {
            state = SectionState::FunctionDeclarations;
        } else if (trimmed.find("Data declarations") != std::string::npos) {
            state = SectionState::DataDeclarations;
        } else if (utils::starts_with(trimmed, "#include")) {
            out_result.includes.push_back(trimmed);
        } else if (utils::starts_with(trimmed, "// nfuncs=") || utils::starts_with(trimmed, "// ALL OK")) {
            out_result.footer_comments += cur_line + "\n";
        } else if (trimmed.find('(') != std::string::npos && trimmed.find(';') != std::string::npos && trimmed.find('=') == std::string::npos) {
            out_result.forward_declarations.push_back(trimmed);
        } else if ((trimmed.find('=') != std::string::npos || (trimmed.find(';') != std::string::npos && trimmed.find('(') == std::string::npos)) &&
                   !utils::starts_with(trimmed, "//") && !utils::starts_with(trimmed, "/*")) {
            data_ss << cur_line << "\n";
        } else if (state == SectionState::Header) {
            header_ss << cur_line << "\n";
        }

        ++i;
    }

    out_result.header_comments = header_ss.str();
    out_result.data_declarations_raw = data_ss.str();
    extract_global_items(out_result.data_declarations_raw, out_result.globals);

    return true;
}

} // namespace decomp
