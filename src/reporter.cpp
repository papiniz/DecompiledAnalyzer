#include "reporter.hpp"
#include "callgraph.hpp"
#include "utils.hpp"
#include <algorithm>
#include <filesystem>
#include <sstream>
#include <unordered_map>

namespace decomp {

namespace {

std::string build_globals_header(const ParsedDecompilation& decomp) {
    std::ostringstream ss;
    ss << "// Auto-extracted declarations & globals for " << decomp.target_name << "\n";
    ss << "#pragma once\n\n";
    for (const auto& inc : decomp.includes) {
        ss << inc << "\n";
    }
    if (!decomp.includes.empty()) ss << "\n";
    for (const auto& fwd : decomp.forward_declarations) {
        ss << fwd << "\n";
    }
    if (!decomp.forward_declarations.empty()) ss << "\n";
    if (!decomp.data_declarations_raw.empty()) {
        ss << decomp.data_declarations_raw << "\n";
    } else {
        for (const auto& g : decomp.globals) {
            ss << g.raw_line << "\n";
        }
    }
    return ss.str();
}

std::string build_report_markdown(const ParsedDecompilation& decomp,
                                  const SemanticAnalysisProfile& prof) {
    std::ostringstream ss;
    ss << "# DecompiledAnalyser Full Technical Report: " << prof.target_name << "\n\n";
    ss << "- **Generated:** " << utils::current_timestamp() << "\n";
    ss << "- **Domain Classification:** " << prof.domain_label << "\n";
    ss << "- **Architecture Hint:** " << prof.architecture_hint << "\n";
    ss << "- **Compiler / Decompiler:** `" << prof.compiler_info << "`\n";
    ss << "- **Functions Analyzed:** " << decomp.functions.size() << "\n";
    ss << "- **IOCTLs Decoded:** " << prof.all_ioctls.size() << "\n";
    ss << "- **Decoded / Obfuscated Strings:** " << decomp.decoded_strings.size() << "\n";
    ss << "- **Resolved API Hashes:** " << decomp.all_resolved_hashes.size() << "\n";
    ss << "- **Anti-Tamper Risk Score:** " << decomp.anti_tamper.risk_score << "/100\n\n";

    ss << "## Function Index (Top 100 by Relevance)\n\n";
    ss << "| Address | Original Name | Proposed Name | Lines | Complexity | Callees | Capabilities |\n";
    ss << "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |\n";

    std::vector<const FunctionInfo*> ordered;
    ordered.reserve(decomp.functions.size());
    for (const auto& f : decomp.functions) ordered.push_back(&f);
    std::sort(ordered.begin(), ordered.end(), [](const FunctionInfo* a, const FunctionInfo* b) {
        int score_a = (a->is_entry_point ? 1000 : 0) + (a->is_dispatcher ? 500 : 0) +
                      static_cast<int>(a->ioctls.size() * 100) + static_cast<int>(a->cyclomatic_complexity);
        int score_b = (b->is_entry_point ? 1000 : 0) + (b->is_dispatcher ? 500 : 0) +
                      static_cast<int>(b->ioctls.size() * 100) + static_cast<int>(b->cyclomatic_complexity);
        return score_a > score_b;
    });

    size_t limit = std::min<size_t>(ordered.size(), 100);
    for (size_t i = 0; i < limit; ++i) {
        const auto* f = ordered[i];
        std::string caps;
        for (size_t k = 0; k < f->capabilities.size(); ++k) {
            if (k > 0) caps += ", ";
            caps += f->capabilities[k];
        }
        ss << "| `" << f->address_str << "` | `" << f->name << "` | `"
           << (f->proposed_name.empty() ? f->name : f->proposed_name) << "` | "
           << f->line_count << " | " << f->cyclomatic_complexity << " | "
           << f->callees.size() << " | " << (caps.empty() ? "-" : caps) << " |\n";
    }
    ss << "\n";
    return ss.str();
}

std::string build_summary_json(const ParsedDecompilation& decomp,
                               const SemanticAnalysisProfile& prof) {
    std::ostringstream ss;
    ss << "{\n";
    ss << "  \"target_name\": \"" << utils::json_escape(prof.target_name) << "\",\n";
    ss << "  \"source_filename\": \"" << utils::json_escape(decomp.source_filename) << "\",\n";
    ss << "  \"generated_at\": \"" << utils::json_escape(utils::current_timestamp()) << "\",\n";
    ss << "  \"domain\": \"" << utils::json_escape(prof.domain_label) << "\",\n";
    ss << "  \"architecture_hint\": \"" << utils::json_escape(prof.architecture_hint) << "\",\n";
    ss << "  \"compiler_info\": \"" << utils::json_escape(prof.compiler_info) << "\",\n";
    ss << "  \"summary\": \"" << utils::json_escape(prof.primary_purpose_summary) << "\",\n";
    ss << "  \"metrics\": {\n";
    ss << "    \"total_functions\": " << decomp.functions.size() << ",\n";
    ss << "    \"total_globals\": " << decomp.globals.size() << ",\n";
    ss << "    \"total_source_lines\": " << decomp.total_source_lines << ",\n";
    ss << "    \"total_ioctls\": " << prof.all_ioctls.size() << ",\n";
    ss << "    \"total_decoded_strings\": " << decomp.decoded_strings.size() << ",\n";
    ss << "    \"total_resolved_hashes\": " << decomp.all_resolved_hashes.size() << ",\n";
    ss << "    \"anti_tamper_risk_score\": " << decomp.anti_tamper.risk_score << ",\n";
    ss << "    \"anti_tamper_findings\": " << decomp.anti_tamper.findings.size() << "\n";
    ss << "  },\n";

    ss << "  \"parser_warnings\": [";
    for (size_t i = 0; i < decomp.parser_warnings.size(); ++i) {
        if (i > 0) ss << ", ";
        ss << "\"" << utils::json_escape(decomp.parser_warnings[i]) << "\"";
    }
    ss << "],\n";

    ss << "  \"functions\": [\n";
    for (size_t i = 0; i < decomp.functions.size(); ++i) {
        const auto& f = decomp.functions[i];
        ss << "    {\n";
        ss << "      \"name\": \"" << utils::json_escape(f.name) << "\",\n";
        ss << "      \"proposed_name\": \"" << utils::json_escape(f.proposed_name.empty() ? f.name : f.proposed_name) << "\",\n";
        ss << "      \"address\": \"" << utils::json_escape(f.address_str) << "\",\n";
        ss << "      \"line_count\": " << f.line_count << ",\n";
        ss << "      \"complexity\": " << f.cyclomatic_complexity << ",\n";
        ss << "      \"is_entry_point\": " << (f.is_entry_point ? "true" : "false") << ",\n";
        ss << "      \"is_dispatcher\": " << (f.is_dispatcher ? "true" : "false") << ",\n";
        ss << "      \"callee_count\": " << f.callees.size() << ",\n";
        ss << "      \"caller_count\": " << f.callers.size() << ",\n";
        ss << "      \"capabilities\": [";
        for (size_t k = 0; k < f.capabilities.size(); ++k) {
            if (k > 0) ss << ", ";
            ss << "\"" << utils::json_escape(f.capabilities[k]) << "\"";
        }
        ss << "]\n";
        ss << "    }" << (i + 1 < decomp.functions.size() ? "," : "") << "\n";
    }
    ss << "  ]\n";
    ss << "}\n";
    return ss.str();
}

std::string build_strings_json(const ParsedDecompilation& decomp) {
    std::ostringstream ss;
    ss << "{\n  \"literal_strings\": [\n";
    bool first = true;
    for (const auto& f : decomp.functions) {
        for (const auto& raw : f.strings) {
            if (!first) ss << ",\n";
            first = false;
            std::string clean = utils::strip_c_string_wrappers(raw);
            ss << "    {\"function\": \"" << utils::json_escape(f.name) << "\", "
               << "\"role\": \"" << utils::json_escape(AISummarizer::classify_string_role(raw)) << "\", "
               << "\"value\": \"" << utils::json_escape(clean) << "\"}";
        }
    }
    ss << "\n  ],\n  \"decoded_strings\": [\n";
    for (size_t i = 0; i < decomp.decoded_strings.size(); ++i) {
        const auto& ds = decomp.decoded_strings[i];
        ss << "    {\"encoding\": \"" << utils::json_escape(ds.encoding_type) << "\", "
           << "\"source\": \"" << utils::json_escape(ds.source) << "\", "
           << "\"decoded\": \"" << utils::json_escape(ds.decoded_value) << "\", "
           << "\"purpose\": \"" << utils::json_escape(ds.purpose) << "\"}"
           << (i + 1 < decomp.decoded_strings.size() ? "," : "") << "\n";
    }
    ss << "  ]\n}\n";
    return ss.str();
}

std::string build_ioctls_json(const SemanticAnalysisProfile& prof) {
    std::ostringstream ss;
    ss << "{\n  \"ioctls\": [\n";
    for (size_t i = 0; i < prof.all_ioctls.size(); ++i) {
        const auto& io = prof.all_ioctls[i];
        ss << "    {\n";
        ss << "      \"code\": \"" << utils::json_escape(io.hex_code) << "\",\n";
        ss << "      \"code_dec\": " << io.code << ",\n";
        ss << "      \"target_function\": \"" << utils::json_escape(io.target_function) << "\",\n";
        ss << "      \"proposed_target_name\": \"" << utils::json_escape(io.proposed_target_name) << "\",\n";
        ss << "      \"device_type\": " << io.ctl.device_type << ",\n";
        ss << "      \"device_type_name\": \"" << utils::json_escape(io.ctl.device_type_name) << "\",\n";
        ss << "      \"function_code\": " << io.ctl.function_code << ",\n";
        ss << "      \"method\": " << io.ctl.method << ",\n";
        ss << "      \"method_name\": \"" << utils::json_escape(io.ctl.method_name) << "\",\n";
        ss << "      \"access\": " << io.ctl.access << ",\n";
        ss << "      \"access_name\": \"" << utils::json_escape(io.ctl.access_name) << "\",\n";
        ss << "      \"description\": \"" << utils::json_escape(io.description) << "\"\n";
        ss << "    }" << (i + 1 < prof.all_ioctls.size() ? "," : "") << "\n";
    }
    ss << "  ]\n}\n";
    return ss.str();
}

std::string build_apis_json(const ParsedDecompilation& decomp) {
    std::ostringstream ss;
    ss << "{\n  \"function_apis\": [\n";
    bool first = true;
    for (const auto& f : decomp.functions) {
        if (f.apis.empty() && f.resolved_hashes.empty()) continue;
        if (!first) ss << ",\n";
        first = false;
        ss << "    {\"function\": \"" << utils::json_escape(f.name) << "\", \"address\": \""
           << utils::json_escape(f.address_str) << "\", \"apis\": [";
        for (size_t k = 0; k < f.apis.size(); ++k) {
            if (k > 0) ss << ", ";
            ss << "\"" << utils::json_escape(f.apis[k]) << "\"";
        }
        ss << "], \"resolved_hashes\": [";
        for (size_t k = 0; k < f.resolved_hashes.size(); ++k) {
            if (k > 0) ss << ", ";
            ss << "{\"hash\": \"" << utils::to_hex(f.resolved_hashes[k].hash_value, 8)
               << "\", \"api\": \"" << utils::json_escape(f.resolved_hashes[k].api_name)
               << "\", \"algorithm\": \"" << utils::json_escape(f.resolved_hashes[k].algorithm) << "\"}";
        }
        ss << "]}";
    }
    ss << "\n  ]\n}\n";
    return ss.str();
}

std::string build_anti_tamper_json(const AntiTamperReport& report) {
    std::ostringstream ss;
    ss << "{\n";
    ss << "  \"has_anti_tamper\": " << (report.has_anti_tamper ? "true" : "false") << ",\n";
    ss << "  \"risk_score\": " << report.risk_score << ",\n";
    ss << "  \"findings\": [\n";
    for (size_t i = 0; i < report.findings.size(); ++i) {
        const auto& f = report.findings[i];
        ss << "    {\"severity\": \"" << utils::json_escape(f.severity) << "\", "
           << "\"category\": \"" << utils::json_escape(f.category) << "\", "
           << "\"name\": \"" << utils::json_escape(f.name) << "\", "
           << "\"location\": \"" << utils::json_escape(f.location) << "\", "
           << "\"evidence\": \"" << utils::json_escape(f.evidence) << "\", "
           << "\"description\": \"" << utils::json_escape(f.description) << "\"}"
           << (i + 1 < report.findings.size() ? "," : "") << "\n";
    }
    ss << "  ]\n}\n";
    return ss.str();
}

} // namespace

std::string Reporter::generate_html_report(const ParsedDecompilation& decomp,
                                           const SemanticAnalysisProfile& prof) {
    std::ostringstream ss;
    ss << "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"UTF-8\">\n";
    ss << "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n";
    ss << "<title>DecompiledAnalyser — " << utils::html_escape(prof.target_name) << "</title>\n";
    ss << "<style>\n"
          ":root{--bg:#0f1117;--panel:#161b22;--border:#30363d;--text:#e6edf3;--muted:#8b949e;--accent:#58a6ff;--warn:#d29922;--danger:#f85149;--ok:#3fb950;}\n"
          "*{box-sizing:border-box;} body{margin:0;background:var(--bg);color:var(--text);font-family:'Segoe UI',system-ui,sans-serif;line-height:1.5;}\n"
          ".wrap{max-width:1280px;margin:0 auto;padding:24px;} h1,h2{margin:0 0 12px;} .sub{color:var(--muted);margin-bottom:20px;}\n"
          ".grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px;margin-bottom:20px;}\n"
          ".card{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:14px;}\n"
          ".metric{font-size:24px;font-weight:700;color:var(--accent);} .label{font-size:12px;color:var(--muted);text-transform:uppercase;}\n"
          ".tabs{display:flex;gap:8px;margin-bottom:16px;flex-wrap:wrap;}\n"
          ".tab{background:var(--panel);border:1px solid var(--border);color:var(--text);padding:8px 14px;border-radius:6px;cursor:pointer;}\n"
          ".tab.active{background:var(--accent);color:#000;font-weight:600;border-color:var(--accent);}\n"
          ".pane{display:none;background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:16px;overflow-x:auto;}\n"
          ".pane.active{display:block;}\n"
          "input[type=search]{width:100%;max-width:420px;padding:8px 12px;margin-bottom:12px;background:#0d1117;border:1px solid var(--border);color:var(--text);border-radius:6px;}\n"
          "table{width:100%;border-collapse:collapse;font-size:13px;} th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--border);}\n"
          "th{color:var(--muted);font-weight:600;} code{background:#0d1117;padding:2px 6px;border-radius:4px;font-family:Consolas,monospace;}\n"
          ".sev-HIGH{color:var(--danger);font-weight:700;} .sev-MEDIUM{color:var(--warn);font-weight:700;} .sev-LOW{color:var(--ok);}\n"
          "</style>\n</head>\n<body>\n<div class=\"wrap\">\n";

    ss << "<h1>" << utils::html_escape(prof.target_name) << "</h1>\n";
    ss << "<div class=\"sub\">" << utils::html_escape(prof.domain_label) << " | "
       << utils::html_escape(prof.architecture_hint) << " | "
       << utils::html_escape(prof.compiler_info) << " | Generated " << utils::html_escape(utils::current_timestamp()) << "</div>\n";

    ss << "<div class=\"grid\">\n"
       << "<div class=\"card\"><div class=\"label\">Functions</div><div class=\"metric\">" << decomp.functions.size() << "</div></div>\n"
       << "<div class=\"card\"><div class=\"label\">IOCTLs</div><div class=\"metric\">" << prof.all_ioctls.size() << "</div></div>\n"
       << "<div class=\"card\"><div class=\"label\">Decoded Strings</div><div class=\"metric\">" << decomp.decoded_strings.size() << "</div></div>\n"
       << "<div class=\"card\"><div class=\"label\">Resolved API Hashes</div><div class=\"metric\">" << decomp.all_resolved_hashes.size() << "</div></div>\n"
       << "<div class=\"card\"><div class=\"label\">Anti-Tamper Risk</div><div class=\"metric\">" << decomp.anti_tamper.risk_score << "/100</div></div>\n"
       << "</div>\n";

    ss << "<div class=\"card\" style=\"margin-bottom:16px;\"><strong>Behavioral Overview:</strong> "
       << utils::html_escape(prof.primary_purpose_summary) << "</div>\n";

    ss << "<div class=\"tabs\">\n"
       << "<button class=\"tab active\" onclick=\"showTab(event,'funcs')\">Functions (" << decomp.functions.size() << ")</button>\n"
       << "<button class=\"tab\" onclick=\"showTab(event,'ioctls')\">IOCTLs (" << prof.all_ioctls.size() << ")</button>\n"
       << "<button class=\"tab\" onclick=\"showTab(event,'strings')\">Decoded Strings (" << decomp.decoded_strings.size() << ")</button>\n"
       << "<button class=\"tab\" onclick=\"showTab(event,'tamper')\">Anti-Tamper (" << decomp.anti_tamper.findings.size() << ")</button>\n"
       << "<button class=\"tab\" onclick=\"showTab(event,'hashes')\">API Hashes (" << decomp.all_resolved_hashes.size() << ")</button>\n"
       << "</div>\n";

    // Functions Pane
    ss << "<div id=\"funcs\" class=\"pane active\">\n"
       << "<input type=\"search\" placeholder=\"Filter functions, proposed names, capabilities...\" oninput=\"filterTable('funcTbl', this.value)\">\n"
       << "<table id=\"funcTbl\"><thead><tr><th>Address</th><th>Name</th><th>Proposed Name</th><th>Lines</th><th>Complexity</th><th>Callees</th><th>Capabilities</th></tr></thead><tbody>\n";
    for (const auto& f : decomp.functions) {
        std::string caps;
        for (size_t k = 0; k < f.capabilities.size(); ++k) {
            if (k > 0) caps += ", ";
            caps += f.capabilities[k];
        }
        ss << "<tr><td><code>" << utils::html_escape(f.address_str) << "</code></td>"
           << "<td><code>" << utils::html_escape(f.name) << "</code></td>"
           << "<td><code>" << utils::html_escape(f.proposed_name.empty() ? f.name : f.proposed_name) << "</code></td>"
           << "<td>" << f.line_count << "</td><td>" << f.cyclomatic_complexity << "</td><td>" << f.callees.size() << "</td>"
           << "<td>" << utils::html_escape(caps) << "</td></tr>\n";
    }
    ss << "</tbody></table></div>\n";

    // IOCTLs Pane
    ss << "<div id=\"ioctls\" class=\"pane\">\n<table><thead><tr><th>IOCTL</th><th>Device</th><th>Func</th><th>Method</th><th>Access</th><th>Target</th></tr></thead><tbody>\n";
    for (const auto& io : prof.all_ioctls) {
        ss << "<tr><td><code>" << utils::html_escape(io.hex_code) << "</code></td>"
           << "<td>" << utils::html_escape(io.ctl.device_type_name.empty() ? utils::to_hex(io.ctl.device_type, 4) : io.ctl.device_type_name) << "</td>"
           << "<td><code>" << utils::to_hex(io.ctl.function_code, 3) << "</code></td>"
           << "<td>" << utils::html_escape(io.ctl.method_name) << "</td>"
           << "<td>" << utils::html_escape(io.ctl.access_name) << "</td>"
           << "<td><code>" << utils::html_escape(io.target_function) << "</code></td></tr>\n";
    }
    ss << "</tbody></table></div>\n";

    // Decoded Strings Pane
    ss << "<div id=\"strings\" class=\"pane\">\n"
       << "<input type=\"search\" placeholder=\"Filter decoded strings...\" oninput=\"filterTable('strTbl', this.value)\">\n"
       << "<table id=\"strTbl\"><thead><tr><th>Encoding</th><th>Source</th><th>Decoded Value</th><th>Purpose</th></tr></thead><tbody>\n";
    for (const auto& ds : decomp.decoded_strings) {
        ss << "<tr><td><code>" << utils::html_escape(ds.encoding_type) << "</code></td>"
           << "<td><code>" << utils::html_escape(ds.source) << "</code></td>"
           << "<td><code>" << utils::html_escape(ds.decoded_value) << "</code></td>"
           << "<td>" << utils::html_escape(ds.purpose) << "</td></tr>\n";
    }
    ss << "</tbody></table></div>\n";

    // Anti-Tamper Pane
    ss << "<div id=\"tamper\" class=\"pane\">\n<table><thead><tr><th>Severity</th><th>Category</th><th>Finding</th><th>Location</th><th>Evidence</th></tr></thead><tbody>\n";
    for (const auto& f : decomp.anti_tamper.findings) {
        ss << "<tr><td class=\"sev-" << utils::html_escape(f.severity) << "\">" << utils::html_escape(f.severity) << "</td>"
           << "<td>" << utils::html_escape(f.category) << "</td>"
           << "<td>" << utils::html_escape(f.name) << "</td>"
           << "<td><code>" << utils::html_escape(f.location) << "</code></td>"
           << "<td><code>" << utils::html_escape(f.evidence) << "</code></td></tr>\n";
    }
    ss << "</tbody></table></div>\n";

    // API Hashes Pane
    ss << "<div id=\"hashes\" class=\"pane\">\n<table><thead><tr><th>Function</th><th>Algorithm</th><th>Hash</th><th>Module</th><th>Resolved API</th></tr></thead><tbody>\n";
    for (const auto& rh : decomp.all_resolved_hashes) {
        ss << "<tr><td><code>" << utils::html_escape(rh.function_name) << "</code></td>"
           << "<td><code>" << utils::html_escape(rh.algorithm) << "</code></td>"
           << "<td><code>" << utils::to_hex(rh.hash_value, 8) << "</code></td>"
           << "<td>" << utils::html_escape(rh.module_name) << "</td>"
           << "<td><code>" << utils::html_escape(rh.api_name) << "</code></td></tr>\n";
    }
    ss << "</tbody></table></div>\n";

    ss << "<script>\n"
          "function showTab(e,id){document.querySelectorAll('.tab').forEach(b=>b.classList.remove('active'));"
          "document.querySelectorAll('.pane').forEach(p=>p.classList.remove('active'));"
          "e.target.classList.add('active');document.getElementById(id).classList.add('active');}\n"
          "function filterTable(tblId,q){q=q.toLowerCase();document.querySelectorAll('#'+tblId+' tbody tr').forEach(r=>{"
          "r.style.display=r.textContent.toLowerCase().includes(q)?'':'none';});}\n"
          "</script>\n</div>\n</body>\n</html>\n";
    return ss.str();
}

bool Reporter::generate_all_artifacts(const ParsedDecompilation& decomp,
                                      const std::filesystem::path& output_dir,
                                      const AnalysisConfig* cfg) {
    namespace fs = std::filesystem;
    bool want_md = cfg ? cfg->export_markdown : true;
    bool want_json = cfg ? cfg->export_json : true;
    bool want_html = cfg ? cfg->export_html : true;
    bool full_cg = cfg ? cfg->include_full_callgraph : true;

    fs::create_directories(output_dir);
    fs::path decomp_dir = output_dir / "decompiled";
    fs::path func_dir = decomp_dir / "functions";
    fs::path analysis_dir = output_dir / "analysis";
    fs::create_directories(func_dir);
    fs::create_directories(analysis_dir);

    // Build semantic profile once and reuse across all outputs
    SemanticAnalysisProfile prof = AISummarizer::build_profile(decomp);

    // 1. Decompiled functions & globals.h (written once, no duplicate directories)
    utils::write_file(decomp_dir / "globals.h", build_globals_header(decomp));

    std::unordered_map<std::string, int> filename_counts;
    for (const auto& f : decomp.functions) {
        std::string safe = utils::sanitize_filename(f.name);
        if (safe.empty()) safe = "unnamed_func";
        int& cnt = filename_counts[safe];
        cnt++;
        if (cnt > 1) {
            safe += "_" + utils::sanitize_filename(f.address_str);
        }
        std::ostringstream fss;
        fss << "// Address: " << f.address_str << "\n";
        if (!f.proposed_name.empty() && f.proposed_name != f.name) {
            fss << "// Proposed Name: " << f.proposed_name << "\n";
        }
        fss << "// Cyclomatic Complexity: " << f.cyclomatic_complexity << "\n";
        fss << f.body << "\n";
        utils::write_file(func_dir / (safe + ".c"), fss.str());
    }

    // 2. Markdown artifacts
    if (want_md) {
        utils::write_file(output_dir / "ozet.md", AISummarizer::generate_ozet_markdown(decomp, prof));
        utils::write_file(output_dir / "triage.md", AISummarizer::generate_triage_markdown(decomp, prof));
        utils::write_file(output_dir / "report.md", build_report_markdown(decomp, prof));
    }

    // 3. HTML interactive report
    if (want_html) {
        utils::write_file(output_dir / "report.html", generate_html_report(decomp, prof));
    }

    // 4. JSON structured artifacts
    if (want_json) {
        utils::write_file(output_dir / "summary.json", build_summary_json(decomp, prof));
        utils::write_file(output_dir / "strings.json", build_strings_json(decomp));
        utils::write_file(analysis_dir / "ioctls.json", build_ioctls_json(prof));
        utils::write_file(analysis_dir / "apis.json", build_apis_json(decomp));
        utils::write_file(analysis_dir / "anti_tamper.json", build_anti_tamper_json(decomp.anti_tamper));

        if (full_cg) {
            utils::write_file(analysis_dir / "call_graph.json", CallGraphBuilder::export_to_json(decomp));
        } else {
            // Compact call graph containing only entry points / dispatchers / IOCTL handlers
            ParsedDecompilation trimmed = decomp;
            trimmed.functions.clear();
            for (const auto& f : decomp.functions) {
                if (f.is_entry_point || f.is_dispatcher || !f.ioctls.empty() || f.cyclomatic_complexity >= 10) {
                    trimmed.functions.push_back(f);
                }
            }
            utils::write_file(analysis_dir / "call_graph.json", CallGraphBuilder::export_to_json(trimmed));
        }
    }

    // 5. Multi-Tool Disassembler / Debugger Scripts & YARA
    utils::write_file(analysis_dir / "ida_rename.py", AISummarizer::generate_idapython_script(decomp, prof));
    utils::write_file(analysis_dir / "ghidra_rename.py", AISummarizer::generate_ghidra_script(decomp, prof));
    utils::write_file(analysis_dir / "binja_rename.py", AISummarizer::generate_binja_script(decomp, prof));
    utils::write_file(analysis_dir / "x64dbg_labels.txt", AISummarizer::generate_x64dbg_script(decomp, prof));
    utils::write_file(analysis_dir / "detection.yar", AISummarizer::generate_yara_rule(decomp, prof));

    return true;
}

} // namespace decomp
