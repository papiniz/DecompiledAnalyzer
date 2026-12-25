#include "tui.hpp"
#include "analysis_pipeline.hpp"
#include "config.hpp"
#include "memory_dumper.hpp"
#include "pe_reconstructor.hpp"
#include "process_manager.hpp"
#include "sandbox_manager.hpp"
#include "utils.hpp"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <conio.h>

#include <algorithm>
#include <atomic>
#include <filesystem>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace decomp {

namespace {

enum Color {
    C_DEFAULT = 7,
    C_MUTED = 8,
    C_CYAN = 11,
    C_GREEN = 10,
    C_YELLOW = 14,
    C_RED = 12,
    C_WHITE_BRIGHT = 15,
    C_SELECTED = 0x1F // White on Blue
};

void set_color(WORD c) {
    SetConsoleTextAttribute(GetStdHandle(STD_OUTPUT_HANDLE), c);
}

void clear_screen() {
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    CONSOLE_SCREEN_BUFFER_INFO csbi{};
    if (!GetConsoleScreenBufferInfo(h, &csbi)) return;
    DWORD cells = static_cast<DWORD>(csbi.dwSize.X) * static_cast<DWORD>(csbi.dwSize.Y);
    DWORD written = 0;
    COORD home{0, 0};
    FillConsoleOutputCharacterW(h, L' ', cells, home, &written);
    FillConsoleOutputAttribute(h, csbi.wAttributes, cells, home, &written);
    SetConsoleCursorPosition(h, home);
}

void draw_header(const std::string& title, const std::string& subtitle = "") {
    clear_screen();
    set_color(C_CYAN);
    std::cout << "================================================================================\n";
    set_color(C_WHITE_BRIGHT);
    std::cout << "  DecompiledAnalyser  |  " << title << "\n";
    if (!subtitle.empty()) {
        set_color(C_MUTED);
        std::cout << "  " << subtitle << "\n";
    }
    set_color(C_CYAN);
    std::cout << "================================================================================\n";
    set_color(C_DEFAULT);
}

std::string prompt_line(const std::string& label, const std::string& def = "") {
    set_color(C_YELLOW);
    std::cout << "\n" << label;
    if (!def.empty()) std::cout << " [" << def << "]";
    std::cout << ": ";
    set_color(C_WHITE_BRIGHT);
    std::string line;
    std::getline(std::cin, line);
    set_color(C_DEFAULT);
    line = utils::trim(line);
    // Strip surrounding quotes if dragged-and-dropped into console
    if (line.size() >= 2 && line.front() == '"' && line.back() == '"') {
        line = line.substr(1, line.size() - 2);
    }
    return line.empty() ? def : line;
}

void wait_key(const std::string& msg = "Press any key to return...") {
    set_color(C_MUTED);
    std::cout << "\n" << msg;
    set_color(C_DEFAULT);
    int c = _getch();
    if (c == 0 || c == 224) (void)_getch();
}

void show_help_overlay() {
    draw_header("Keyboard Shortcuts & Reference", "Press any key to continue");
    std::cout << "\n  Navigation\n"
              << "    Up / Down / W / S    Move cursor\n"
              << "    PgUp / PgDn          Jump page\n"
              << "    Enter                Open / Inspect / Run item\n"
              << "    Esc / Q              Go back / Exit\n\n"
              << "  List Views (Processes, Windows, History)\n"
              << "    /                    Filter items by text\n"
              << "    C                    Clear active filter\n"
              << "    F5                   Refresh live OS snapshot / directory\n"
              << "    F1                   Show this help screen\n\n"
              << "  CLI Mode Equivalents\n"
              << "    --input <file.c>     Parse & analyze decompiled C\n"
              << "    --pe-analyze <file>  Static PE inspection (headers, sections, imports, sig)\n"
              << "    --analyze-exe <exe>  Isolated run + delay + dump + PE rebuild\n"
              << "    --dump-pid <pid>     Live process dump + delta monitor + PE rebuild\n"
              << "    --reconstruct-pid N  Scylla-style IAT/PE rebuild from running PID\n";
    wait_key();
}

void view_text_pager(const std::string& title, const std::string& content) {
    std::vector<std::string> lines;
    std::istringstream iss(content);
    std::string ln;
    while (std::getline(iss, ln)) {
        if (!ln.empty() && ln.back() == '\r') ln.pop_back();
        lines.push_back(ln);
    }
    if (lines.empty()) lines.push_back("(empty)");

    size_t offset = 0;
    const size_t page_rows = 24;
    while (true) {
        draw_header(title, "Lines " + std::to_string(offset + 1) + "-" +
                           std::to_string(std::min(offset + page_rows, lines.size())) +
                           " / " + std::to_string(lines.size()) + "  [Up/Down/PgUp/PgDn | Esc Back]");
        size_t end = std::min(offset + page_rows, lines.size());
        for (size_t i = offset; i < end; ++i) {
            std::string s = lines[i];
            if (s.size() > 110) s = s.substr(0, 107) + "...";
            std::cout << "  " << s << "\n";
        }
        int c = _getch();
        if (c == 0 || c == 224) {
            int ext = _getch();
            if (ext == 72 && offset > 0) offset--;
            else if (ext == 80 && offset + page_rows < lines.size()) offset++;
            else if (ext == 73) offset = (offset > page_rows) ? (offset - page_rows) : 0;
            else if (ext == 81 && offset + page_rows < lines.size()) {
                offset = std::min(offset + page_rows, lines.size() - 1);
            } else if (ext == 59) show_help_overlay();
        } else if (c == 27 || c == 'q' || c == 'Q') {
            break;
        }
    }
}

struct TuiContext {
    AnalysisConfig& cfg;
    std::string config_path;
    bool has_last_decomp = false;
    ParsedDecompilation last_decomp;
    std::string last_output_dir = "./output";
};

void show_callgraph_and_ioctl_explorer(TuiContext& ctx) {
    if (!ctx.has_last_decomp) {
        draw_header("Call Graph & IOCTL Explorer", "No parsed decompilation loaded yet");
        std::string p = prompt_line("Enter path to decompiled .c file to inspect (or empty to cancel)");
        if (p.empty()) return;
        std::filesystem::path out_dir;
        std::string err;
        std::cout << "\nAnalyzing...\n";
        if (!AnalysisPipeline::run_static_decompilation_analysis(p, ctx.last_output_dir, ctx.cfg,
                                                                 ctx.last_decomp, out_dir, err)) {
            set_color(C_RED);
            std::cout << "Error: " << err << "\n";
            set_color(C_DEFAULT);
            wait_key();
            return;
        }
        ctx.has_last_decomp = true;
    }

    int tab = 0; // 0=Functions, 1=IOCTLs, 2=Decoded Strings, 3=API Hashes, 4=Anti-Tamper
    size_t cursor = 0;
    size_t scroll = 0;
    const size_t rows = 18;

    while (true) {
        const char* tab_names[] = {"Functions & Callers", "IOCTL Table", "Decoded Strings", "API Hashes", "Anti-Tamper"};
        draw_header("Explorer: " + ctx.last_decomp.target_name,
                    std::string("View: ") + tab_names[tab] + "  [1-5 Switch Tab | Enter Inspect | F1 Help | Esc Back]");

        std::cout << "  ";
        for (int i = 0; i < 5; ++i) {
            if (i == tab) set_color(C_SELECTED);
            else set_color(C_MUTED);
            std::cout << " [" << (i + 1) << " " << tab_names[i] << "] ";
        }
        set_color(C_DEFAULT);
        std::cout << "\n\n";

        size_t total = 0;
        if (tab == 0) total = ctx.last_decomp.functions.size();
        else if (tab == 1) {
            for (const auto& f : ctx.last_decomp.functions) total += f.ioctls.size();
        } else if (tab == 2) total = ctx.last_decomp.decoded_strings.size();
        else if (tab == 3) total = ctx.last_decomp.all_resolved_hashes.size();
        else total = ctx.last_decomp.anti_tamper.findings.size();

        if (total == 0) {
            cursor = 0;
            scroll = 0;
            set_color(C_MUTED);
            std::cout << "  No entries in this category.\n";
            set_color(C_DEFAULT);
        } else {
            if (cursor >= total) cursor = total - 1;
            if (cursor < scroll) scroll = cursor;
            if (cursor >= scroll + rows) scroll = cursor - rows + 1;

            if (tab == 0) {
                for (size_t i = scroll; i < std::min(total, scroll + rows); ++i) {
                    const auto& f = ctx.last_decomp.functions[i];
                    if (i == cursor) set_color(C_SELECTED);
                    std::cout << "  " << f.address_str << "  " << f.name;
                    if (!f.proposed_name.empty() && f.proposed_name != f.name) std::cout << " -> " << f.proposed_name;
                    std::cout << "  (C:" << f.callees.size() << " / R:" << f.callers.size()
                              << " / CC:" << f.cyclomatic_complexity << ")\n";
                    if (i == cursor) set_color(C_DEFAULT);
                }
            } else if (tab == 1) {
                std::vector<const IoctlDispatchInfo*> flat;
                for (const auto& f : ctx.last_decomp.functions) {
                    for (const auto& io : f.ioctls) flat.push_back(&io);
                }
                for (size_t i = scroll; i < std::min(flat.size(), scroll + rows); ++i) {
                    const auto* io = flat[i];
                    if (i == cursor) set_color(C_SELECTED);
                    std::cout << "  " << io->hex_code << "  Dev=" << io->ctl.device_type_name
                              << "  Func=" << utils::to_hex(io->ctl.function_code, 3)
                              << "  " << io->ctl.method_name << "  -> " << io->target_function << "\n";
                    if (i == cursor) set_color(C_DEFAULT);
                }
            } else if (tab == 2) {
                for (size_t i = scroll; i < std::min(total, scroll + rows); ++i) {
                    const auto& ds = ctx.last_decomp.decoded_strings[i];
                    if (i == cursor) set_color(C_SELECTED);
                    std::cout << "  [" << ds.encoding_type << "] " << ds.source << " -> " << ds.decoded_value << "\n";
                    if (i == cursor) set_color(C_DEFAULT);
                }
            } else if (tab == 3) {
                for (size_t i = scroll; i < std::min(total, scroll + rows); ++i) {
                    const auto& rh = ctx.last_decomp.all_resolved_hashes[i];
                    if (i == cursor) set_color(C_SELECTED);
                    std::cout << "  " << rh.function_name << "  " << rh.algorithm << "  "
                              << utils::to_hex(rh.hash_value, 8) << " -> " << rh.module_name << "!" << rh.api_name << "\n";
                    if (i == cursor) set_color(C_DEFAULT);
                }
            } else {
                for (size_t i = scroll; i < std::min(total, scroll + rows); ++i) {
                    const auto& af = ctx.last_decomp.anti_tamper.findings[i];
                    if (i == cursor) set_color(C_SELECTED);
                    std::cout << "  [" << af.severity << "] " << af.category << " | " << af.name
                              << " @ " << af.location << "\n";
                    if (i == cursor) set_color(C_DEFAULT);
                }
            }
        }

        int c = _getch();
        if (c == 0 || c == 224) {
            int ext = _getch();
            if (ext == 72 && cursor > 0) cursor--;
            else if (ext == 80 && total > 0 && cursor + 1 < total) cursor++;
            else if (ext == 73) cursor = (cursor > rows) ? (cursor - rows) : 0;
            else if (ext == 81 && total > 0) cursor = std::min(total - 1, cursor + rows);
            else if (ext == 59) show_help_overlay();
        } else if (c >= '1' && c <= '5') {
            tab = c - '1';
            cursor = 0;
            scroll = 0;
        } else if (c == 13 && tab == 0 && total > 0) {
            const auto& f = ctx.last_decomp.functions[cursor];
            std::ostringstream detail;
            detail << "Function: " << f.name << " (" << f.address_str << ")\n"
                   << "Proposed: " << f.proposed_name << "\n"
                   << "Complexity: " << f.cyclomatic_complexity << " | Lines: " << f.line_count << "\n"
                   << "Callers (" << f.callers.size() << "): ";
            for (const auto& ca : f.callers) detail << ca << " ";
            detail << "\nCallees (" << f.callees.size() << "): ";
            for (const auto& ce : f.callees) detail << ce << " ";
            detail << "\n\n--- Source ---\n" << f.body;
            view_text_pager("Function Detail: " + f.name, detail.str());
        } else if (c == 27 || c == 'q' || c == 'Q') {
            break;
        }
    }
}

void run_acquire_with_progress(uint32_t pid, const std::string& name, const AcquisitionOptions& base_opts) {
    AcquisitionOptions opts = base_opts;
    opts.target_pid = pid;
    opts.target_name = name;

    draw_header("Live Acquisition & PE Reconstruction", "PID " + std::to_string(pid) + " (" + name + ") | Press ESC to cancel");
    std::vector<std::string> recent_events;
    auto cancel_fn = []() -> bool {
        if (_kbhit()) {
            int k = _getch();
            if (k == 27) return true;
        }
        return false;
    };

    auto res = MemoryDumper::acquire_delayed(opts, [&](uint32_t elapsed, uint32_t total, const std::string& msg) {
        set_color(C_CYAN);
        std::cout << "\r  [T+" << elapsed << "s / " << total << "s] ";
        set_color(C_DEFAULT);
        std::cout << msg << "                    \n";
    }, cancel_fn);

    std::cout << "\n";
    if (res.success) {
        set_color(C_GREEN);
        std::cout << "  Acquisition Complete (" << res.acquisition_type << ")\n";
        set_color(C_DEFAULT);
        std::cout << "  Dump:          " << res.dump_file_path << "\n";
        std::cout << "  SHA-256:       " << res.validation.sha256_hash << "\n";
        std::cout << "  Runtime Events:" << res.runtime_events.size() << "\n";
        std::cout << "  Anti-Tamper:   " << res.anti_tamper.risk_score << "/100 (" << res.anti_tamper.findings.size() << " findings)\n";
        if (!res.reconstructed_exe_path.empty()) {
            std::cout << "  Rebuilt PE:    " << res.reconstructed_exe_path << " (" << res.reconstruction.validation_summary << ")\n";
        }
    } else {
        set_color(C_RED);
        std::cout << "  Acquisition Failed: " << res.error_message << "\n";
        set_color(C_DEFAULT);
    }
    wait_key();
}

void inspect_pid_ui(uint32_t pid, const std::string& name, const TuiContext& ctx) {
    std::vector<ModuleInfo> mods;
    std::vector<MemoryRegionItem> regs;
    std::vector<ThreadInfoItem> thrs;
    std::string err;

    if (!ProcessManager::inspect_process(pid, mods, regs, thrs, err)) {
        draw_header("Process Inspection Failed", name);
        set_color(C_RED);
        std::cout << "\n  " << err << "\n";
        set_color(C_DEFAULT);
        wait_key();
        return;
    }

    size_t unbacked_exec = 0, guarded = 0, private_pe = 0;
    for (const auto& r : regs) {
        if (r.is_executable && r.mapped_module.empty()) unbacked_exec++;
        if (r.has_guard) guarded++;
        if (r.has_pe_header && r.type == "PRIVATE") private_pe++;
    }

    while (true) {
        draw_header("Live Process Inspector: " + name + " (PID " + std::to_string(pid) + ")",
                    "[D] Delayed Acquire+Rebuild  [R] Immediate PE Rebuild  [M] Modules  [V] Virtual Memory  [T] Threads  [Esc] Back");
        std::cout << "\n  Loaded Modules:        " << mods.size()
                  << "\n  Threads:               " << thrs.size()
                  << "\n  Committed Regions:     " << regs.size()
                  << "\n  Unbacked Exec Regions: " << unbacked_exec
                  << "\n  PAGE_GUARD Regions:    " << guarded
                  << "\n  Private MZ/PE Headers: " << private_pe << "\n\n";

        std::cout << "  Top Modules:\n";
        for (size_t i = 0; i < std::min<size_t>(mods.size(), 10); ++i) {
            std::cout << "    " << utils::to_hex(mods[i].base_address, 16) << "  "
                      << std::setw(10) << ProcessManager::format_bytes(mods[i].size) << "  "
                      << mods[i].name << "\n";
        }

        int c = _getch();
        if (c == 0 || c == 224) {
            int ext = _getch();
            if (ext == 59) show_help_overlay();
            else if (ext == 63) {
                ProcessManager::inspect_process(pid, mods, regs, thrs, err);
            }
        } else if (c == 27 || c == 'q' || c == 'Q') {
            break;
        } else if (c == 'm' || c == 'M') {
            std::ostringstream ss;
            for (const auto& m : mods) {
                ss << utils::to_hex(m.base_address, 16) << "  " << ProcessManager::format_bytes(m.size)
                   << "  " << m.name << " (" << m.path << ")\n";
            }
            view_text_pager("Loaded Modules (" + std::to_string(mods.size()) + ")", ss.str());
        } else if (c == 'v' || c == 'V') {
            std::ostringstream ss;
            for (const auto& r : regs) {
                ss << utils::to_hex(r.base_address, 16) << "  " << ProcessManager::format_bytes(r.size)
                   << "  " << r.type << "  " << r.protection
                   << (r.has_pe_header ? " [PE_HDR]" : "")
                   << "  " << r.mapped_module << "\n";
            }
            view_text_pager("Virtual Memory Map (" + std::to_string(regs.size()) + ")", ss.str());
        } else if (c == 't' || c == 'T') {
            std::ostringstream ss;
            for (const auto& t : thrs) {
                ss << "TID " << t.tid << "  Priority=" << t.base_priority
                   << "  Start=" << utils::to_hex(t.start_address, 16) << "\n";
            }
            view_text_pager("Threads (" + std::to_string(thrs.size()) + ")", ss.str());
        } else if (c == 'd' || c == 'D') {
            AcquisitionOptions opts;
            opts.delay_seconds = ctx.cfg.default_delay_seconds;
            opts.output_dir = ctx.last_output_dir;
            run_acquire_with_progress(pid, name, opts);
        } else if (c == 'r' || c == 'R') {
            if (mods.empty()) continue;
            HANDLE hProc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
            if (!hProc) {
                set_color(C_RED);
                std::cout << "\n  OpenProcess failed.\n";
                set_color(C_DEFAULT);
                wait_key();
                continue;
            }
            std::filesystem::path out_dir = std::filesystem::path(ctx.last_output_dir) / utils::sanitize_filename(name) / "runtime";
            std::filesystem::path out_pe = out_dir / (utils::sanitize_filename(name) + "_reconstructed.exe");
            auto rec = PEReconstructor::reconstruct_from_process(hProc, pid, mods.front().base_address, out_pe);
            PEReconstructor::export_reconstruction_report_json(rec, out_dir / "reconstruction_report.json");
            CloseHandle(hProc);

            std::cout << "\n  PE Reconstruction: " << (rec.success ? "SUCCESS" : "FAILED")
                      << "\n  Method: " << rec.iat_scan_method
                      << "\n  Resolved APIs: " << rec.resolved_imports_count
                      << "\n  Validation: " << rec.validation_summary << "\n  Path: " << out_pe.string() << "\n";
            wait_key();
        }
    }
}

void show_process_explorer(const TuiContext& ctx) {
    auto all_procs = ProcessManager::enumerate_processes();
    std::string filter;
    size_t cursor = 0, scroll = 0;
    const size_t rows = 18;

    while (true) {
        std::vector<const ProcessEntry*> filtered;
        std::string f_low = utils::to_lower(filter);
        for (const auto& p : all_procs) {
            if (f_low.empty() || utils::to_lower(p.name).find(f_low) != std::string::npos ||
                std::to_string(p.pid).find(f_low) != std::string::npos) {
                filtered.push_back(&p);
            }
        }

        draw_header("Process Explorer (Cached: " + std::to_string(all_procs.size()) + ")",
                    "Filter: '" + filter + "'  [F5 Refresh | / Filter | C Clear | Enter Inspect | Esc Back]");

        if (filtered.empty()) {
            std::cout << "\n  No matching processes.\n";
        } else {
            if (cursor >= filtered.size()) cursor = filtered.size() - 1;
            if (cursor < scroll) scroll = cursor;
            if (cursor >= scroll + rows) scroll = cursor - rows + 1;

            std::cout << "  PID      Arch          WorkingSet   Name\n";
            for (size_t i = scroll; i < std::min(filtered.size(), scroll + rows); ++i) {
                const auto* p = filtered[i];
                if (i == cursor) set_color(C_SELECTED);
                std::ostringstream line;
                line << "  " << std::left << std::setw(8) << p->pid << " "
                     << std::setw(13) << p->architecture << " "
                     << std::setw(12) << ProcessManager::format_bytes(p->memory_bytes) << " "
                     << p->name;
                if (!p->is_accessible) line << " [Protected]";
                std::cout << line.str() << "\n";
                if (i == cursor) set_color(C_DEFAULT);
            }
        }

        int c = _getch();
        if (c == 0 || c == 224) {
            int ext = _getch();
            if (ext == 72 && cursor > 0) cursor--;
            else if (ext == 80 && !filtered.empty() && cursor + 1 < filtered.size()) cursor++;
            else if (ext == 73) cursor = (cursor > rows) ? (cursor - rows) : 0;
            else if (ext == 81 && !filtered.empty()) cursor = std::min(filtered.size() - 1, cursor + rows);
            else if (ext == 63) { // F5 Refresh
                all_procs = ProcessManager::enumerate_processes();
                cursor = 0;
                scroll = 0;
            } else if (ext == 59) show_help_overlay();
        } else if (c == '/') {
            filter = prompt_line("Filter process name or PID");
            cursor = 0;
            scroll = 0;
        } else if (c == 'c' || c == 'C') {
            filter.clear();
            cursor = 0;
            scroll = 0;
        } else if (c == 13 && !filtered.empty()) {
            inspect_pid_ui(filtered[cursor]->pid, filtered[cursor]->name, ctx);
        } else if (c == 27 || c == 'q' || c == 'Q') {
            break;
        }
    }
}

void show_window_explorer(const TuiContext& ctx) {
    auto all_wins = ProcessManager::enumerate_windows();
    std::string filter;
    size_t cursor = 0, scroll = 0;
    const size_t rows = 18;

    while (true) {
        std::vector<const WindowEntry*> filtered;
        std::string f_low = utils::to_lower(filter);
        for (const auto& w : all_wins) {
            if (f_low.empty() || utils::to_lower(w.title).find(f_low) != std::string::npos ||
                utils::to_lower(w.process_name).find(f_low) != std::string::npos) {
                filtered.push_back(&w);
            }
        }

        draw_header("Window Explorer (" + std::to_string(all_wins.size()) + " visible)",
                    "Filter: '" + filter + "'  [F5 Refresh | / Filter | C Clear | Enter Inspect Owner PID | Esc Back]");

        if (filtered.empty()) {
            std::cout << "\n  No matching windows.\n";
        } else {
            if (cursor >= filtered.size()) cursor = filtered.size() - 1;
            if (cursor < scroll) scroll = cursor;
            if (cursor >= scroll + rows) scroll = cursor - rows + 1;

            for (size_t i = scroll; i < std::min(filtered.size(), scroll + rows); ++i) {
                const auto* w = filtered[i];
                if (i == cursor) set_color(C_SELECTED);
                std::string t = w->title;
                if (t.size() > 54) t = t.substr(0, 51) + "...";
                std::cout << "  PID " << std::left << std::setw(7) << w->pid << " [" << std::setw(18) << w->process_name << "] " << t << "\n";
                if (i == cursor) set_color(C_DEFAULT);
            }
        }

        int c = _getch();
        if (c == 0 || c == 224) {
            int ext = _getch();
            if (ext == 72 && cursor > 0) cursor--;
            else if (ext == 80 && !filtered.empty() && cursor + 1 < filtered.size()) cursor++;
            else if (ext == 63) {
                all_wins = ProcessManager::enumerate_windows();
                cursor = 0;
                scroll = 0;
            } else if (ext == 59) show_help_overlay();
        } else if (c == '/') {
            filter = prompt_line("Filter window title or process");
            cursor = 0;
            scroll = 0;
        } else if (c == 'c' || c == 'C') {
            filter.clear();
            cursor = 0;
            scroll = 0;
        } else if (c == 13 && !filtered.empty()) {
            inspect_pid_ui(filtered[cursor]->pid, filtered[cursor]->process_name, ctx);
        } else if (c == 27 || c == 'q' || c == 'Q') {
            break;
        }
    }
}

void show_dump_history(const TuiContext& ctx) {
    auto items = AnalysisPipeline::list_session_history(ctx.last_output_dir);
    size_t cursor = 0, scroll = 0;
    const size_t rows = 16;

    while (true) {
        draw_header("Session History & Artifact Viewer (" + ctx.last_output_dir + ")",
                    "[F5 Refresh | Enter Inspect | Esc Back]");

        if (items.empty()) {
            std::cout << "\n  No previous analysis folders found in " << ctx.last_output_dir << ".\n";
        } else {
            if (cursor >= items.size()) cursor = items.size() - 1;
            if (cursor < scroll) scroll = cursor;
            if (cursor >= scroll + rows) scroll = cursor - rows + 1;

            for (size_t i = scroll; i < std::min(items.size(), scroll + rows); ++i) {
                const auto& it = items[i];
                if (i == cursor) set_color(C_SELECTED);
                std::string tags;
                if (it.has_ozet) tags += "[OZET]";
                if (it.has_static) tags += "[PE]";
                if (it.has_dump) tags += "[DMP " + ProcessManager::format_bytes(it.dump_size_bytes) + "]";
                if (it.has_reconstructed_pe) tags += "[REBUILT]";
                if (it.has_anti_tamper) tags += "[AT]";
                std::cout << "  " << std::left << std::setw(28) << it.target_name << " "
                          << std::setw(17) << it.timestamp << " " << tags << "\n";
                if (i == cursor) set_color(C_DEFAULT);
            }
        }

        int c = _getch();
        if (c == 0 || c == 224) {
            int ext = _getch();
            if (ext == 72 && cursor > 0) cursor--;
            else if (ext == 80 && !items.empty() && cursor + 1 < items.size()) cursor++;
            else if (ext == 63) {
                items = AnalysisPipeline::list_session_history(ctx.last_output_dir);
                cursor = 0;
                scroll = 0;
            } else if (ext == 59) show_help_overlay();
        } else if (c == 13 && !items.empty()) {
            const auto& sel = items[cursor];
            namespace fs = std::filesystem;
            fs::path ozet_p = fs::path(sel.dir_path) / "ozet.md";
            fs::path triage_p = fs::path(sel.dir_path) / "triage.md";
            fs::path map_p = fs::path(sel.dir_path) / "runtime" / "memory.map";
            fs::path pe_p = fs::path(sel.dir_path) / "static" / "pe_analysis.json";

            std::string body;
            if (fs::exists(ozet_p)) utils::read_file(ozet_p, body);
            else if (fs::exists(pe_p)) utils::read_file(pe_p, body);
            else if (fs::exists(map_p)) utils::read_file(map_p, body);
            else if (fs::exists(triage_p)) utils::read_file(triage_p, body);
            else body = "Directory: " + sel.dir_path + "\nInspect files directly on disk.";

            view_text_pager("Session: " + sel.target_name, body);
        } else if (c == 27 || c == 'q' || c == 'Q') {
            break;
        }
    }
}

void show_settings_ui(TuiContext& ctx) {
    while (true) {
        draw_header("Engine Settings (" + ctx.config_path + ")", "[1-7 Toggle/Edit | S Save to Disk | Esc Back]");
        std::cout << "\n"
                  << "  [1] Parallel Workers (0=Auto):  " << ctx.cfg.workers << "\n"
                  << "  [2] Default Acquisition Delay:  " << ctx.cfg.default_delay_seconds << " s\n"
                  << "  [3] Strip IDA/Ghidra Comments:  " << (ctx.cfg.strip_comments ? "ON" : "OFF") << "\n"
                  << "  [4] Export Markdown:            " << (ctx.cfg.export_markdown ? "ON" : "OFF") << "\n"
                  << "  [5] Export HTML Report:         " << (ctx.cfg.export_html ? "ON" : "OFF") << "\n"
                  << "  [6] Full Call Graph JSON:       " << (ctx.cfg.include_full_callgraph ? "ON" : "OFF") << "\n"
                  << "  [7] Headless Decompiler Path:   " << (ctx.cfg.decompiler_path.empty() ? "(not set)" : ctx.cfg.decompiler_path) << "\n"
                  << "  [S] Save config.yaml\n";

        int c = _getch();
        if (c == 0 || c == 224) {
            int ext = _getch();
            if (ext == 59) show_help_overlay();
        } else if (c == '1') {
            std::string v = prompt_line("Workers (0 for auto)", std::to_string(ctx.cfg.workers));
            try { ctx.cfg.workers = std::stoul(v); } catch (...) {}
        } else if (c == '2') {
            std::string v = prompt_line("Default Delay (seconds)", std::to_string(ctx.cfg.default_delay_seconds));
            try { ctx.cfg.default_delay_seconds = static_cast<uint32_t>(std::stoul(v)); } catch (...) {}
        } else if (c == '3') ctx.cfg.strip_comments = !ctx.cfg.strip_comments;
        else if (c == '4') ctx.cfg.export_markdown = !ctx.cfg.export_markdown;
        else if (c == '5') ctx.cfg.export_html = !ctx.cfg.export_html;
        else if (c == '6') ctx.cfg.include_full_callgraph = !ctx.cfg.include_full_callgraph;
        else if (c == '7') {
            ctx.cfg.decompiler_path = prompt_line("Path to analyzeHeadless.bat or idat64.exe", ctx.cfg.decompiler_path);
        } else if (c == 's' || c == 'S') {
            if (ConfigManager::save_config(ctx.config_path, ctx.cfg)) {
                set_color(C_GREEN);
                std::cout << "\n  Saved to " << ctx.config_path << "\n";
            } else {
                set_color(C_RED);
                std::cout << "\n  Failed to save " << ctx.config_path << "\n";
            }
            set_color(C_DEFAULT);
            wait_key();
        } else if (c == 27 || c == 'q' || c == 'Q') {
            break;
        }
    }
}

} // namespace

void ConsoleInterface::init_console_utf8() {
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);
}

int ConsoleInterface::run_interactive_tui(AnalysisConfig& cfg, const std::string& config_path) {
    init_console_utf8();
    TuiContext ctx{cfg, config_path, false, {}, "./output"};

    const std::vector<std::string> menu_items = {
        "Analyze Decompiled C/C++ Source (.c / .cpp)",
        "Analyze Static PE Binary (.exe / .dll / .sys)",
        "Process Explorer & Live Acquisition",
        "Window Explorer (Inspect GUI Targets)",
        "Isolated Session (Launch + Delay + Dump + PE Rebuild)",
        "Call Graph & IOCTL Explorer",
        "Session History & Artifact Viewer (./output)",
        "Settings & Configuration (F1 Help)"
    };

    size_t cursor = 0;
    while (true) {
        draw_header("Interactive Reverse Engineering Suite",
                    "Use Up/Down + Enter or [1-8]  |  F1 Help  |  Esc Exit");
        std::cout << "\n";
        for (size_t i = 0; i < menu_items.size(); ++i) {
            if (i == cursor) {
                set_color(C_SELECTED);
                std::cout << "  > [" << (i + 1) << "] " << menu_items[i] << "  \n";
                set_color(C_DEFAULT);
            } else {
                std::cout << "    [" << (i + 1) << "] " << menu_items[i] << "\n";
            }
        }
        set_color(C_MUTED);
        std::cout << "\n  Output Root: " << ctx.last_output_dir
                  << " | Workers: " << (ctx.cfg.workers ? std::to_string(ctx.cfg.workers) : "Auto")
                  << " | Default Delay: " << ctx.cfg.default_delay_seconds << "s\n";
        set_color(C_DEFAULT);

        int c = _getch();
        int choice = -1;
        if (c == 0 || c == 224) {
            int ext = _getch();
            if (ext == 72) cursor = (cursor == 0) ? menu_items.size() - 1 : cursor - 1;
            else if (ext == 80) cursor = (cursor + 1) % menu_items.size();
            else if (ext == 59) show_help_overlay();
            continue;
        } else if (c == 13) {
            choice = static_cast<int>(cursor);
        } else if (c >= '1' && c <= '8') {
            choice = c - '1';
            cursor = static_cast<size_t>(choice);
        } else if (c == 27 || c == 'q' || c == 'Q') {
            break;
        } else {
            continue;
        }

        if (choice == 0) {
            draw_header("Static Decompilation Analysis", "Parse IDA / Ghidra / Binary Ninja C output");
            std::string p = prompt_line("Path to decompiled .c file");
            if (p.empty()) continue;
            std::filesystem::path target_dir;
            std::string err;
            ParsedDecompilation decomp;
            bool ok = AnalysisPipeline::run_static_decompilation_analysis(
                p, ctx.last_output_dir, ctx.cfg, decomp, target_dir, err,
                [](const std::string& st) { std::cout << "  [*] " << st << "\n"; });
            if (ok) {
                ctx.last_decomp = std::move(decomp);
                ctx.has_last_decomp = true;
                set_color(C_GREEN);
                std::cout << "\n  Success -> " << target_dir.string() << "\n";
                set_color(C_DEFAULT);
                std::cout << "  Functions:       " << ctx.last_decomp.functions.size() << "\n"
                          << "  Decoded Strings: " << ctx.last_decomp.decoded_strings.size() << "\n"
                          << "  Resolved Hashes: " << ctx.last_decomp.all_resolved_hashes.size() << "\n"
                          << "  Anti-Tamper:     " << ctx.last_decomp.anti_tamper.risk_score << "/100\n";
                std::string next = prompt_line("Press 'G' for Call Graph Explorer or Enter to return");
                if (next == "g" || next == "G") {
                    show_callgraph_and_ioctl_explorer(ctx);
                }
            } else {
                set_color(C_RED);
                std::cout << "\n  Error: " << err << "\n";
                set_color(C_DEFAULT);
                wait_key();
            }
        } else if (choice == 1) {
            draw_header("Static PE Analysis", "Headers, Sections, Entropy, Imphash, Authenticode, Packers");
            std::string p = prompt_line("Path to .exe / .dll / .sys file");
            if (p.empty()) continue;
            PEAnalysisResult pe;
            std::filesystem::path sdir;
            std::string err;
            if (AnalysisPipeline::run_pe_static_analysis(p, ctx.last_output_dir, pe, sdir, err)) {
                set_color(C_GREEN);
                std::cout << "\n  Valid PE Analyzed -> " << sdir.string() << "\n";
                set_color(C_DEFAULT);
                std::cout << "  Arch / Subsys:  " << pe.architecture << " | " << pe.subsystem << "\n"
                          << "  SHA-256:        " << pe.sha256_hash << "\n"
                          << "  Imphash:        " << (pe.imphash.empty() ? "-" : pe.imphash) << "\n"
                          << "  Mitigations:    ASLR=" << pe.has_aslr << " DEP=" << pe.has_dep
                          << " CFG=" << pe.has_cfg << " SEH=" << pe.has_seh << "\n"
                          << "  Signature:      " << pe.signature_status
                          << (pe.signature_signer.empty() ? "" : (" (" + pe.signature_signer + ")")) << "\n"
                          << "  PDB:            " << (pe.pdb_path.empty() ? "-" : pe.pdb_path) << "\n"
                          << "  Sections / Imp: " << pe.sections.size() << " sections, "
                          << pe.imports.size() << " DLLs, " << pe.exports.size() << " exports\n"
                          << "  Anti-Tamper:    " << pe.anti_tamper.risk_score << "/100 ("
                          << pe.anti_tamper.findings.size() << " findings)\n";
            } else {
                set_color(C_RED);
                std::cout << "\n  Error: " << err << "\n";
                set_color(C_DEFAULT);
            }
            wait_key();
        } else if (choice == 2) {
            show_process_explorer(ctx);
        } else if (choice == 3) {
            show_window_explorer(ctx);
        } else if (choice == 4) {
            draw_header("Isolated Dynamic Session", "JobObject + UIRestrictions -> Delay -> Dump + PE Rebuild");
            std::string p = prompt_line("Target .exe path");
            if (p.empty()) continue;
            std::string d_str = prompt_line("Delay seconds", std::to_string(ctx.cfg.default_delay_seconds));
            uint32_t delay = ctx.cfg.default_delay_seconds;
            try { delay = static_cast<uint32_t>(std::stoul(d_str)); } catch (...) {}
            std::string rec_s = prompt_line("Reconstruct PE from memory? (y/n)", "y");
            bool do_rec = (rec_s.empty() || rec_s[0] == 'y' || rec_s[0] == 'Y');

            AcquisitionResult acq;
            PEAnalysisResult pe;
            std::string d_note;
            auto cancel_fn = []() -> bool { return _kbhit() && _getch() == 27; };
            bool ok = AnalysisPipeline::run_sandbox_acquisition(
                p, ctx.last_output_dir, delay, do_rec, ctx.cfg, acq, pe, d_note,
                [](uint32_t el, uint32_t tot, const std::string& msg) {
                    std::cout << "  [T+" << el << "/" << tot << "s] " << msg << "\n";
                }, cancel_fn);

            std::cout << "\n";
            if (ok) {
                set_color(C_GREEN);
                std::cout << "  Session Completed Successfully\n";
                set_color(C_DEFAULT);
                std::cout << "  Dump:          " << acq.dump_file_path << "\n"
                          << "  Rebuilt PE:    " << (acq.reconstructed_exe_path.empty() ? "-" : acq.reconstructed_exe_path) << "\n"
                          << "  Anti-Tamper:   " << acq.anti_tamper.risk_score << "/100\n"
                          << "  Decompiler:    " << d_note << "\n";
            } else {
                set_color(C_RED);
                std::cout << "  Session Failed: " << acq.error_message << "\n";
                set_color(C_DEFAULT);
            }
            wait_key();
        } else if (choice == 5) {
            show_callgraph_and_ioctl_explorer(ctx);
        } else if (choice == 6) {
            show_dump_history(ctx);
        } else if (choice == 7) {
            show_settings_ui(ctx);
        }
    }

    clear_screen();
    return 0;
}

} // namespace decomp
