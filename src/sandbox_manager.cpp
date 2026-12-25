#include "sandbox_manager.hpp"
#include "anti_tamper_analyzer.hpp"
#include "memory_dumper.hpp"
#include "pe_analyzer.hpp"
#include "utils.hpp"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <chrono>
#include <sstream>

namespace decomp {

namespace {

struct SessionCleanupGuard {
    SandboxSession& session;
    ~SessionCleanupGuard() {
        SandboxManager::cleanup_session(session);
    }
};

std::string build_merged_at_json(const AntiTamperReport& report) {
    std::ostringstream ss;
    ss << "{\n  \"has_anti_tamper\": " << (report.has_anti_tamper ? "true" : "false")
       << ",\n  \"risk_score\": " << report.risk_score << ",\n  \"findings\": [\n";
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

void SandboxManager::cleanup_session(SandboxSession& session) {
    if (session.hJob) {
        TerminateJobObject(static_cast<HANDLE>(session.hJob), 1);
        CloseHandle(static_cast<HANDLE>(session.hJob));
        session.hJob = nullptr;
    }
    if (session.hProcess) {
        TerminateProcess(static_cast<HANDLE>(session.hProcess), 1);
        CloseHandle(static_cast<HANDLE>(session.hProcess));
        session.hProcess = nullptr;
    }
    session.is_running = false;
    if (!session.workspace_dir.empty()) {
        std::error_code ec;
        std::filesystem::remove_all(session.workspace_dir, ec);
    }
}

bool SandboxManager::generate_wsb_file(
    const std::filesystem::path& target_exe_path,
    const std::filesystem::path& wsb_out_path,
    const std::filesystem::path& host_shared_dir
) {
    namespace fs = std::filesystem;
    std::error_code ec;
    fs::path abs_target = fs::weakly_canonical(target_exe_path, ec);
    if (ec) abs_target = fs::absolute(target_exe_path, ec);
    fs::path target_dir = abs_target.parent_path();
    fs::path abs_out = fs::weakly_canonical(host_shared_dir, ec);
    if (ec) abs_out = fs::absolute(host_shared_dir, ec);
    fs::create_directories(abs_out, ec);

    std::string target_name = abs_target.filename().string();

    std::ostringstream xml;
    xml << "<Configuration>\n";
    xml << "  <VGpu>Disable</VGpu>\n";
    xml << "  <Networking>Disable</Networking>\n";
    xml << "  <AudioInput>Disable</AudioInput>\n";
    xml << "  <VideoInput>Disable</VideoInput>\n";
    xml << "  <ProtectedClient>Enable</ProtectedClient>\n";
    xml << "  <PrinterRedirection>Disable</PrinterRedirection>\n";
    xml << "  <ClipboardRedirection>Disable</ClipboardRedirection>\n";
    xml << "  <MappedFolders>\n";
    xml << "    <MappedFolder>\n";
    xml << "      <HostFolder>" << target_dir.string() << "</HostFolder>\n";
    xml << "      <SandboxFolder>C:\\SandboxSample</SandboxFolder>\n";
    xml << "      <ReadOnly>true</ReadOnly>\n";
    xml << "    </MappedFolder>\n";
    xml << "    <MappedFolder>\n";
    xml << "      <HostFolder>" << abs_out.string() << "</HostFolder>\n";
    xml << "      <SandboxFolder>C:\\SandboxOutput</SandboxFolder>\n";
    xml << "      <ReadOnly>false</ReadOnly>\n";
    xml << "    </MappedFolder>\n";
    xml << "  </MappedFolders>\n";
    xml << "  <LogonCommand>\n";
    xml << "    <Command>cmd /c start \"\" \"C:\\SandboxSample\\" << target_name << "\"</Command>\n";
    xml << "  </LogonCommand>\n";
    xml << "</Configuration>\n";

    return utils::write_file(wsb_out_path, xml.str());
}

bool SandboxManager::start_sandbox_session(
    const std::filesystem::path& target_exe_path,
    uint32_t delay_seconds,
    AcquisitionResult& out_acq,
    PEAnalysisResult& out_pe,
    std::function<void(uint32_t elapsed, uint32_t total, const std::string& msg)> progress_callback,
    std::function<bool()> cancel_checker,
    bool reconstruct_pe,
    const std::filesystem::path& output_dir
) {
    namespace fs = std::filesystem;
    out_acq = AcquisitionResult{};
    out_pe = PEAnalysisResult{};

    std::error_code ec;
    if (!fs::exists(target_exe_path, ec)) {
        out_acq.error_message = "Target executable does not exist: " + target_exe_path.string();
        return false;
    }

    std::string target_filename = target_exe_path.filename().string();
    out_acq.target_name = target_filename;

    // 1. Static PE Analysis before executing
    if (progress_callback) progress_callback(0, delay_seconds, "Analyzing static PE headers & sections...");
    if (!PEAnalyzer::analyze_pe_file(target_exe_path, out_pe)) {
        out_acq.error_message = "Target file is not a valid PE executable.";
        return false;
    }

    fs::path out_root = output_dir / utils::sanitize_filename(target_filename);
    fs::path static_dir = out_root / "static";
    PEAnalyzer::export_analysis_artifacts(out_pe, static_dir);

    // 2. Setup session & RAII cleanup guard so workspace NEVER leaks
    SandboxSession session;
    auto now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                      std::chrono::steady_clock::now().time_since_epoch()).count();
    session.session_id = "session_" + std::to_string(now_ms);
    session.target_exe_path = target_exe_path.string();
    session.workspace_dir = (fs::path("./sandbox_workspace") / session.session_id).string();
    fs::create_directories(session.workspace_dir, ec);

    SessionCleanupGuard cleanup_guard{session};

    // 3. Create Restricted Job Object (UI isolation + kill-on-close + active process cap)
    HANDLE hJob = CreateJobObjectW(nullptr, nullptr);
    if (hJob) {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli{};
        jeli.BasicLimitInformation.LimitFlags =
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        jeli.BasicLimitInformation.ActiveProcessLimit = 10;
        SetInformationJobObject(hJob, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli));

        JOBOBJECT_BASIC_UI_RESTRICTIONS uir{};
        uir.UIRestrictionsClass =
            JOB_OBJECT_UILIMIT_DESKTOP |
            JOB_OBJECT_UILIMIT_DISPLAYSETTINGS |
            JOB_OBJECT_UILIMIT_EXITWINDOWS |
            JOB_OBJECT_UILIMIT_GLOBALATOMS |
            JOB_OBJECT_UILIMIT_HANDLES |
            JOB_OBJECT_UILIMIT_READCLIPBOARD |
            JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS |
            JOB_OBJECT_UILIMIT_WRITECLIPBOARD;
        SetInformationJobObject(hJob, JobObjectBasicUIRestrictions, &uir, sizeof(uir));
        session.hJob = hJob;
    }

    // 4. Launch SUSPENDED so Job assignment happens atomically before target code runs
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};

    std::wstring exe_w = target_exe_path.wstring();
    std::wstring work_w = fs::path(session.workspace_dir).wstring();
    DWORD create_flags = CREATE_SUSPENDED | CREATE_NEW_CONSOLE;

    BOOL launched = FALSE;
    HANDLE hCurrentToken = nullptr;
    HANDLE hRestrictedToken = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY, &hCurrentToken)) {
        if (CreateRestrictedToken(hCurrentToken, DISABLE_MAX_PRIVILEGE, 0, nullptr, 0, nullptr, 0, nullptr, &hRestrictedToken)) {
            launched = CreateProcessAsUserW(hRestrictedToken, exe_w.c_str(), nullptr, nullptr, nullptr,
                                            FALSE, create_flags, nullptr, work_w.c_str(), &si, &pi);
            if (launched) {
                session.restricted_token_applied = true;
            }
            CloseHandle(hRestrictedToken);
        }
        CloseHandle(hCurrentToken);
    }

    if (!launched) {
        launched = CreateProcessW(exe_w.c_str(), nullptr, nullptr, nullptr, FALSE,
                                  create_flags, nullptr, work_w.c_str(), &si, &pi);
    }

    if (!launched) {
        out_acq.error_message = "CreateProcessW failed (Win32 error " + std::to_string(GetLastError()) + ").";
        return false;
    }

    session.spawned_pid = pi.dwProcessId;
    session.hProcess = pi.hProcess;
    session.is_running = true;
    session.isolation_summary = std::string("JobObject (KillOnClose+UIRestrictions") +
                                (session.restricted_token_applied ? "+RestrictedToken" : "+StandardToken") + ")";

    if (hJob) {
        AssignProcessToJobObject(hJob, pi.hProcess);
    }

    if (progress_callback) {
        progress_callback(0, delay_seconds, "Process started (PID " + std::to_string(pi.dwProcessId) + ", " +
                                            session.isolation_summary + "). Resuming...");
    }

    ResumeThread(pi.hThread);
    CloseHandle(pi.hThread);

    // 5. Delayed acquisition with runtime delta monitoring & optional PE reconstruction
    AcquisitionOptions opts;
    opts.target_pid = pi.dwProcessId;
    opts.target_name = target_filename;
    opts.target_path = target_exe_path.string();
    opts.delay_seconds = delay_seconds;
    opts.full_memory = true;
    opts.generate_memory_map = true;
    opts.validate_dump = true;
    opts.reconstruct_pe = reconstruct_pe;
    opts.output_dir = output_dir.string();

    out_acq = MemoryDumper::acquire_delayed(opts, progress_callback, cancel_checker);

    // Merge static PE + runtime anti-tamper reports
    AntiTamperReport unified_at = AntiTamperAnalyzer::merge_reports({out_pe.anti_tamper, out_acq.anti_tamper});
    out_acq.anti_tamper = unified_at;
    utils::write_file(out_root / "anti_tamper_unified.json", build_merged_at_json(unified_at));

    return out_acq.success;
}

} // namespace decomp
