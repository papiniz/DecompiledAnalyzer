#include "process_manager.hpp"
#include "utils.hpp"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <sstream>
#include <unordered_map>

namespace decomp {

namespace {

using PFN_IsWow64Process2 = BOOL(WINAPI*)(HANDLE, USHORT*, USHORT*);
using PFN_NtQueryInformationThread = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);

std::string format_filetime_local(const FILETIME& ft) {
    if (ft.dwLowDateTime == 0 && ft.dwHighDateTime == 0) return "";
    FILETIME local_ft{};
    SYSTEMTIME st{};
    if (!FileTimeToLocalFileTime(&ft, &local_ft)) return "";
    if (!FileTimeToSystemTime(&local_ft, &st)) return "";
    char buf[32]{};
    std::snprintf(buf, sizeof(buf), "%04u-%02u-%02u %02u:%02u:%02u",
                  st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    return std::string(buf);
}

std::string detect_arch(HANDLE hProcess) {
    static auto pIsWow64Process2 = reinterpret_cast<PFN_IsWow64Process2>(
        reinterpret_cast<void*>(GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "IsWow64Process2")));

    if (pIsWow64Process2) {
        USHORT proc_machine = 0;
        USHORT native_machine = 0;
        if (pIsWow64Process2(hProcess, &proc_machine, &native_machine)) {
            if (proc_machine == IMAGE_FILE_MACHINE_UNKNOWN) {
                if (native_machine == IMAGE_FILE_MACHINE_ARM64) return "ARM64";
                if (native_machine == IMAGE_FILE_MACHINE_AMD64) return "x64";
                return "x86";
            }
            if (proc_machine == IMAGE_FILE_MACHINE_I386) return "x86 (WoW64)";
            if (proc_machine == IMAGE_FILE_MACHINE_ARMNT) return "ARM32 (WoW64)";
            return "WoW64";
        }
    }

    BOOL is_wow64 = FALSE;
    if (IsWow64Process(hProcess, &is_wow64) && is_wow64) {
        return "x86 (WoW64)";
    }
    SYSTEM_INFO si{};
    GetNativeSystemInfo(&si);
    if (si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_AMD64) return "x64";
    if (si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_ARM64) return "ARM64";
    return "x86";
}

std::string protect_to_string(DWORD p, bool& out_guard, bool& out_readable, bool& out_exec) {
    out_guard = (p & PAGE_GUARD) != 0;
    DWORD base = p & 0xFF;
    out_readable = false;
    out_exec = false;

    std::string res;
    switch (base) {
        case PAGE_NOACCESS:
            res = "NOACCESS";
            break;
        case PAGE_READONLY:
            res = "R";
            out_readable = true;
            break;
        case PAGE_READWRITE:
            res = "RW";
            out_readable = true;
            break;
        case PAGE_WRITECOPY:
            res = "WC";
            out_readable = true;
            break;
        case PAGE_EXECUTE:
            res = "X";
            out_exec = true;
            break;
        case PAGE_EXECUTE_READ:
            res = "RX";
            out_readable = true;
            out_exec = true;
            break;
        case PAGE_EXECUTE_READWRITE:
            res = "RWX";
            out_readable = true;
            out_exec = true;
            break;
        case PAGE_EXECUTE_WRITECOPY:
            res = "WCX";
            out_readable = true;
            out_exec = true;
            break;
        default:
            res = utils::to_hex(base, 2);
            break;
    }

    if (out_guard) {
        res += "|GUARD";
        out_readable = false; // Do not blindly ReadProcessMemory a guarded page (triggers one-shot guard exception)
    }
    if (p & PAGE_NOCACHE) res += "|NOCACHE";
    if (p & PAGE_WRITECOMBINE) res += "|WRITECOMBINE";
    return res;
}

std::string state_to_string(DWORD s) {
    switch (s) {
        case MEM_COMMIT: return "COMMIT";
        case MEM_RESERVE: return "RESERVE";
        case MEM_FREE: return "FREE";
        default: return "UNKNOWN";
    }
}

std::string type_to_string(DWORD t) {
    switch (t) {
        case MEM_IMAGE: return "IMAGE";
        case MEM_MAPPED: return "MAPPED";
        case MEM_PRIVATE: return "PRIVATE";
        default: return "NONE";
    }
}

bool check_remote_pe_header(HANDLE hProcess, uint64_t base_addr) {
    uint8_t buf[512]{};
    SIZE_T read_len = 0;
    if (!ReadProcessMemory(hProcess, reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(base_addr)),
                           buf, sizeof(buf), &read_len) || read_len < sizeof(IMAGE_DOS_HEADER)) {
        return false;
    }
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(buf);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    if (dos->e_lfanew <= 0 || static_cast<size_t>(dos->e_lfanew) + 4 > read_len) return false;
    uint32_t pe_sig = 0;
    std::memcpy(&pe_sig, buf + dos->e_lfanew, sizeof(pe_sig));
    return pe_sig == IMAGE_NT_SIGNATURE;
}

} // namespace

bool ProcessManager::enable_debug_privilege() {
    HANDLE hToken = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken)) {
        return false;
    }
    LUID luid{};
    bool ok = false;
    if (LookupPrivilegeValueW(nullptr, L"SeDebugPrivilege", &luid)) {
        TOKEN_PRIVILEGES tp{};
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        if (AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(tp), nullptr, nullptr)) {
            ok = (GetLastError() == ERROR_SUCCESS);
        }
    }
    CloseHandle(hToken);
    return ok;
}

std::vector<ProcessEntry> ProcessManager::enumerate_processes() {
    static bool priv_attempted = false;
    if (!priv_attempted) {
        enable_debug_privilege();
        priv_attempted = true;
    }

    std::vector<ProcessEntry> result;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return result;

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            ProcessEntry entry;
            entry.pid = pe.th32ProcessID;
            entry.parent_pid = pe.th32ParentProcessID;
            entry.name = utils::wide_to_utf8(pe.szExeFile);
            entry.thread_count = pe.cntThreads;

            if (entry.pid == 0 || entry.pid == 4) {
                entry.architecture = "Kernel";
                entry.status = "System";
                entry.is_accessible = false;
                result.push_back(std::move(entry));
                continue;
            }

            HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, FALSE, entry.pid);
            if (!hProc) {
                hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, entry.pid);
                if (!hProc) {
                    entry.architecture = "?";
                    entry.status = "Protected / Access Denied";
                    entry.is_accessible = false;
                    result.push_back(std::move(entry));
                    continue;
                }
            }

            entry.architecture = detect_arch(hProc);

            wchar_t path_buf[MAX_PATH * 4]{};
            DWORD path_len = static_cast<DWORD>(std::size(path_buf));
            if (QueryFullProcessImageNameW(hProc, 0, path_buf, &path_len)) {
                entry.exe_path = utils::wide_to_utf8(std::wstring(path_buf, path_len));
            }

            PROCESS_MEMORY_COUNTERS_EX pmc{};
            pmc.cb = sizeof(pmc);
            if (GetProcessMemoryInfo(hProc, reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&pmc), sizeof(pmc))) {
                entry.memory_bytes = pmc.WorkingSetSize;
                entry.private_bytes = pmc.PrivateUsage;
            }

            FILETIME ft_create{}, ft_exit{}, ft_kernel{}, ft_user{};
            if (GetProcessTimes(hProc, &ft_create, &ft_exit, &ft_kernel, &ft_user)) {
                entry.start_time = format_filetime_local(ft_create);
            }

            DWORD mod_needed = 0;
            HMODULE dummy_mods[1]{};
            if (EnumProcessModulesEx(hProc, dummy_mods, sizeof(dummy_mods), &mod_needed, LIST_MODULES_ALL)) {
                entry.module_count = mod_needed / sizeof(HMODULE);
            }

            DWORD exit_code = 0;
            if (GetExitCodeProcess(hProc, &exit_code) && exit_code != STILL_ACTIVE) {
                entry.status = "Exited";
            } else {
                entry.status = "Running";
            }
            entry.is_accessible = true;

            CloseHandle(hProc);
            result.push_back(std::move(entry));
        } while (Process32NextW(snap, &pe));
    }

    CloseHandle(snap);
    std::sort(result.begin(), result.end(), [](const ProcessEntry& a, const ProcessEntry& b) {
        return a.memory_bytes > b.memory_bytes;
    });
    return result;
}

std::vector<WindowEntry> ProcessManager::enumerate_windows() {
    std::vector<WindowEntry> windows;

    // Cache PID -> {name, exe_path} to avoid redundant OpenProcess calls per HWND
    std::unordered_map<uint32_t, std::pair<std::string, std::string>> proc_cache;
    for (const auto& p : enumerate_processes()) {
        proc_cache[p.pid] = {p.name, p.exe_path};
    }

    struct EnumCtx {
        std::vector<WindowEntry>* list;
        const std::unordered_map<uint32_t, std::pair<std::string, std::string>>* cache;
    } ctx{&windows, &proc_cache};

    EnumWindows([](HWND hwnd, LPARAM lParam) -> BOOL {
        auto* c = reinterpret_cast<EnumCtx*>(lParam);
        if (!IsWindowVisible(hwnd)) return TRUE;

        int title_len = GetWindowTextLengthW(hwnd);
        if (title_len <= 0) return TRUE;

        std::wstring title_w(static_cast<size_t>(title_len) + 1, L'\0');
        int copied = GetWindowTextW(hwnd, &title_w[0], title_len + 1);
        title_w.resize(static_cast<size_t>(std::max(0, copied)));
        if (title_w.empty()) return TRUE;

        wchar_t class_w[256]{};
        GetClassNameW(hwnd, class_w, 256);

        DWORD pid = 0;
        GetWindowThreadProcessId(hwnd, &pid);

        WindowEntry we;
        we.hwnd = hwnd;
        we.pid = pid;
        we.title = utils::wide_to_utf8(title_w);
        we.class_name = utils::wide_to_utf8(class_w);
        we.is_visible = true;

        auto it = c->cache->find(pid);
        if (it != c->cache->end()) {
            we.process_name = it->second.first;
            we.exe_path = it->second.second;
        }
        c->list->push_back(std::move(we));
        return TRUE;
    }, reinterpret_cast<LPARAM>(&ctx));

    return windows;
}

bool ProcessManager::inspect_process(
    uint32_t pid,
    std::vector<ModuleInfo>& out_modules,
    std::vector<MemoryRegionItem>& out_regions,
    std::vector<ThreadInfoItem>& out_threads,
    std::string& out_error
) {
    out_modules.clear();
    out_regions.clear();
    out_threads.clear();
    out_error.clear();

    enable_debug_privilege();

    HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!hProcess) {
        DWORD err = GetLastError();
        out_error = "OpenProcess failed for PID " + std::to_string(pid) +
                    " (Win32 error " + std::to_string(err) + ").";
        return false;
    }

    // 1. Enumerate Modules (Toolhelp32)
    HANDLE hModSnap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (hModSnap != INVALID_HANDLE_VALUE) {
        MODULEENTRY32W me{};
        me.dwSize = sizeof(me);
        if (Module32FirstW(hModSnap, &me)) {
            do {
                ModuleInfo mi;
                mi.name = utils::wide_to_utf8(me.szModule);
                mi.path = utils::wide_to_utf8(me.szExePath);
                mi.base_address = reinterpret_cast<uintptr_t>(me.modBaseAddr);
                mi.size = me.modBaseSize;
                out_modules.push_back(std::move(mi));
            } while (Module32NextW(hModSnap, &me));
        }
        CloseHandle(hModSnap);
    }

    // 2. Enumerate Threads with Start Address & Creation Time
    static auto pNtQueryInfoThread = reinterpret_cast<PFN_NtQueryInformationThread>(
        reinterpret_cast<void*>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationThread")));

    HANDLE hThrSnap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (hThrSnap != INVALID_HANDLE_VALUE) {
        THREADENTRY32 te{};
        te.dwSize = sizeof(te);
        if (Thread32First(hThrSnap, &te)) {
            do {
                if (te.th32OwnerProcessID == pid) {
                    ThreadInfoItem ti;
                    ti.tid = te.th32ThreadID;
                    ti.owner_pid = te.th32OwnerProcessID;
                    ti.base_priority = te.tpBasePri;

                    HANDLE hThr = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, te.th32ThreadID);
                    if (hThr) {
                        if (pNtQueryInfoThread) {
                            PVOID start_addr = nullptr;
                            if (pNtQueryInfoThread(hThr, 9 /*ThreadQuerySetWin32StartAddress*/,
                                                   &start_addr, sizeof(start_addr), nullptr) >= 0) {
                                ti.start_address = reinterpret_cast<uintptr_t>(start_addr);
                            }
                        }
                        FILETIME ft_create{}, ft_exit{}, ft_k{}, ft_u{};
                        if (GetThreadTimes(hThr, &ft_create, &ft_exit, &ft_k, &ft_u)) {
                            ULARGE_INTEGER ui{};
                            ui.LowPart = ft_create.dwLowDateTime;
                            ui.HighPart = ft_create.dwHighDateTime;
                            ti.creation_time_raw = ui.QuadPart;
                        }
                        CloseHandle(hThr);
                    }
                    out_threads.push_back(std::move(ti));
                }
            } while (Thread32Next(hThrSnap, &te));
        }
        CloseHandle(hThrSnap);
    }

    // 3. Walk Virtual Memory Regions with VirtualQueryEx
    MEMORY_BASIC_INFORMATION mbi{};
    uintptr_t addr = 0;
    while (VirtualQueryEx(hProcess, reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) == sizeof(mbi)) {
        if (mbi.State == MEM_COMMIT) {
            MemoryRegionItem reg;
            reg.base_address = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
            reg.size = mbi.RegionSize;
            reg.state = state_to_string(mbi.State);
            reg.type = type_to_string(mbi.Type);
            reg.protection = protect_to_string(mbi.Protect, reg.has_guard, reg.is_readable, reg.is_executable);

            for (const auto& mod : out_modules) {
                if (reg.base_address >= mod.base_address && reg.base_address < (mod.base_address + mod.size)) {
                    reg.mapped_module = mod.name;
                    break;
                }
            }

            if (reg.mapped_module.empty() && mbi.Type != MEM_FREE) {
                wchar_t mapped_path[MAX_PATH * 2]{};
                if (GetMappedFileNameW(hProcess, mbi.BaseAddress, mapped_path, static_cast<DWORD>(std::size(mapped_path)))) {
                    std::string u8 = utils::wide_to_utf8(mapped_path);
                    size_t pos = u8.find_last_of('\\');
                    reg.mapped_module = (pos != std::string::npos) ? u8.substr(pos + 1) : u8;
                }
            }

            if (reg.type == "PRIVATE" && reg.is_readable && !reg.has_guard && reg.size >= 0x200) {
                reg.has_pe_header = check_remote_pe_header(hProcess, reg.base_address);
            }

            out_regions.push_back(std::move(reg));
        }

        uintptr_t next_addr = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
        if (next_addr <= addr) break;
        addr = next_addr;
    }

    CloseHandle(hProcess);
    return true;
}

std::string ProcessManager::format_bytes(size_t bytes) {
    const char* units[] = {"B", "KB", "MB", "GB", "TB"};
    double val = static_cast<double>(bytes);
    int idx = 0;
    while (val >= 1024.0 && idx < 4) {
        val /= 1024.0;
        idx++;
    }
    char buf[32]{};
    if (idx == 0) {
        std::snprintf(buf, sizeof(buf), "%zu B", bytes);
    } else {
        std::snprintf(buf, sizeof(buf), "%.1f %s", val, units[idx]);
    }
    return std::string(buf);
}

} // namespace decomp
