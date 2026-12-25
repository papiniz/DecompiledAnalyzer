#include "pe_reconstructor.hpp"
#include "utils.hpp"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>

#include <algorithm>
#include <cstring>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <unordered_map>

namespace decomp {

namespace {

using PFN_NtQueryInformationThread = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);

uint32_t align_up(uint32_t val, uint32_t align) {
    if (align <= 1) return val;
    return (val + align - 1) & ~(align - 1);
}

bool read_remote_memory_safe(HANDLE hProcess, uint64_t remote_addr, size_t size,
                             std::vector<uint8_t>& out_buf, size_t& out_bytes_read) {
    out_buf.assign(size, 0);
    out_bytes_read = 0;
    if (!hProcess || size == 0) return false;

    const size_t page_size = 4096;
    size_t offset = 0;
    while (offset < size) {
        uint64_t cur_addr = remote_addr + offset;
        size_t page_rem = page_size - static_cast<size_t>(cur_addr & (page_size - 1));
        size_t chunk = std::min(page_rem, size - offset);

        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQueryEx(hProcess, reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(cur_addr)),
                           &mbi, sizeof(mbi)) == sizeof(mbi)) {
            bool guard = (mbi.Protect & PAGE_GUARD) != 0;
            bool readable = (mbi.State == MEM_COMMIT) && !guard &&
                            ((mbi.Protect & 0xFF) != PAGE_NOACCESS);
            if (readable) {
                SIZE_T got = 0;
                if (ReadProcessMemory(hProcess, reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(cur_addr)),
                                      out_buf.data() + offset, chunk, &got)) {
                    out_bytes_read += got;
                }
            }
        }
        offset += chunk;
    }
    return out_bytes_read > 0;
}

struct RemoteModuleRange {
    std::string name;
    uint64_t base = 0;
    uint64_t size = 0;
    std::unordered_map<uint64_t, std::pair<std::string, uint16_t>> exports; // VA -> {name, ordinal}
};

std::vector<RemoteModuleRange> build_remote_export_map(HANDLE hProcess, uint32_t pid, uint64_t exclude_base) {
    std::vector<RemoteModuleRange> result;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) return result;

    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    if (Module32FirstW(snap, &me)) {
        do {
            uint64_t mod_base = reinterpret_cast<uintptr_t>(me.modBaseAddr);
            if (mod_base == exclude_base) continue;

            RemoteModuleRange mr;
            mr.name = utils::wide_to_utf8(me.szModule);
            mr.base = mod_base;
            mr.size = me.modBaseSize;

            // Parse PE Export directory directly from remote module header
            std::vector<uint8_t> hdr;
            size_t got = 0;
            if (read_remote_memory_safe(hProcess, mod_base, 0x1000, hdr, got) && hdr.size() >= sizeof(IMAGE_DOS_HEADER)) {
                IMAGE_DOS_HEADER dos{};
                std::memcpy(&dos, hdr.data(), sizeof(dos));
                if (dos.e_magic == IMAGE_DOS_SIGNATURE && dos.e_lfanew > 0 &&
                    static_cast<size_t>(dos.e_lfanew) + sizeof(IMAGE_NT_HEADERS64) <= hdr.size()) {
                    uint32_t sig = 0;
                    std::memcpy(&sig, hdr.data() + dos.e_lfanew, 4);
                    if (sig == IMAGE_NT_SIGNATURE) {
                        uint16_t opt_magic = 0;
                        size_t opt_off = static_cast<size_t>(dos.e_lfanew) + 4 + sizeof(IMAGE_FILE_HEADER);
                        std::memcpy(&opt_magic, hdr.data() + opt_off, 2);

                        IMAGE_DATA_DIRECTORY exp_dir{};
                        if (opt_magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
                            IMAGE_OPTIONAL_HEADER64 opt{};
                            std::memcpy(&opt, hdr.data() + opt_off, sizeof(opt));
                            if (opt.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXPORT) {
                                exp_dir = opt.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
                            }
                        } else if (opt_magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
                            IMAGE_OPTIONAL_HEADER32 opt{};
                            std::memcpy(&opt, hdr.data() + opt_off, sizeof(opt));
                            if (opt.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXPORT) {
                                exp_dir = opt.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
                            }
                        }

                        if (exp_dir.VirtualAddress != 0 && exp_dir.Size >= sizeof(IMAGE_EXPORT_DIRECTORY)) {
                            std::vector<uint8_t> ied_buf;
                            size_t ied_got = 0;
                            if (read_remote_memory_safe(hProcess, mod_base + exp_dir.VirtualAddress,
                                                        sizeof(IMAGE_EXPORT_DIRECTORY), ied_buf, ied_got) &&
                                ied_got == sizeof(IMAGE_EXPORT_DIRECTORY)) {
                                IMAGE_EXPORT_DIRECTORY ied{};
                                std::memcpy(&ied, ied_buf.data(), sizeof(ied));

                                uint32_t n_funcs = std::min<uint32_t>(ied.NumberOfFunctions, 32768);
                                uint32_t n_names = std::min<uint32_t>(ied.NumberOfNames, 32768);
                                std::vector<uint8_t> funcs_raw, names_raw, ords_raw;
                                size_t g1 = 0, g2 = 0, g3 = 0;

                                if (n_funcs > 0 && read_remote_memory_safe(hProcess, mod_base + ied.AddressOfFunctions, n_funcs * 4, funcs_raw, g1)) {
                                    std::unordered_map<uint32_t, std::string> name_map;
                                    if (n_names > 0 &&
                                        read_remote_memory_safe(hProcess, mod_base + ied.AddressOfNames, n_names * 4, names_raw, g2) &&
                                        read_remote_memory_safe(hProcess, mod_base + ied.AddressOfNameOrdinals, n_names * 2, ords_raw, g3)) {
                                        for (uint32_t i = 0; i < n_names; ++i) {
                                            uint32_t nrva = 0;
                                            uint16_t oidx = 0;
                                            std::memcpy(&nrva, names_raw.data() + i * 4, 4);
                                            std::memcpy(&oidx, ords_raw.data() + i * 2, 2);
                                            std::vector<uint8_t> sbuf;
                                            size_t sg = 0;
                                            if (nrva != 0 && read_remote_memory_safe(hProcess, mod_base + nrva, 128, sbuf, sg)) {
                                                std::string s(reinterpret_cast<const char*>(sbuf.data()),
                                                              strnlen(reinterpret_cast<const char*>(sbuf.data()), sbuf.size()));
                                                if (!s.empty()) name_map[oidx] = s;
                                            }
                                        }
                                    }

                                    for (uint32_t i = 0; i < n_funcs; ++i) {
                                        uint32_t frva = 0;
                                        std::memcpy(&frva, funcs_raw.data() + i * 4, 4);
                                        if (frva == 0) continue;
                                        // Ignore forwarded exports pointing inside export dir
                                        if (frva >= exp_dir.VirtualAddress && frva < exp_dir.VirtualAddress + exp_dir.Size) {
                                            continue;
                                        }
                                        uint64_t target_va = mod_base + frva;
                                        uint16_t ord = static_cast<uint16_t>(ied.Base + i);
                                        auto it = name_map.find(i);
                                        std::string fn = (it != name_map.end()) ? it->second : ("Ordinal_" + std::to_string(ord));
                                        mr.exports[target_va] = {fn, ord};
                                    }
                                }
                            }
                        }
                    }
                }
            }
            result.push_back(std::move(mr));
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return result;
}

const RemoteModuleRange* find_module_for_va(const std::vector<RemoteModuleRange>& mods, uint64_t va) {
    for (const auto& m : mods) {
        if (va >= m.base && va < m.base + m.size) {
            return &m;
        }
    }
    return nullptr;
}

bool has_common_prologue(const uint8_t* p, size_t avail) {
    if (!p || avail < 4) return false;
    // x64 prologues: sub rsp, X | push rbx; sub rsp | mov [rsp+8], rcx
    if (p[0] == 0x48 && p[1] == 0x83 && p[2] == 0xEC) return true;
    if (p[0] == 0x40 && p[1] == 0x53 && p[2] == 0x48 && p[3] == 0x83) return true;
    if (p[0] == 0x48 && p[1] == 0x89 && p[2] == 0x5C && p[3] == 0x24) return true;
    if (p[0] == 0x48 && p[1] == 0x89 && p[2] == 0x4C && p[3] == 0x24) return true;
    // x86 prologue: push ebp; mov ebp, esp | push esi; ...
    if (p[0] == 0x55 && p[1] == 0x8B && p[2] == 0xEC) return true;
    if (p[0] == 0x55 && p[1] == 0x89 && p[2] == 0xE5) return true;
    // Thunk jump to CRT startup (e.g., E9 rel32)
    if (p[0] == 0xE9) return true;
    return false;
}

} // namespace

std::vector<OEPCandidate> PEReconstructor::find_oep_candidates(
    void* hProcess_void,
    uint32_t pid,
    uint64_t base_address,
    uint32_t pe_entry_point_rva
) {
    HANDLE hProcess = static_cast<HANDLE>(hProcess_void);
    std::vector<OEPCandidate> candidates;
    std::unordered_map<uint32_t, OEPCandidate> by_rva;

    auto add_score = [&](uint32_t rva, float delta, const std::string& reason) {
        if (rva == 0) return;
        auto& c = by_rva[rva];
        c.rva = rva;
        c.address = base_address + rva;
        c.confidence = std::min(1.0f, c.confidence + delta);
        if (!c.reason.empty()) c.reason += "; ";
        c.reason += reason;
    };

    if (pe_entry_point_rva != 0) {
        add_score(pe_entry_point_rva, 0.35f, "PE OptionalHeader AddressOfEntryPoint");
    }

    // Read PE headers to find SizeOfImage
    std::vector<uint8_t> hdr;
    size_t hdr_got = 0;
    uint32_t size_of_image = 0;
    if (read_remote_memory_safe(hProcess, base_address, 0x1000, hdr, hdr_got) && hdr.size() >= sizeof(IMAGE_DOS_HEADER)) {
        IMAGE_DOS_HEADER dos{};
        std::memcpy(&dos, hdr.data(), sizeof(dos));
        if (dos.e_magic == IMAGE_DOS_SIGNATURE && dos.e_lfanew > 0 &&
            static_cast<size_t>(dos.e_lfanew) + sizeof(IMAGE_NT_HEADERS64) <= hdr.size()) {
            size_t opt_off = static_cast<size_t>(dos.e_lfanew) + 4 + sizeof(IMAGE_FILE_HEADER);
            uint16_t magic = 0;
            std::memcpy(&magic, hdr.data() + opt_off, 2);
            if (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
                IMAGE_OPTIONAL_HEADER64 opt{};
                std::memcpy(&opt, hdr.data() + opt_off, sizeof(opt));
                size_of_image = opt.SizeOfImage;
            } else if (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
                IMAGE_OPTIONAL_HEADER32 opt{};
                std::memcpy(&opt, hdr.data() + opt_off, sizeof(opt));
                size_of_image = opt.SizeOfImage;
            }
        }
    }

    // Identify main thread (earliest CreationTime) via NtQueryInformationThread
    static auto pNtQueryInfoThread = reinterpret_cast<PFN_NtQueryInformationThread>(
        reinterpret_cast<void*>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationThread")));

    if (pNtQueryInfoThread && size_of_image > 0) {
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (snap != INVALID_HANDLE_VALUE) {
            THREADENTRY32 te{};
            te.dwSize = sizeof(te);
            uint64_t earliest_time = UINT64_MAX;
            uint64_t main_start_va = 0;

            if (Thread32First(snap, &te)) {
                do {
                    if (te.th32OwnerProcessID == pid) {
                        HANDLE hThr = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, te.th32ThreadID);
                        if (hThr) {
                            PVOID start_va_ptr = nullptr;
                            ULONG ret_len = 0;
                            if (pNtQueryInfoThread(hThr, 9, &start_va_ptr, sizeof(start_va_ptr), &ret_len) >= 0) {
                                uint64_t va = reinterpret_cast<uintptr_t>(start_va_ptr);
                                if (va > base_address && va < base_address + size_of_image) {
                                    FILETIME fc{}, fe{}, fk{}, fu{};
                                    uint64_t ctime = UINT64_MAX - 1;
                                    if (GetThreadTimes(hThr, &fc, &fe, &fk, &fu)) {
                                        ULARGE_INTEGER ui{};
                                        ui.LowPart = fc.dwLowDateTime;
                                        ui.HighPart = fc.dwHighDateTime;
                                        ctime = ui.QuadPart;
                                    }
                                    if (ctime < earliest_time) {
                                        earliest_time = ctime;
                                        main_start_va = va;
                                    }
                                    add_score(static_cast<uint32_t>(va - base_address), 0.15f,
                                              "Thread Win32StartAddress (TID " + std::to_string(te.th32ThreadID) + ")");
                                }
                            }
                            CloseHandle(hThr);
                        }
                    }
                } while (Thread32Next(snap, &te));
            }
            CloseHandle(snap);

            if (main_start_va != 0) {
                add_score(static_cast<uint32_t>(main_start_va - base_address), 0.30f, "Primary Thread Entry");
            }
        }
    }

    // Score candidate RVAs with code prologue bytes
    for (auto& kv : by_rva) {
        std::vector<uint8_t> code;
        size_t got = 0;
        if (read_remote_memory_safe(hProcess, base_address + kv.first, 16, code, got) &&
            has_common_prologue(code.data(), got)) {
            kv.second.confidence = std::min(1.0f, kv.second.confidence + 0.25f);
            kv.second.reason += "; Compiler Prologue Detected";
        }
        candidates.push_back(kv.second);
    }

    std::sort(candidates.begin(), candidates.end(), [](const OEPCandidate& a, const OEPCandidate& b) {
        return a.confidence > b.confidence;
    });
    return candidates;
}

bool PEReconstructor::scan_and_rebuild_iat(
    void* hProcess_void,
    uint32_t pid,
    uint64_t base_address,
    const std::vector<uint8_t>& headers_buf,
    bool is64,
    std::vector<ReconstructedImportModule>& out_modules,
    size_t& out_resolved,
    size_t& out_unresolved,
    std::string& out_method,
    std::vector<std::string>& out_warnings
) {
    HANDLE hProcess = static_cast<HANDLE>(hProcess_void);
    out_modules.clear();
    out_resolved = 0;
    out_unresolved = 0;
    out_method = "None";

    if (headers_buf.size() < sizeof(IMAGE_DOS_HEADER)) return false;
    IMAGE_DOS_HEADER dos{};
    std::memcpy(&dos, headers_buf.data(), sizeof(dos));
    if (dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0) return false;

    size_t nt_off = static_cast<size_t>(dos.e_lfanew);
    size_t opt_off = nt_off + 4 + sizeof(IMAGE_FILE_HEADER);
    if (opt_off + (is64 ? sizeof(IMAGE_OPTIONAL_HEADER64) : sizeof(IMAGE_OPTIONAL_HEADER32)) > headers_buf.size()) {
        return false;
    }

    IMAGE_FILE_HEADER fh{};
    std::memcpy(&fh, headers_buf.data() + nt_off + 4, sizeof(fh));

    IMAGE_DATA_DIRECTORY imp_dir{};
    IMAGE_DATA_DIRECTORY iat_dir{};
    uint32_t size_of_image = 0;
    if (is64) {
        IMAGE_OPTIONAL_HEADER64 opt{};
        std::memcpy(&opt, headers_buf.data() + opt_off, sizeof(opt));
        size_of_image = opt.SizeOfImage;
        if (opt.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_IMPORT) imp_dir = opt.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
        if (opt.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_IAT) iat_dir = opt.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT];
    } else {
        IMAGE_OPTIONAL_HEADER32 opt{};
        std::memcpy(&opt, headers_buf.data() + opt_off, sizeof(opt));
        size_of_image = opt.SizeOfImage;
        if (opt.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_IMPORT) imp_dir = opt.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
        if (opt.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_IAT) iat_dir = opt.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT];
    }

    auto remote_mods = build_remote_export_map(hProcess, pid, base_address);
    size_t ptr_size = is64 ? 8 : 4;

    // Collect IAT slots (iat_rva -> target_va) using Method 1: DataDirectory[IMPORT] / DataDirectory[IAT]
    std::map<uint32_t, uint64_t> iat_slots;

    if (imp_dir.VirtualAddress != 0 && imp_dir.VirtualAddress < size_of_image) {
        for (size_t idx = 0; idx < 512; ++idx) {
            std::vector<uint8_t> iid_raw;
            size_t got = 0;
            if (!read_remote_memory_safe(hProcess, base_address + imp_dir.VirtualAddress + idx * sizeof(IMAGE_IMPORT_DESCRIPTOR),
                                         sizeof(IMAGE_IMPORT_DESCRIPTOR), iid_raw, got) ||
                got < sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
                break;
            }
            IMAGE_IMPORT_DESCRIPTOR iid{};
            std::memcpy(&iid, iid_raw.data(), sizeof(iid));
            if (iid.Name == 0 && iid.FirstThunk == 0) break;

            uint32_t cur_rva = iid.FirstThunk;
            for (size_t t = 0; t < 4096 && cur_rva + ptr_size <= size_of_image; ++t, cur_rva += static_cast<uint32_t>(ptr_size)) {
                std::vector<uint8_t> pbuf;
                size_t pgot = 0;
                if (!read_remote_memory_safe(hProcess, base_address + cur_rva, ptr_size, pbuf, pgot) || pgot != ptr_size) break;
                uint64_t va = 0;
                std::memcpy(&va, pbuf.data(), ptr_size);
                if (va == 0) break;
                if (find_module_for_va(remote_mods, va)) {
                    iat_slots[cur_rva] = va;
                }
            }
        }
        if (!iat_slots.empty()) {
            out_method = "PE ImportDirectory Live Thunk Walk";
        }
    }

    // Method 1b: Explicit DataDirectory[IAT] range scan if ImportDir was wiped
    if (iat_slots.empty() && iat_dir.VirtualAddress != 0 && iat_dir.Size >= ptr_size &&
        iat_dir.VirtualAddress + iat_dir.Size <= size_of_image) {
        std::vector<uint8_t> iat_raw;
        size_t got = 0;
        if (read_remote_memory_safe(hProcess, base_address + iat_dir.VirtualAddress, iat_dir.Size, iat_raw, got)) {
            for (size_t off = 0; off + ptr_size <= got; off += ptr_size) {
                uint64_t va = 0;
                std::memcpy(&va, iat_raw.data() + off, ptr_size);
                if (va != 0 && find_module_for_va(remote_mods, va)) {
                    iat_slots[iat_dir.VirtualAddress + static_cast<uint32_t>(off)] = va;
                }
            }
        }
        if (!iat_slots.empty()) {
            out_method = "PE IAT DataDirectory Scan";
        }
    }

    // Method 2: Heuristic Fallback (Code FF 15 / FF 25 cross-ref + Data section pointer table clustering)
    if (iat_slots.empty() && size_of_image > 0x1000) {
        size_t sec_off = opt_off + fh.SizeOfOptionalHeader;
        for (uint16_t s = 0; s < fh.NumberOfSections && s < 64; ++s) {
            if (sec_off + (s + 1) * sizeof(IMAGE_SECTION_HEADER) > headers_buf.size()) break;
            IMAGE_SECTION_HEADER sh{};
            std::memcpy(&sh, headers_buf.data() + sec_off + s * sizeof(IMAGE_SECTION_HEADER), sizeof(sh));
            uint32_t sec_sz = std::min<uint32_t>(std::max(sh.Misc.VirtualSize, sh.SizeOfRawData), 32U * 1024U * 1024U);
            if (sec_sz == 0) continue;

            std::vector<uint8_t> sec_buf;
            size_t sgot = 0;
            if (!read_remote_memory_safe(hProcess, base_address + sh.VirtualAddress, sec_sz, sec_buf, sgot)) continue;

            // Code call/jmp reference scan (FF 15 / FF 25)
            if (sh.Characteristics & IMAGE_SCN_MEM_EXECUTE) {
                for (size_t i = 0; i + 6 <= sec_buf.size(); ++i) {
                    if (sec_buf[i] == 0xFF && (sec_buf[i + 1] == 0x15 || sec_buf[i + 1] == 0x25)) {
                        int32_t disp = 0;
                        std::memcpy(&disp, sec_buf.data() + i + 2, 4);
                        uint32_t target_rva = 0;
                        if (is64) {
                            int64_t r = static_cast<int64_t>(sh.VirtualAddress) + static_cast<int64_t>(i) + 6 + disp;
                            if (r > 0 && r + static_cast<int64_t>(ptr_size) <= size_of_image) {
                                target_rva = static_cast<uint32_t>(r);
                            }
                        } else {
                            uint32_t va32 = static_cast<uint32_t>(disp);
                            if (va32 > base_address && va32 + ptr_size <= base_address + size_of_image) {
                                target_rva = static_cast<uint32_t>(va32 - base_address);
                            }
                        }
                        if (target_rva != 0 && iat_slots.find(target_rva) == iat_slots.end()) {
                            std::vector<uint8_t> pbuf;
                            size_t pgot = 0;
                            if (read_remote_memory_safe(hProcess, base_address + target_rva, ptr_size, pbuf, pgot) && pgot == ptr_size) {
                                uint64_t ptr_va = 0;
                                std::memcpy(&ptr_va, pbuf.data(), ptr_size);
                                if (find_module_for_va(remote_mods, ptr_va)) {
                                    iat_slots[target_rva] = ptr_va;
                                }
                            }
                        }
                    }
                }
            }

            // Contiguous pointer cluster scan in non-code data sections
            if ((sh.Characteristics & IMAGE_SCN_MEM_READ) && !(sh.Characteristics & IMAGE_SCN_MEM_EXECUTE)) {
                for (size_t i = 0; i + ptr_size * 3 <= sec_buf.size(); i += ptr_size) {
                    size_t run = 0;
                    for (size_t k = i; k + ptr_size <= sec_buf.size(); k += ptr_size) {
                        uint64_t ptr_va = 0;
                        std::memcpy(&ptr_va, sec_buf.data() + k, ptr_size);
                        if (find_module_for_va(remote_mods, ptr_va)) {
                            run++;
                        } else {
                            break;
                        }
                    }
                    if (run >= 3) {
                        for (size_t m = 0; m < run; ++m) {
                            uint64_t ptr_va = 0;
                            std::memcpy(&ptr_va, sec_buf.data() + i + m * ptr_size, ptr_size);
                            iat_slots[sh.VirtualAddress + static_cast<uint32_t>(i + m * ptr_size)] = ptr_va;
                        }
                        i += run * ptr_size;
                    }
                }
            }
        }
        if (!iat_slots.empty()) {
            out_method = "Heuristic Call-Ref + Pointer-Cluster IAT Reconstruction";
        }
    }

    if (iat_slots.empty()) {
        out_warnings.push_back("No external DLL pointers discovered via ImportDirectory or heuristic scan.");
        return false;
    }

    // Group IAT slots by DLL name (preserving contiguous chunks cleanly when module switches)
    std::unordered_map<std::string, size_t> mod_index;
    std::string prev_mod;
    for (const auto& kv : iat_slots) {
        uint32_t slot_rva = kv.first;
        uint64_t target_va = kv.second;
        const auto* mr = find_module_for_va(remote_mods, target_va);
        if (!mr) continue;

        ReconstructedImportFunction rf;
        rf.iat_rva = slot_rva;
        rf.target_va = target_va;
        auto ex_it = mr->exports.find(target_va);
        if (ex_it != mr->exports.end()) {
            rf.function_name = ex_it->second.first;
            rf.ordinal = ex_it->second.second;
            rf.is_by_ordinal = utils::starts_with(rf.function_name, "Ordinal_");
            rf.resolved = true;
            out_resolved++;
        } else {
            rf.function_name = mr->name + "+" + utils::to_hex(target_va - mr->base, 4);
            rf.resolved = false;
            out_unresolved++;
        }

        // Start a new module block if module changed (keeps FirstThunk ordering clean)
        if (out_modules.empty() || prev_mod != mr->name) {
            auto existing_it = mod_index.find(mr->name);
            if (existing_it == mod_index.end()) {
                ReconstructedImportModule mod;
                mod.module_name = mr->name;
                mod.first_thunk_rva = slot_rva;
                mod_index[mr->name] = out_modules.size();
                out_modules.push_back(std::move(mod));
            }
            prev_mod = mr->name;
        }
        out_modules[mod_index[mr->name]].functions.push_back(std::move(rf));
    }

    return !out_modules.empty();
}

bool PEReconstructor::validate_reconstructed_pe(const std::filesystem::path& pe_path, std::string& out_summary) {
    std::ifstream f(pe_path, std::ios::binary | std::ios::ate);
    if (!f.is_open()) {
        out_summary = "Cannot open reconstructed PE file.";
        return false;
    }
    uint64_t fsize = static_cast<uint64_t>(f.tellg());
    if (fsize < sizeof(IMAGE_DOS_HEADER) + 0x100) {
        out_summary = "File smaller than minimum PE headers.";
        return false;
    }
    std::vector<uint8_t> buf(static_cast<size_t>(std::min<uint64_t>(fsize, 128ULL * 1024ULL * 1024ULL)));
    f.seekg(0, std::ios::beg);
    f.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(buf.size()));

    IMAGE_DOS_HEADER dos{};
    std::memcpy(&dos, buf.data(), sizeof(dos));
    if (dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0 ||
        static_cast<size_t>(dos.e_lfanew) + 4 + sizeof(IMAGE_FILE_HEADER) > buf.size()) {
        out_summary = "Invalid DOS header or e_lfanew.";
        return false;
    }
    uint32_t sig = 0;
    std::memcpy(&sig, buf.data() + dos.e_lfanew, 4);
    if (sig != IMAGE_NT_SIGNATURE) {
        out_summary = "Invalid PE\\0\\0 signature.";
        return false;
    }

    IMAGE_FILE_HEADER fh{};
    std::memcpy(&fh, buf.data() + dos.e_lfanew + 4, sizeof(fh));
    size_t opt_off = static_cast<size_t>(dos.e_lfanew) + 4 + sizeof(IMAGE_FILE_HEADER);
    uint16_t magic = 0;
    std::memcpy(&magic, buf.data() + opt_off, 2);

    uint32_t ep_rva = 0, img_sz = 0;
    IMAGE_DATA_DIRECTORY imp_dir{};
    if (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC && opt_off + sizeof(IMAGE_OPTIONAL_HEADER64) <= buf.size()) {
        IMAGE_OPTIONAL_HEADER64 opt{};
        std::memcpy(&opt, buf.data() + opt_off, sizeof(opt));
        ep_rva = opt.AddressOfEntryPoint;
        img_sz = opt.SizeOfImage;
        imp_dir = opt.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    } else if (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC && opt_off + sizeof(IMAGE_OPTIONAL_HEADER32) <= buf.size()) {
        IMAGE_OPTIONAL_HEADER32 opt{};
        std::memcpy(&opt, buf.data() + opt_off, sizeof(opt));
        ep_rva = opt.AddressOfEntryPoint;
        img_sz = opt.SizeOfImage;
        imp_dir = opt.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    } else {
        out_summary = "Unsupported OptionalHeader magic.";
        return false;
    }

    size_t sec_off = opt_off + fh.SizeOfOptionalHeader;
    for (uint16_t i = 0; i < fh.NumberOfSections; ++i) {
        if (sec_off + (i + 1) * sizeof(IMAGE_SECTION_HEADER) > buf.size()) {
            out_summary = "Truncated SectionHeaders.";
            return false;
        }
        IMAGE_SECTION_HEADER sh{};
        std::memcpy(&sh, buf.data() + sec_off + i * sizeof(IMAGE_SECTION_HEADER), sizeof(sh));
        if (static_cast<uint64_t>(sh.PointerToRawData) + sh.SizeOfRawData > buf.size()) {
            out_summary = "Section exceeds file bounds.";
            return false;
        }
    }

    if (ep_rva >= img_sz && ep_rva != 0) {
        out_summary = "Entry point RVA exceeds SizeOfImage.";
        return false;
    }

    size_t dll_count = 0;
    if (imp_dir.VirtualAddress != 0 && imp_dir.VirtualAddress + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= buf.size()) {
        for (size_t i = 0; i < 512; ++i) {
            size_t off = imp_dir.VirtualAddress + i * sizeof(IMAGE_IMPORT_DESCRIPTOR);
            if (off + sizeof(IMAGE_IMPORT_DESCRIPTOR) > buf.size()) break;
            IMAGE_IMPORT_DESCRIPTOR iid{};
            std::memcpy(&iid, buf.data() + off, sizeof(iid));
            if (iid.Name == 0 && iid.FirstThunk == 0) break;
            dll_count++;
        }
    }

    out_summary = "Valid PE (" + std::to_string(fh.NumberOfSections) + " sections, " +
                  std::to_string(dll_count) + " rebuilt import DLLs, size " + std::to_string(buf.size()) + " bytes)";
    return true;
}

PEReconstructionResult PEReconstructor::reconstruct_from_process(
    void* hProcess_void,
    uint32_t pid,
    uint64_t base_address,
    const std::filesystem::path& output_pe_path,
    uint64_t custom_oep
) {
    PEReconstructionResult res;
    res.original_base = base_address;
    res.output_path = output_pe_path.string();
    HANDLE hProcess = static_cast<HANDLE>(hProcess_void);

    if (!hProcess || base_address == 0) {
        res.error_message = "Invalid process handle or base address.";
        return res;
    }

    // 1. Read PE Headers (first 0x1000 bytes minimum, expand up to SizeOfHeaders)
    std::vector<uint8_t> hdr_buf;
    size_t hdr_read = 0;
    if (!read_remote_memory_safe(hProcess, base_address, 0x1000, hdr_buf, hdr_read) ||
        hdr_buf.size() < sizeof(IMAGE_DOS_HEADER)) {
        res.error_message = "Failed to read PE DOS header from target memory.";
        return res;
    }

    IMAGE_DOS_HEADER dos{};
    std::memcpy(&dos, hdr_buf.data(), sizeof(dos));
    if (dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0 ||
        static_cast<size_t>(dos.e_lfanew) + sizeof(IMAGE_NT_HEADERS32) > hdr_buf.size()) {
        res.error_message = "Target memory at base address does not contain a valid PE header.";
        return res;
    }

    size_t nt_off = static_cast<size_t>(dos.e_lfanew);
    size_t opt_off = nt_off + 4 + sizeof(IMAGE_FILE_HEADER);
    IMAGE_FILE_HEADER fh{};
    std::memcpy(&fh, hdr_buf.data() + nt_off + 4, sizeof(fh));

    uint16_t opt_magic = 0;
    std::memcpy(&opt_magic, hdr_buf.data() + opt_off, 2);
    bool is64 = (opt_magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC);

    uint32_t sec_align = 0x1000;
    uint32_t file_align = 0x200;
    uint32_t size_of_headers = 0x1000;
    uint32_t size_of_image = 0;
    uint32_t ep_rva = 0;

    if (is64) {
        IMAGE_OPTIONAL_HEADER64 opt{};
        std::memcpy(&opt, hdr_buf.data() + opt_off, sizeof(opt));
        sec_align = opt.SectionAlignment ? opt.SectionAlignment : 0x1000;
        file_align = opt.FileAlignment ? opt.FileAlignment : 0x200;
        size_of_headers = opt.SizeOfHeaders ? opt.SizeOfHeaders : 0x1000;
        size_of_image = opt.SizeOfImage;
        ep_rva = opt.AddressOfEntryPoint;
    } else {
        IMAGE_OPTIONAL_HEADER32 opt{};
        std::memcpy(&opt, hdr_buf.data() + opt_off, sizeof(opt));
        sec_align = opt.SectionAlignment ? opt.SectionAlignment : 0x1000;
        file_align = opt.FileAlignment ? opt.FileAlignment : 0x200;
        size_of_headers = opt.SizeOfHeaders ? opt.SizeOfHeaders : 0x1000;
        size_of_image = opt.SizeOfImage;
        ep_rva = opt.AddressOfEntryPoint;
    }

    res.original_entry_point = ep_rva;
    if (size_of_headers > 0x1000 && size_of_headers <= 0x10000) {
        read_remote_memory_safe(hProcess, base_address, size_of_headers, hdr_buf, hdr_read);
    }

    // 2. OEP Candidates
    res.oep_candidates = find_oep_candidates(hProcess, pid, base_address, ep_rva);
    uint32_t effective_oep = ep_rva;
    if (custom_oep != 0) {
        effective_oep = (custom_oep > base_address)
            ? static_cast<uint32_t>(custom_oep - base_address)
            : static_cast<uint32_t>(custom_oep);
    } else if (!res.oep_candidates.empty() && ep_rva == 0) {
        effective_oep = res.oep_candidates.front().rva;
    }
    res.reconstructed_entry_point = effective_oep;

    // 3. Scan & Rebuild IAT
    scan_and_rebuild_iat(hProcess, pid, base_address, hdr_buf, is64,
                         res.reconstructed_imports, res.resolved_imports_count,
                         res.unresolved_imports_count, res.iat_scan_method, res.warnings);

    // 4. Parse original SectionHeaders and construct unmapped VA == FileOffset image
    size_t sec_hdr_off = opt_off + fh.SizeOfOptionalHeader;
    uint16_t orig_sec_count = std::min<uint16_t>(fh.NumberOfSections, 64);
    std::vector<IMAGE_SECTION_HEADER> orig_secs;
    uint32_t max_va_end = align_up(size_of_headers, sec_align);

    for (uint16_t i = 0; i < orig_sec_count; ++i) {
        if (sec_hdr_off + (i + 1) * sizeof(IMAGE_SECTION_HEADER) > hdr_buf.size()) break;
        IMAGE_SECTION_HEADER sh{};
        std::memcpy(&sh, hdr_buf.data() + sec_hdr_off + i * sizeof(sh), sizeof(sh));
        orig_secs.push_back(sh);
        uint32_t span = align_up(std::max<uint32_t>(sh.Misc.VirtualSize, sh.SizeOfRawData), sec_align);
        max_va_end = std::max<uint32_t>(max_va_end, sh.VirtualAddress + span);
    }
    max_va_end = std::max(max_va_end, align_up(size_of_image, sec_align));

    // Build .scylla import section payload
    uint32_t scylla_va = max_va_end;
    std::vector<uint8_t> scylla_data;
    uint32_t rebuilt_dir_size = 0;
    size_t ptr_size = is64 ? 8 : 4;

    if (!res.reconstructed_imports.empty()) {
        // Layout inside .scylla:
        // [IMAGE_IMPORT_DESCRIPTOR array (+ null terminator)]
        // [DLL ASCII names]
        // [OriginalFirstThunk ILT arrays per DLL]
        // [FirstThunk IAT arrays per DLL (so rebuilt PE always has valid contiguous IAT)]
        // [IMAGE_IMPORT_BY_NAME entries (2-byte Hint + ASCII + null + pad to even)]
        size_t num_mods = res.reconstructed_imports.size();
        uint32_t desc_bytes = static_cast<uint32_t>((num_mods + 1) * sizeof(IMAGE_IMPORT_DESCRIPTOR));
        rebuilt_dir_size = desc_bytes;
        scylla_data.resize(desc_bytes, 0);

        auto append_bytes = [&](const void* src, size_t len) -> uint32_t {
            uint32_t rva = scylla_va + static_cast<uint32_t>(scylla_data.size());
            const auto* b = reinterpret_cast<const uint8_t*>(src);
            scylla_data.insert(scylla_data.end(), b, b + len);
            return rva;
        };

        auto append_zeros = [&](size_t len) -> uint32_t {
            uint32_t rva = scylla_va + static_cast<uint32_t>(scylla_data.size());
            scylla_data.resize(scylla_data.size() + len, 0);
            return rva;
        };

        std::vector<IMAGE_IMPORT_DESCRIPTOR> descriptors(num_mods);
        for (size_t m = 0; m < num_mods; ++m) {
            auto& mod = res.reconstructed_imports[m];
            std::string dll = mod.module_name;
            descriptors[m].Name = append_bytes(dll.c_str(), dll.size() + 1);
            while (scylla_data.size() & 3) scylla_data.push_back(0);

            size_t fn_count = mod.functions.size();
            uint32_t oft_rva = append_zeros((fn_count + 1) * ptr_size);
            uint32_t ft_rva = append_zeros((fn_count + 1) * ptr_size);
            mod.original_first_thunk_rva = oft_rva;
            mod.first_thunk_rva = ft_rva;
            descriptors[m].OriginalFirstThunk = oft_rva;
            descriptors[m].FirstThunk = ft_rva;

            for (size_t k = 0; k < fn_count; ++k) {
                const auto& fn = mod.functions[k];
                uint64_t thunk_val = 0;
                if (fn.is_by_ordinal || !fn.resolved) {
                    uint16_t ord = fn.ordinal ? fn.ordinal : 1;
                    thunk_val = is64 ? (IMAGE_ORDINAL_FLAG64 | ord) : (IMAGE_ORDINAL_FLAG32 | ord);
                } else {
                    uint16_t hint = 0;
                    uint32_t ibn_rva = append_bytes(&hint, sizeof(hint));
                    append_bytes(fn.function_name.c_str(), fn.function_name.size() + 1);
                    if (scylla_data.size() & 1) scylla_data.push_back(0);
                    thunk_val = ibn_rva;
                }

                uint32_t oft_slot_off = (oft_rva - scylla_va) + static_cast<uint32_t>(k * ptr_size);
                uint32_t ft_slot_off = (ft_rva - scylla_va) + static_cast<uint32_t>(k * ptr_size);
                std::memcpy(scylla_data.data() + oft_slot_off, &thunk_val, ptr_size);
                std::memcpy(scylla_data.data() + ft_slot_off, &thunk_val, ptr_size);
            }
        }
        std::memcpy(scylla_data.data(), descriptors.data(), num_mods * sizeof(IMAGE_IMPORT_DESCRIPTOR));
    }

    uint32_t scylla_raw_sz = align_up(static_cast<uint32_t>(std::max<size_t>(scylla_data.size(), 0x200)), file_align);
    uint32_t scylla_virt_sz = align_up(scylla_raw_sz, sec_align);
    scylla_data.resize(scylla_raw_sz, 0);

    bool add_scylla_sec = !scylla_data.empty() &&
                          (sec_hdr_off + (orig_secs.size() + 1) * sizeof(IMAGE_SECTION_HEADER) <= size_of_headers);
    if (!scylla_data.empty() && !add_scylla_sec) {
        res.warnings.push_back("Insufficient header room to append .scylla section header; exporting IAT in JSON only.");
    }

    uint32_t total_out_size = add_scylla_sec ? (scylla_va + scylla_raw_sz) : max_va_end;
    std::vector<uint8_t> out_pe(total_out_size, 0);

    // Copy PE headers into offset 0
    std::memcpy(out_pe.data(), hdr_buf.data(), std::min(hdr_buf.size(), static_cast<size_t>(size_of_headers)));

    // Dump each original section page-by-page at RVA == FileOffset
    for (size_t i = 0; i < orig_secs.size(); ++i) {
        auto& sh = orig_secs[i];
        uint32_t copy_sz = std::max(sh.Misc.VirtualSize, sh.SizeOfRawData);
        if (copy_sz == 0) copy_sz = sec_align;
        copy_sz = align_up(copy_sz, file_align);
        if (static_cast<uint64_t>(sh.VirtualAddress) + copy_sz > total_out_size) {
            copy_sz = total_out_size > sh.VirtualAddress ? (total_out_size - sh.VirtualAddress) : 0;
        }

        SectionReconstructionInfo sinfo;
        char nm[9]{};
        std::memcpy(nm, sh.Name, 8);
        sinfo.name = nm;
        sinfo.virtual_address = sh.VirtualAddress;
        sinfo.virtual_size = sh.Misc.VirtualSize;
        sinfo.raw_address = sh.VirtualAddress; // RVA == FileOffset unmapped layout
        sinfo.raw_size = copy_sz;
        sinfo.characteristics = sh.Characteristics;

        if (copy_sz > 0) {
            std::vector<uint8_t> sec_mem;
            size_t got = 0;
            read_remote_memory_safe(hProcess, base_address + sh.VirtualAddress, copy_sz, sec_mem, got);
            std::memcpy(out_pe.data() + sh.VirtualAddress, sec_mem.data(), copy_sz);
            sinfo.bytes_read = got;
            sinfo.partial_read = (got < copy_sz);
            sinfo.valid = (got > 0);
        }

        // Rewrite section header in out_pe with PointerToRawData = VirtualAddress & SizeOfRawData = copy_sz
        IMAGE_SECTION_HEADER fixed_sh = sh;
        fixed_sh.PointerToRawData = sh.VirtualAddress;
        fixed_sh.SizeOfRawData = copy_sz;
        if (fixed_sh.Misc.VirtualSize == 0) fixed_sh.Misc.VirtualSize = copy_sz;
        std::memcpy(out_pe.data() + sec_hdr_off + i * sizeof(IMAGE_SECTION_HEADER), &fixed_sh, sizeof(fixed_sh));

        res.sections.push_back(std::move(sinfo));
        res.total_sections_reconstructed++;
    }

    // Write .scylla section & update NT headers
    if (add_scylla_sec) {
        std::memcpy(out_pe.data() + scylla_va, scylla_data.data(), scylla_data.size());

        IMAGE_SECTION_HEADER scy_sh{};
        std::memcpy(scy_sh.Name, ".scylla\0", 8);
        scy_sh.Misc.VirtualSize = static_cast<uint32_t>(rebuilt_dir_size ? scylla_data.size() : 0x200);
        scy_sh.VirtualAddress = scylla_va;
        scy_sh.SizeOfRawData = scylla_raw_sz;
        scy_sh.PointerToRawData = scylla_va;
        scy_sh.Characteristics = IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_CNT_INITIALIZED_DATA;
        std::memcpy(out_pe.data() + sec_hdr_off + orig_secs.size() * sizeof(IMAGE_SECTION_HEADER), &scy_sh, sizeof(scy_sh));

        SectionReconstructionInfo sinfo;
        sinfo.name = ".scylla";
        sinfo.virtual_address = scylla_va;
        sinfo.virtual_size = scy_sh.Misc.VirtualSize;
        sinfo.raw_address = scylla_va;
        sinfo.raw_size = scylla_raw_sz;
        sinfo.characteristics = scy_sh.Characteristics;
        sinfo.bytes_read = scylla_raw_sz;
        sinfo.valid = true;
        res.sections.push_back(std::move(sinfo));
        res.total_sections_reconstructed++;

        // Increment NumberOfSections
        IMAGE_FILE_HEADER fixed_fh = fh;
        fixed_fh.NumberOfSections = static_cast<uint16_t>(orig_secs.size() + 1);
        std::memcpy(out_pe.data() + nt_off + 4, &fixed_fh, sizeof(fixed_fh));

        res.rebuilt_import_dir_rva = scylla_va;
        res.rebuilt_import_dir_size = rebuilt_dir_size;
    }

    // Patch OptionalHeader: ImageBase, AddressOfEntryPoint, SizeOfImage, ImportDirectory
    if (is64) {
        IMAGE_OPTIONAL_HEADER64 opt{};
        std::memcpy(&opt, out_pe.data() + opt_off, sizeof(opt));
        opt.ImageBase = base_address;
        opt.AddressOfEntryPoint = effective_oep;
        if (add_scylla_sec) {
            opt.SizeOfImage = scylla_va + scylla_virt_sz;
            if (opt.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_IMPORT) {
                opt.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress = scylla_va;
                opt.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size = rebuilt_dir_size;
            }
        }
        std::memcpy(out_pe.data() + opt_off, &opt, sizeof(opt));
    } else {
        IMAGE_OPTIONAL_HEADER32 opt{};
        std::memcpy(&opt, out_pe.data() + opt_off, sizeof(opt));
        opt.ImageBase = static_cast<uint32_t>(base_address);
        opt.AddressOfEntryPoint = effective_oep;
        if (add_scylla_sec) {
            opt.SizeOfImage = scylla_va + scylla_virt_sz;
            if (opt.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_IMPORT) {
                opt.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress = scylla_va;
                opt.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size = rebuilt_dir_size;
            }
        }
        std::memcpy(out_pe.data() + opt_off, &opt, sizeof(opt));
    }

    if (output_pe_path.has_parent_path()) {
        std::filesystem::create_directories(output_pe_path.parent_path());
    }
    std::ofstream out_f(output_pe_path, std::ios::binary);
    if (!out_f.is_open()) {
        res.error_message = "Failed to open output file for writing reconstructed PE.";
        return res;
    }
    out_f.write(reinterpret_cast<const char*>(out_pe.data()), static_cast<std::streamsize>(out_pe.size()));
    out_f.close();

    res.pe_valid = validate_reconstructed_pe(output_pe_path, res.validation_summary);
    res.success = res.pe_valid;
    return res;
}

bool PEReconstructor::export_reconstruction_report_json(
    const PEReconstructionResult& rec,
    const std::filesystem::path& json_path
) {
    std::ostringstream ss;
    ss << "{\n";
    ss << "  \"success\": " << (rec.success ? "true" : "false") << ",\n";
    ss << "  \"pe_valid\": " << (rec.pe_valid ? "true" : "false") << ",\n";
    ss << "  \"validation_summary\": \"" << utils::json_escape(rec.validation_summary) << "\",\n";
    ss << "  \"output_path\": \"" << utils::json_escape(rec.output_path) << "\",\n";
    ss << "  \"original_base\": \"" << utils::to_hex(rec.original_base, 16) << "\",\n";
    ss << "  \"original_entry_point_rva\": \"" << utils::to_hex(rec.original_entry_point, 8) << "\",\n";
    ss << "  \"reconstructed_entry_point_rva\": \"" << utils::to_hex(rec.reconstructed_entry_point, 8) << "\",\n";
    ss << "  \"iat_scan_method\": \"" << utils::json_escape(rec.iat_scan_method) << "\",\n";
    ss << "  \"rebuilt_import_dir_rva\": \"" << utils::to_hex(rec.rebuilt_import_dir_rva, 8) << "\",\n";
    ss << "  \"resolved_imports_count\": " << rec.resolved_imports_count << ",\n";
    ss << "  \"unresolved_imports_count\": " << rec.unresolved_imports_count << ",\n";
    ss << "  \"sections\": [\n";
    for (size_t i = 0; i < rec.sections.size(); ++i) {
        const auto& s = rec.sections[i];
        ss << "    {\"name\": \"" << utils::json_escape(s.name) << "\", "
           << "\"rva\": \"" << utils::to_hex(s.virtual_address, 8) << "\", "
           << "\"raw_size\": " << s.raw_size << ", "
           << "\"bytes_read\": " << s.bytes_read << ", "
           << "\"partial_read\": " << (s.partial_read ? "true" : "false") << "}"
           << (i + 1 < rec.sections.size() ? "," : "") << "\n";
    }
    ss << "  ],\n  \"oep_candidates\": [\n";
    for (size_t i = 0; i < rec.oep_candidates.size(); ++i) {
        const auto& o = rec.oep_candidates[i];
        ss << "    {\"rva\": \"" << utils::to_hex(o.rva, 8) << "\", \"confidence\": " << o.confidence
           << ", \"reason\": \"" << utils::json_escape(o.reason) << "\"}"
           << (i + 1 < rec.oep_candidates.size() ? "," : "") << "\n";
    }
    ss << "  ],\n  \"reconstructed_imports\": [\n";
    for (size_t i = 0; i < rec.reconstructed_imports.size(); ++i) {
        const auto& m = rec.reconstructed_imports[i];
        ss << "    {\"module\": \"" << utils::json_escape(m.module_name) << "\", "
           << "\"first_thunk_rva\": \"" << utils::to_hex(m.first_thunk_rva, 8) << "\", "
           << "\"functions\": [";
        for (size_t k = 0; k < m.functions.size(); ++k) {
            if (k > 0) ss << ", ";
            ss << "{\"name\": \"" << utils::json_escape(m.functions[k].function_name)
               << "\", \"iat_rva\": \"" << utils::to_hex(m.functions[k].iat_rva, 8)
               << "\", \"resolved\": " << (m.functions[k].resolved ? "true" : "false") << "}";
        }
        ss << "]}" << (i + 1 < rec.reconstructed_imports.size() ? "," : "") << "\n";
    }
    ss << "  ]\n}\n";
    return utils::write_file(json_path, ss.str());
}

} // namespace decomp
