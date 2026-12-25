#include "pe_analyzer.hpp"
#include "anti_tamper_analyzer.hpp"
#include "utils.hpp"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <fstream>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

namespace decomp {

namespace {

template <typename T>
bool read_struct(const std::vector<uint8_t>& buf, size_t offset, T& out) {
    if (offset > buf.size() || sizeof(T) > buf.size() - offset) return false;
    std::memcpy(&out, buf.data() + offset, sizeof(T));
    return true;
}

std::string read_cstr(const std::vector<uint8_t>& buf, size_t offset, size_t max_len = 512) {
    if (offset >= buf.size()) return "";
    size_t limit = std::min(buf.size() - offset, max_len);
    std::string out;
    out.reserve(64);
    for (size_t i = 0; i < limit; ++i) {
        char c = static_cast<char>(buf[offset + i]);
        if (c == '\0') break;
        if (static_cast<unsigned char>(c) >= 0x20 && static_cast<unsigned char>(c) < 0x7F) {
            out.push_back(c);
        } else {
            break;
        }
    }
    return out;
}

uint32_t rva_to_offset(uint32_t rva, uint32_t size_of_headers,
                       const std::vector<PESectionInfo>& sections, size_t file_size) {
    if (rva < size_of_headers && rva < file_size) {
        return rva;
    }
    for (const auto& s : sections) {
        uint32_t span = std::max(s.virtual_size, s.raw_data_size);
        if (rva >= s.virtual_address && rva < s.virtual_address + span) {
            uint32_t delta = rva - s.virtual_address;
            if (delta < s.raw_data_size && static_cast<uint64_t>(s.raw_data_ptr) + delta < file_size) {
                return s.raw_data_ptr + delta;
            }
            return UINT32_MAX;
        }
    }
    return UINT32_MAX;
}

std::string sec_perms_str(uint32_t c) {
    std::string p;
    if (c & IMAGE_SCN_MEM_READ) p += "R";
    if (c & IMAGE_SCN_MEM_WRITE) p += "W";
    if (c & IMAGE_SCN_MEM_EXECUTE) p += "X";
    return p.empty() ? "NONE" : p;
}

std::string subsystem_str(uint16_t s) {
    switch (s) {
        case IMAGE_SUBSYSTEM_NATIVE: return "Native (Driver)";
        case IMAGE_SUBSYSTEM_WINDOWS_GUI: return "Windows GUI";
        case IMAGE_SUBSYSTEM_WINDOWS_CUI: return "Windows Console (CUI)";
        case IMAGE_SUBSYSTEM_POSIX_CUI: return "POSIX CUI";
        case IMAGE_SUBSYSTEM_EFI_APPLICATION: return "EFI Application";
        case IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER: return "EFI Boot Driver";
        case IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER: return "EFI Runtime Driver";
        default: return "Subsystem (" + std::to_string(s) + ")";
    }
}

std::string format_utc_timestamp(uint32_t ts) {
    if (ts == 0) return "1970-01-01 00:00:00 UTC (Zeroed)";
    time_t t = static_cast<time_t>(ts);
    std::tm tm_utc{};
#ifdef _WIN32
    if (gmtime_s(&tm_utc, &t) != 0) return utils::to_hex(ts, 8);
#else
    if (!gmtime_r(&t, &tm_utc)) return utils::to_hex(ts, 8);
#endif
    char buf[40]{};
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02d %02d:%02d:%02d UTC",
                  tm_utc.tm_year + 1900, tm_utc.tm_mon + 1, tm_utc.tm_mday,
                  tm_utc.tm_hour, tm_utc.tm_min, tm_utc.tm_sec);
    return std::string(buf);
}

bool detect_rich_header(const std::vector<uint8_t>& buf, uint32_t e_lfanew) {
    size_t start = 0x40;
    size_t limit = std::min<size_t>(e_lfanew, buf.size());
    if (limit <= start + 16) return false;

    for (size_t off = start; off + 8 <= limit; off += 4) {
        if (buf[off] == 'R' && buf[off + 1] == 'i' && buf[off + 2] == 'c' && buf[off + 3] == 'h') {
            uint32_t xor_key = 0;
            std::memcpy(&xor_key, buf.data() + off + 4, sizeof(xor_key));
            // Verify XORed 'DanS' signature (0x536E6144) appears prior to 'Rich'
            for (size_t back = start; back + 4 <= off; back += 4) {
                uint32_t dw = 0;
                std::memcpy(&dw, buf.data() + back, sizeof(dw));
                if ((dw ^ xor_key) == 0x536E6144U) {
                    return true;
                }
            }
        }
    }
    return false;
}

void verify_authenticode(const std::filesystem::path& pe_path, PEAnalysisResult& res) {
    std::wstring wpath = pe_path.wstring();

    WINTRUST_FILE_INFO file_info{};
    file_info.cbStruct = sizeof(file_info);
    file_info.pcwszFilePath = wpath.c_str();

    WINTRUST_DATA wt{};
    wt.cbStruct = sizeof(wt);
    wt.dwUIChoice = WTD_UI_NONE;
    wt.fdwRevocationChecks = WTD_REVOKE_NONE;
    wt.dwUnionChoice = WTD_CHOICE_FILE;
    wt.dwStateAction = WTD_STATEACTION_VERIFY;
    wt.dwProvFlags = WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL;
    wt.pFile = &file_info;

    GUID policy_guid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    LONG status = WinVerifyTrust(nullptr, &policy_guid, &wt);

    wt.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &policy_guid, &wt);

    if (status == ERROR_SUCCESS) {
        res.is_signed = true;
        res.signature_status = "Valid Embedded Signature";
    } else if (status == static_cast<LONG>(TRUST_E_NOSIGNATURE)) {
        DWORD last_err = GetLastError();
        res.is_signed = false;
        if (last_err == static_cast<DWORD>(TRUST_E_NOSIGNATURE) ||
            last_err == static_cast<DWORD>(TRUST_E_SUBJECT_FORM_UNKNOWN) ||
            last_err == static_cast<DWORD>(TRUST_E_PROVIDER_UNKNOWN)) {
            res.signature_status = "Unsigned";
        } else {
            res.signature_status = "Signature Error (" + utils::to_hex(static_cast<uint32_t>(last_err), 8) + ")";
        }
    } else if (status == static_cast<LONG>(TRUST_E_EXPLICIT_DISTRUST)) {
        res.is_signed = true;
        res.signature_status = "Explicitly Distrusted";
    } else if (status == static_cast<LONG>(TRUST_E_SUBJECT_NOT_TRUSTED) ||
               status == static_cast<LONG>(CERT_E_EXPIRED) ||
               status == static_cast<LONG>(CRYPT_E_SECURITY_SETTINGS)) {
        res.is_signed = true;
        res.signature_status = "Signed (Untrusted / Expired / Catalog mismatch)";
    } else {
        res.is_signed = false;
        res.signature_status = "Verification Status " + utils::to_hex(static_cast<uint32_t>(status), 8);
    }

    // Extract embedded signer name via CryptQueryObject
    HCERTSTORE hStore = nullptr;
    HCRYPTMSG hMsg = nullptr;
    DWORD encoding = 0, content_type = 0, format_type = 0;
    if (CryptQueryObject(CERT_QUERY_OBJECT_FILE, wpath.c_str(),
                         CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
                         CERT_QUERY_FORMAT_FLAG_BINARY,
                         0, &encoding, &content_type, &format_type,
                         &hStore, &hMsg, nullptr)) {
        if (hMsg && hStore) {
            DWORD signer_size = 0;
            if (CryptMsgGetParam(hMsg, CMSG_SIGNER_INFO_PARAM, 0, nullptr, &signer_size) && signer_size > 0) {
                std::vector<uint8_t> signer_buf(signer_size);
                if (CryptMsgGetParam(hMsg, CMSG_SIGNER_INFO_PARAM, 0, signer_buf.data(), &signer_size)) {
                    auto* pSigner = reinterpret_cast<PCMSG_SIGNER_INFO>(signer_buf.data());
                    CERT_INFO ci{};
                    ci.Issuer = pSigner->Issuer;
                    ci.SerialNumber = pSigner->SerialNumber;
                    PCCERT_CONTEXT pCert = CertFindCertificateInStore(
                        hStore, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CERT_FIND_SUBJECT_CERT, &ci, nullptr);
                    if (pCert) {
                        wchar_t name_buf[256]{};
                        if (CertGetNameStringW(pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, name_buf, 256) > 1) {
                            res.signature_signer = utils::wide_to_utf8(name_buf);
                            res.is_signed = true;
                        }
                        CertFreeCertificateContext(pCert);
                    }
                }
            }
        }
        if (hStore) CertCloseStore(hStore, 0);
        if (hMsg) CryptMsgClose(hMsg);
    }
}

void detect_packers(const std::vector<uint8_t>& buf, PEAnalysisResult& res) {
    auto add_match = [&](const std::string& m) {
        if (std::find(res.packer_matches.begin(), res.packer_matches.end(), m) == res.packer_matches.end()) {
            res.packer_matches.push_back(m);
        }
    };

    for (const auto& s : res.sections) {
        std::string low = utils::to_lower(s.name);
        if (low.find("upx") != std::string::npos) add_match("UPX Packer (" + s.name + ")");
        if (low.find("vmp") != std::string::npos) add_match("VMProtect (" + s.name + ")");
        if (low.find("themida") != std::string::npos) add_match("Themida / WinLicense (" + s.name + ")");
        if (low.find("aspack") != std::string::npos || low == ".adata") add_match("ASPack (" + s.name + ")");
        if (low.find("mpress") != std::string::npos) add_match("MPRESS (" + s.name + ")");
        if (low.find("enigma") != std::string::npos) add_match("Enigma Protector (" + s.name + ")");
        if (low.find("petite") != std::string::npos) add_match("Petite (" + s.name + ")");
    }

    // Check magic signatures anywhere in headers/first 4KB or overlay
    auto contains_seq = [&](const char* needle, size_t len, size_t max_scan) {
        size_t lim = std::min(buf.size(), max_scan);
        if (lim < len) return false;
        for (size_t i = 0; i <= lim - len; ++i) {
            if (std::memcmp(buf.data() + i, needle, len) == 0) return true;
        }
        return false;
    };

    if (contains_seq("UPX!", 4, std::min<size_t>(buf.size(), 65536))) {
        add_match("UPX! Magic Header");
    }
    if (res.has_overlay && buf.size() >= 64) {
        // Check end of file for PyInstaller MEI signature or Inno Setup
        size_t tail_start = buf.size() > 4096 ? buf.size() - 4096 : 0;
        for (size_t i = tail_start; i + 8 <= buf.size(); ++i) {
            if (std::memcmp(buf.data() + i, "MEI\014\013\012\013\016", 8) == 0) {
                add_match("PyInstaller Archive (MEI cookie)");
                break;
            }
        }
    }

    for (const auto& s : res.extracted_strings) {
        if (s.find("This executable was created with an evaluation version of Themida") != std::string::npos) {
            add_match("Themida Evaluation Banner");
        } else if (s.find("PyInstaller") != std::string::npos) {
            add_match("PyInstaller Runtime Indicator");
        }
    }
}

} // namespace

double PEAnalyzer::calculate_entropy(const uint8_t* data, size_t size) {
    if (!data || size == 0) return 0.0;
    std::array<size_t, 256> counts{};
    for (size_t i = 0; i < size; ++i) {
        counts[data[i]]++;
    }
    double entropy = 0.0;
    double dsize = static_cast<double>(size);
    for (size_t c : counts) {
        if (c == 0) continue;
        double p = static_cast<double>(c) / dsize;
        entropy -= p * std::log2(p);
    }
    return entropy;
}

bool PEAnalyzer::analyze_pe_file(const std::filesystem::path& pe_path, PEAnalysisResult& out_result) {
    out_result = PEAnalysisResult{};
    out_result.file_path = pe_path.string();

    std::error_code ec;
    if (!std::filesystem::exists(pe_path, ec)) return false;

    std::ifstream f(pe_path, std::ios::binary | std::ios::ate);
    if (!f.is_open()) return false;
    std::streamsize sz = f.tellg();
    if (sz <= 0) return false;
    out_result.file_size_bytes = static_cast<uint64_t>(sz);

    // Cap raw RAM read at 128 MB to remain safe on giant overlays/installers
    size_t load_size = static_cast<size_t>(std::min<uint64_t>(out_result.file_size_bytes, 128ULL * 1024ULL * 1024ULL));
    std::vector<uint8_t> buf(load_size);
    f.seekg(0, std::ios::beg);
    f.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(load_size));
    f.close();

    out_result.sha256_hash = utils::calculate_sha256_file(pe_path);

    IMAGE_DOS_HEADER dos{};
    if (!read_struct(buf, 0, dos) || dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0) {
        return false;
    }

    uint32_t nt_off = static_cast<uint32_t>(dos.e_lfanew);
    uint32_t pe_sig = 0;
    if (!read_struct(buf, nt_off, pe_sig) || pe_sig != IMAGE_NT_SIGNATURE) {
        return false;
    }

    IMAGE_FILE_HEADER fh{};
    if (!read_struct(buf, nt_off + 4, fh)) return false;

    out_result.time_date_stamp = fh.TimeDateStamp;
    out_result.timestamp_str = format_utc_timestamp(fh.TimeDateStamp);
    out_result.rich_header_present = detect_rich_header(buf, nt_off);

    size_t opt_off = nt_off + 4 + sizeof(IMAGE_FILE_HEADER);
    uint16_t opt_magic = 0;
    if (!read_struct(buf, opt_off, opt_magic)) return false;

    bool is64 = false;
    IMAGE_DATA_DIRECTORY data_dirs[IMAGE_NUMBEROF_DIRECTORY_ENTRIES]{};

    if (opt_magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        IMAGE_OPTIONAL_HEADER64 opt{};
        if (!read_struct(buf, opt_off, opt)) return false;
        is64 = true;
        out_result.architecture = (fh.Machine == IMAGE_FILE_MACHINE_ARM64) ? "ARM64" : "x64 (AMD64)";
        out_result.image_base = opt.ImageBase;
        out_result.entry_point_rva = opt.AddressOfEntryPoint;
        out_result.size_of_image = opt.SizeOfImage;
        out_result.size_of_headers = opt.SizeOfHeaders;
        out_result.subsystem = subsystem_str(opt.Subsystem);
        out_result.dll_characteristics = opt.DllCharacteristics;
        uint32_t num_dirs = std::min<uint32_t>(opt.NumberOfRvaAndSizes, IMAGE_NUMBEROF_DIRECTORY_ENTRIES);
        for (uint32_t i = 0; i < num_dirs; ++i) data_dirs[i] = opt.DataDirectory[i];
    } else if (opt_magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        IMAGE_OPTIONAL_HEADER32 opt{};
        if (!read_struct(buf, opt_off, opt)) return false;
        is64 = false;
        out_result.architecture = "x86 (i386)";
        out_result.image_base = opt.ImageBase;
        out_result.entry_point_rva = opt.AddressOfEntryPoint;
        out_result.size_of_image = opt.SizeOfImage;
        out_result.size_of_headers = opt.SizeOfHeaders;
        out_result.subsystem = subsystem_str(opt.Subsystem);
        out_result.dll_characteristics = opt.DllCharacteristics;
        uint32_t num_dirs = std::min<uint32_t>(opt.NumberOfRvaAndSizes, IMAGE_NUMBEROF_DIRECTORY_ENTRIES);
        for (uint32_t i = 0; i < num_dirs; ++i) data_dirs[i] = opt.DataDirectory[i];
    } else {
        return false;
    }

    out_result.has_aslr = (out_result.dll_characteristics & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE) != 0;
    out_result.has_dep = (out_result.dll_characteristics & IMAGE_DLLCHARACTERISTICS_NX_COMPAT) != 0;
    out_result.has_cfg = (out_result.dll_characteristics & IMAGE_DLLCHARACTERISTICS_GUARD_CF) != 0;
    out_result.has_seh = (out_result.dll_characteristics & IMAGE_DLLCHARACTERISTICS_NO_SEH) == 0;
    out_result.is_valid_pe = true;
    out_result.is_dotnet = (data_dirs[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR].VirtualAddress != 0 &&
                            data_dirs[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR].Size > 0);

    // 1. Parse Sections + Overlay calculation
    size_t sec_off = opt_off + fh.SizeOfOptionalHeader;
    uint64_t max_raw_end = out_result.size_of_headers;
    for (uint16_t i = 0; i < fh.NumberOfSections && i < 128; ++i) {
        IMAGE_SECTION_HEADER sh{};
        if (!read_struct(buf, sec_off + i * sizeof(IMAGE_SECTION_HEADER), sh)) break;

        PESectionInfo psi;
        char name_buf[9]{};
        std::memcpy(name_buf, sh.Name, 8);
        psi.name = name_buf;
        psi.virtual_address = sh.VirtualAddress;
        psi.virtual_size = sh.Misc.VirtualSize;
        psi.raw_data_size = sh.SizeOfRawData;
        psi.raw_data_ptr = sh.PointerToRawData;
        psi.characteristics = sh.Characteristics;
        psi.permissions = sec_perms_str(sh.Characteristics);

        if (sh.PointerToRawData < buf.size() && sh.SizeOfRawData > 0) {
            size_t avail = std::min<size_t>(sh.SizeOfRawData, buf.size() - sh.PointerToRawData);
            psi.entropy = calculate_entropy(buf.data() + sh.PointerToRawData, avail);
        }

        uint64_t end_raw = static_cast<uint64_t>(sh.PointerToRawData) + sh.SizeOfRawData;
        if (end_raw > max_raw_end && end_raw <= out_result.file_size_bytes) {
            max_raw_end = end_raw;
        }
        out_result.sections.push_back(std::move(psi));
    }

    if (out_result.file_size_bytes > max_raw_end && max_raw_end > 0) {
        out_result.has_overlay = true;
        out_result.overlay_offset = max_raw_end;
        out_result.overlay_size = out_result.file_size_bytes - max_raw_end;
        if (max_raw_end < buf.size()) {
            size_t avail = std::min<size_t>(out_result.overlay_size, buf.size() - static_cast<size_t>(max_raw_end));
            out_result.overlay_entropy = calculate_entropy(buf.data() + static_cast<size_t>(max_raw_end), avail);
        }
    }

    // 2. Parse Imports + compute Mandiant Imphash
    std::string imphash_chain;
    auto imp_dir = data_dirs[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (imp_dir.VirtualAddress != 0) {
        uint32_t imp_off = rva_to_offset(imp_dir.VirtualAddress, out_result.size_of_headers, out_result.sections, buf.size());
        if (imp_off != UINT32_MAX) {
            for (size_t idx = 0; idx < 4096; ++idx) {
                IMAGE_IMPORT_DESCRIPTOR iid{};
                if (!read_struct(buf, imp_off + idx * sizeof(iid), iid)) break;
                if (iid.Name == 0 && iid.FirstThunk == 0) break;

                uint32_t name_off = rva_to_offset(iid.Name, out_result.size_of_headers, out_result.sections, buf.size());
                std::string dll_name = (name_off != UINT32_MAX) ? read_cstr(buf, name_off, 256) : "";
                if (dll_name.empty()) continue;

                PEImportItem item;
                item.module_name = dll_name;

                std::string dll_stem = utils::to_lower(dll_name);
                for (const char* ext : {".dll", ".ocx", ".sys"}) {
                    if (utils::ends_with(dll_stem, ext)) {
                        dll_stem.resize(dll_stem.size() - std::strlen(ext));
                        break;
                    }
                }

                uint32_t thunk_rva = iid.OriginalFirstThunk ? iid.OriginalFirstThunk : iid.FirstThunk;
                uint32_t thunk_off = rva_to_offset(thunk_rva, out_result.size_of_headers, out_result.sections, buf.size());
                if (thunk_off != UINT32_MAX) {
                    size_t step = is64 ? 8 : 4;
                    for (size_t t = 0; t < 8192; ++t) {
                        uint64_t val = 0;
                        if (is64) {
                            if (!read_struct(buf, thunk_off + t * step, val)) break;
                            if (val == 0) break;
                            if (val & IMAGE_ORDINAL_FLAG64) {
                                std::string ord_s = "ord" + std::to_string(val & 0xFFFFULL);
                                item.functions.push_back(ord_s);
                                if (!imphash_chain.empty()) imphash_chain += ",";
                                imphash_chain += dll_stem + "." + ord_s;
                                continue;
                            }
                        } else {
                            uint32_t val32 = 0;
                            if (!read_struct(buf, thunk_off + t * step, val32)) break;
                            if (val32 == 0) break;
                            val = val32;
                            if (val32 & IMAGE_ORDINAL_FLAG32) {
                                std::string ord_s = "ord" + std::to_string(val32 & 0xFFFFU);
                                item.functions.push_back(ord_s);
                                if (!imphash_chain.empty()) imphash_chain += ",";
                                imphash_chain += dll_stem + "." + ord_s;
                                continue;
                            }
                        }

                        uint32_t ibn_off = rva_to_offset(static_cast<uint32_t>(val & 0xFFFFFFFFULL),
                                                         out_result.size_of_headers, out_result.sections, buf.size());
                        if (ibn_off != UINT32_MAX && ibn_off + 2 < buf.size()) {
                            std::string fn = read_cstr(buf, ibn_off + 2, 256);
                            if (!fn.empty()) {
                                item.functions.push_back(fn);
                                if (!imphash_chain.empty()) imphash_chain += ",";
                                imphash_chain += dll_stem + "." + utils::to_lower(fn);
                            }
                        }
                    }
                }
                out_result.imports.push_back(std::move(item));
            }
        }
    }
    if (!imphash_chain.empty()) {
        out_result.imphash = utils::calculate_md5_bytes(
            reinterpret_cast<const uint8_t*>(imphash_chain.data()), imphash_chain.size());
    }

    // 3. Parse Exports (unlimited up to 65536, handles ordinal-only & forwarded exports)
    auto exp_dir = data_dirs[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (exp_dir.VirtualAddress != 0) {
        uint32_t exp_off = rva_to_offset(exp_dir.VirtualAddress, out_result.size_of_headers, out_result.sections, buf.size());
        IMAGE_EXPORT_DIRECTORY ied{};
        if (exp_off != UINT32_MAX && read_struct(buf, exp_off, ied)) {
            uint32_t funcs_off = rva_to_offset(ied.AddressOfFunctions, out_result.size_of_headers, out_result.sections, buf.size());
            uint32_t names_off = rva_to_offset(ied.AddressOfNames, out_result.size_of_headers, out_result.sections, buf.size());
            uint32_t ords_off = rva_to_offset(ied.AddressOfNameOrdinals, out_result.size_of_headers, out_result.sections, buf.size());

            std::unordered_map<uint32_t, std::string> name_by_index;
            if (names_off != UINT32_MAX && ords_off != UINT32_MAX) {
                uint32_t n_names = std::min<uint32_t>(ied.NumberOfNames, 65536);
                for (uint32_t i = 0; i < n_names; ++i) {
                    uint32_t name_rva = 0;
                    uint16_t ord_idx = 0;
                    if (!read_struct(buf, names_off + i * 4, name_rva) ||
                        !read_struct(buf, ords_off + i * 2, ord_idx)) {
                        break;
                    }
                    uint32_t s_off = rva_to_offset(name_rva, out_result.size_of_headers, out_result.sections, buf.size());
                    if (s_off != UINT32_MAX) {
                        name_by_index[ord_idx] = read_cstr(buf, s_off, 256);
                    }
                }
            }

            if (funcs_off != UINT32_MAX) {
                uint32_t n_funcs = std::min<uint32_t>(ied.NumberOfFunctions, 65536);
                for (uint32_t i = 0; i < n_funcs; ++i) {
                    uint32_t fn_rva = 0;
                    if (!read_struct(buf, funcs_off + i * 4, fn_rva)) break;
                    if (fn_rva == 0) continue;

                    PEExportItem ex;
                    ex.ordinal = ied.Base + i;
                    ex.rva = fn_rva;
                    auto it = name_by_index.find(i);
                    ex.function_name = (it != name_by_index.end() && !it->second.empty())
                                           ? it->second
                                           : ("Ordinal_" + std::to_string(ex.ordinal));

                    if (exp_dir.Size > 0 && fn_rva >= exp_dir.VirtualAddress &&
                        fn_rva < exp_dir.VirtualAddress + exp_dir.Size) {
                        ex.is_forwarded = true;
                        uint32_t fwd_off = rva_to_offset(fn_rva, out_result.size_of_headers, out_result.sections, buf.size());
                        if (fwd_off != UINT32_MAX) {
                            ex.forward_target = read_cstr(buf, fwd_off, 256);
                        }
                    }
                    out_result.exports.push_back(std::move(ex));
                }
            }
        }
    }

    // 4. Parse TLS Callbacks
    auto tls_dir = data_dirs[IMAGE_DIRECTORY_ENTRY_TLS];
    if (tls_dir.VirtualAddress != 0) {
        uint32_t tls_off = rva_to_offset(tls_dir.VirtualAddress, out_result.size_of_headers, out_result.sections, buf.size());
        if (tls_off != UINT32_MAX) {
            uint64_t cb_va = 0;
            if (is64) {
                IMAGE_TLS_DIRECTORY64 tls{};
                if (read_struct(buf, tls_off, tls)) cb_va = tls.AddressOfCallBacks;
            } else {
                IMAGE_TLS_DIRECTORY32 tls{};
                if (read_struct(buf, tls_off, tls)) cb_va = tls.AddressOfCallBacks;
            }
            if (cb_va >= out_result.image_base && cb_va < out_result.image_base + out_result.size_of_image) {
                uint32_t cb_rva = static_cast<uint32_t>(cb_va - out_result.image_base);
                uint32_t cb_off = rva_to_offset(cb_rva, out_result.size_of_headers, out_result.sections, buf.size());
                if (cb_off != UINT32_MAX) {
                    for (size_t i = 0; i < 64; ++i) {
                        uint64_t fn_va = 0;
                        if (is64) {
                            if (!read_struct(buf, cb_off + i * 8, fn_va) || fn_va == 0) break;
                        } else {
                            uint32_t fn32 = 0;
                            if (!read_struct(buf, cb_off + i * 4, fn32) || fn32 == 0) break;
                            fn_va = fn32;
                        }
                        out_result.tls_callbacks.push_back(fn_va);
                    }
                }
            }
        }
    }

    // 5. Parse Debug Directory -> PDB Path
    auto dbg_dir = data_dirs[IMAGE_DIRECTORY_ENTRY_DEBUG];
    if (dbg_dir.VirtualAddress != 0 && dbg_dir.Size >= sizeof(IMAGE_DEBUG_DIRECTORY)) {
        uint32_t dbg_off = rva_to_offset(dbg_dir.VirtualAddress, out_result.size_of_headers, out_result.sections, buf.size());
        if (dbg_off != UINT32_MAX) {
            uint32_t cnt = std::min<uint32_t>(dbg_dir.Size / sizeof(IMAGE_DEBUG_DIRECTORY), 32);
            for (uint32_t i = 0; i < cnt; ++i) {
                IMAGE_DEBUG_DIRECTORY idd{};
                if (!read_struct(buf, dbg_off + i * sizeof(idd), idd)) break;
                if (idd.Type == IMAGE_DEBUG_TYPE_CODEVIEW && idd.PointerToRawData != 0 &&
                    idd.PointerToRawData + 24 < buf.size()) {
                    uint32_t cv_sig = 0;
                    read_struct(buf, idd.PointerToRawData, cv_sig);
                    if (cv_sig == 0x53445352U) { // 'RSDS'
                        out_result.pdb_path = read_cstr(buf, idd.PointerToRawData + 24, 512);
                        break;
                    } else if (cv_sig == 0x3031424EU && idd.PointerToRawData + 16 < buf.size()) { // 'NB10'
                        out_result.pdb_path = read_cstr(buf, idd.PointerToRawData + 16, 512);
                        break;
                    }
                }
            }
        }
    }

    // 6. Extract ASCII and UTF-16LE Strings
    {
        std::string cur;
        std::unordered_set<std::string> seen_ascii;
        for (size_t i = 0; i < buf.size(); ++i) {
            uint8_t b = buf[i];
            if (b >= 0x20 && b < 0x7F) {
                cur.push_back(static_cast<char>(b));
            } else {
                if (cur.size() >= 5 && seen_ascii.insert(cur).second) {
                    out_result.extracted_strings.push_back(cur);
                    if (out_result.extracted_strings.size() >= 6000) break;
                }
                cur.clear();
            }
        }
        if (cur.size() >= 5 && out_result.extracted_strings.size() < 6000 && seen_ascii.insert(cur).second) {
            out_result.extracted_strings.push_back(cur);
        }

        // UTF-16LE scan
        std::string wcur;
        std::unordered_set<std::string> seen_w;
        for (size_t i = 0; i + 1 < buf.size();) {
            uint8_t c = buf[i];
            uint8_t z = buf[i + 1];
            if (z == 0 && c >= 0x20 && c < 0x7F) {
                wcur.push_back(static_cast<char>(c));
                i += 2;
            } else {
                if (wcur.size() >= 5 && seen_w.insert(wcur).second) {
                    out_result.utf16_strings.push_back(wcur);
                    if (out_result.utf16_strings.size() >= 3000) break;
                }
                wcur.clear();
                i += (z == 0) ? 2 : 1;
            }
        }
    }

    // 7. Signature Verification & Packer/AntiTamper Heuristics
    verify_authenticode(pe_path, out_result);
    detect_packers(buf, out_result);
    out_result.anti_tamper = AntiTamperAnalyzer::analyze_pe(out_result);

    return true;
}

bool PEAnalyzer::export_analysis_artifacts(const PEAnalysisResult& pe, const std::filesystem::path& static_dir) {
    namespace fs = std::filesystem;
    fs::create_directories(static_dir);

    // 1. pe_analysis.json
    {
        std::ostringstream ss;
        ss << "{\n";
        ss << "  \"is_valid_pe\": " << (pe.is_valid_pe ? "true" : "false") << ",\n";
        ss << "  \"file_path\": \"" << utils::json_escape(pe.file_path) << "\",\n";
        ss << "  \"file_size_bytes\": " << pe.file_size_bytes << ",\n";
        ss << "  \"sha256\": \"" << utils::json_escape(pe.sha256_hash) << "\",\n";
        ss << "  \"imphash\": \"" << utils::json_escape(pe.imphash) << "\",\n";
        ss << "  \"architecture\": \"" << utils::json_escape(pe.architecture) << "\",\n";
        ss << "  \"subsystem\": \"" << utils::json_escape(pe.subsystem) << "\",\n";
        ss << "  \"image_base\": \"" << utils::to_hex(pe.image_base, 16) << "\",\n";
        ss << "  \"entry_point_rva\": \"" << utils::to_hex(pe.entry_point_rva, 8) << "\",\n";
        ss << "  \"size_of_image\": " << pe.size_of_image << ",\n";
        ss << "  \"timestamp\": \"" << utils::json_escape(pe.timestamp_str) << "\",\n";
        ss << "  \"pdb_path\": \"" << utils::json_escape(pe.pdb_path) << "\",\n";
        ss << "  \"rich_header_present\": " << (pe.rich_header_present ? "true" : "false") << ",\n";
        ss << "  \"is_dotnet\": " << (pe.is_dotnet ? "true" : "false") << ",\n";
        ss << "  \"mitigations\": {\"aslr\": " << (pe.has_aslr ? "true" : "false")
           << ", \"dep\": " << (pe.has_dep ? "true" : "false")
           << ", \"cfg\": " << (pe.has_cfg ? "true" : "false")
           << ", \"seh\": " << (pe.has_seh ? "true" : "false") << "},\n";
        ss << "  \"signature\": {\"is_signed\": " << (pe.is_signed ? "true" : "false")
           << ", \"status\": \"" << utils::json_escape(pe.signature_status)
           << "\", \"signer\": \"" << utils::json_escape(pe.signature_signer) << "\"},\n";
        ss << "  \"overlay\": {\"present\": " << (pe.has_overlay ? "true" : "false")
           << ", \"offset\": " << pe.overlay_offset
           << ", \"size\": " << pe.overlay_size
           << ", \"entropy\": " << pe.overlay_entropy << "},\n";
        ss << "  \"tls_callbacks\": [";
        for (size_t i = 0; i < pe.tls_callbacks.size(); ++i) {
            if (i > 0) ss << ", ";
            ss << "\"" << utils::to_hex(pe.tls_callbacks[i], 16) << "\"";
        }
        ss << "],\n";
        ss << "  \"packer_matches\": [";
        for (size_t i = 0; i < pe.packer_matches.size(); ++i) {
            if (i > 0) ss << ", ";
            ss << "\"" << utils::json_escape(pe.packer_matches[i]) << "\"";
        }
        ss << "],\n";
        ss << "  \"sections\": [\n";
        for (size_t i = 0; i < pe.sections.size(); ++i) {
            const auto& s = pe.sections[i];
            ss << "    {\"name\": \"" << utils::json_escape(s.name) << "\", "
               << "\"va\": \"" << utils::to_hex(s.virtual_address, 8) << "\", "
               << "\"virtual_size\": " << s.virtual_size << ", "
               << "\"raw_size\": " << s.raw_data_size << ", "
               << "\"permissions\": \"" << s.permissions << "\", "
               << "\"entropy\": " << s.entropy << "}"
               << (i + 1 < pe.sections.size() ? "," : "") << "\n";
        }
        ss << "  ]\n}\n";
        utils::write_file(static_dir / "pe_analysis.json", ss.str());
    }

    // 2. imports.json
    {
        std::ostringstream ss;
        ss << "{\n  \"imphash\": \"" << utils::json_escape(pe.imphash) << "\",\n  \"imports\": [\n";
        for (size_t i = 0; i < pe.imports.size(); ++i) {
            const auto& imp = pe.imports[i];
            ss << "    {\"module\": \"" << utils::json_escape(imp.module_name) << "\", \"functions\": [";
            for (size_t k = 0; k < imp.functions.size(); ++k) {
                if (k > 0) ss << ", ";
                ss << "\"" << utils::json_escape(imp.functions[k]) << "\"";
            }
            ss << "]}" << (i + 1 < pe.imports.size() ? "," : "") << "\n";
        }
        ss << "  ]\n}\n";
        utils::write_file(static_dir / "imports.json", ss.str());
    }

    // 3. exports.json
    {
        std::ostringstream ss;
        ss << "{\n  \"exports\": [\n";
        for (size_t i = 0; i < pe.exports.size(); ++i) {
            const auto& ex = pe.exports[i];
            ss << "    {\"ordinal\": " << ex.ordinal << ", \"name\": \"" << utils::json_escape(ex.function_name)
               << "\", \"rva\": \"" << utils::to_hex(ex.rva, 8) << "\", \"forwarded\": "
               << (ex.is_forwarded ? "true" : "false") << ", \"forward_target\": \""
               << utils::json_escape(ex.forward_target) << "\"}"
               << (i + 1 < pe.exports.size() ? "," : "") << "\n";
        }
        ss << "  ]\n}\n";
        utils::write_file(static_dir / "exports.json", ss.str());
    }

    // 4. strings.json (ASCII + UTF-16LE)
    {
        std::ostringstream ss;
        ss << "{\n  \"ascii_strings\": [\n";
        for (size_t i = 0; i < pe.extracted_strings.size(); ++i) {
            ss << "    \"" << utils::json_escape(pe.extracted_strings[i]) << "\""
               << (i + 1 < pe.extracted_strings.size() ? "," : "") << "\n";
        }
        ss << "  ],\n  \"utf16_strings\": [\n";
        for (size_t i = 0; i < pe.utf16_strings.size(); ++i) {
            ss << "    \"" << utils::json_escape(pe.utf16_strings[i]) << "\""
               << (i + 1 < pe.utf16_strings.size() ? "," : "") << "\n";
        }
        ss << "  ]\n}\n";
        utils::write_file(static_dir / "strings.json", ss.str());
    }

    // 5. anti_tamper.json
    {
        std::ostringstream ss;
        ss << "{\n  \"has_anti_tamper\": " << (pe.anti_tamper.has_anti_tamper ? "true" : "false")
           << ",\n  \"risk_score\": " << pe.anti_tamper.risk_score << ",\n  \"findings\": [\n";
        for (size_t i = 0; i < pe.anti_tamper.findings.size(); ++i) {
            const auto& f = pe.anti_tamper.findings[i];
            ss << "    {\"severity\": \"" << utils::json_escape(f.severity) << "\", "
               << "\"category\": \"" << utils::json_escape(f.category) << "\", "
               << "\"name\": \"" << utils::json_escape(f.name) << "\", "
               << "\"location\": \"" << utils::json_escape(f.location) << "\", "
               << "\"evidence\": \"" << utils::json_escape(f.evidence) << "\"}"
               << (i + 1 < pe.anti_tamper.findings.size() ? "," : "") << "\n";
        }
        ss << "  ]\n}\n";
        utils::write_file(static_dir / "anti_tamper.json", ss.str());
    }

    return true;
}

} // namespace decomp
