#include "ntkernel/pe_loader.hpp"
#include "ntkernel/host_name.hpp"
#include "ntkernel/vm.hpp"
#include "ntkernel/win32k.hpp"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace ntkernel {
namespace {
inline size_t align_up(size_t val, size_t align) {
    return (val + align - 1) & ~(align - 1);
}

uint64_t unix_ns_to_filetime(uint64_t unix_ns) {
    constexpr uint64_t kEpochDiff100ns = 116444736000000000ULL;
    return (unix_ns / 100ULL) + kEpochDiff100ns;
}

void write_ksystem_time(KSYSTEM_TIME& dst, uint64_t ticks_100ns) {
    ULONG low = static_cast<ULONG>(ticks_100ns & 0xFFFFFFFFULL);
    LONG high = static_cast<LONG>(ticks_100ns >> 32);
    dst.High2Time = high;
    dst.LowPart = low;
    dst.High1Time = high;
}

void write_utf16_ascii(uint16_t* dst, size_t max_chars, const std::string& s) {
    size_t n = std::min(s.size(), max_chars - 1);
    for (size_t i = 0; i < n; ++i) {
        dst[i] = static_cast<uint8_t>(s[i]);
    }
    dst[n] = 0;
}
}

void refresh_kuser_shared_data_time(KUSER_SHARED_DATA* data) {
    if (!data) {
        return;
    }
    auto now_sys = std::chrono::system_clock::now().time_since_epoch();
    auto sys_ns = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(now_sys).count());
    write_ksystem_time(data->SystemTime, unix_ns_to_filetime(sys_ns));

    auto now_mono = std::chrono::steady_clock::now().time_since_epoch();
    auto mono_ns = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(now_mono).count());
    write_ksystem_time(data->InterruptTime, mono_ns / 100ULL);
    // 15.625ms ticks matching 0x0FA00000 multiplier
    write_ksystem_time(data->TickCount, mono_ns / 15625000ULL);
    data->TickCountLowDeprecated = data->TickCount.LowPart;
}

KUSER_SHARED_DATA* map_kuser_shared_data() {
    void* addr = host_mmap(reinterpret_cast<void*>(KUSER_SHARED_DATA_ADDR),
        sizeof(KUSER_SHARED_DATA),
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
        -1, 0);
    if (addr == MAP_FAILED) {
        addr = host_mmap(reinterpret_cast<void*>(KUSER_SHARED_DATA_ADDR),
            sizeof(KUSER_SHARED_DATA),
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
            -1, 0);
        if (addr == MAP_FAILED) {
            return nullptr;
        }
    }

    auto* data = reinterpret_cast<KUSER_SHARED_DATA*>(addr);
    std::memset(data, 0, sizeof(KUSER_SHARED_DATA));

    data->TickCountMultiplier = 0x0FA00000u;
    data->NtBuildNumber = 26100;
    data->NtProductType = 1;
    data->ProductTypeIsValid = 1;
    data->NativeProcessorArchitecture = 12;
    data->NtMajorVersion = 10;
    data->NtMinorVersion = 0;
    data->LargePageMinimum = 2 * 1024 * 1024;
    write_utf16_ascii(data->NtSystemRoot, 260, "C:\\Windows");

    data->ProcessorFeatures[29] = 1;
    data->ProcessorFeatures[30] = 1;
    data->ProcessorFeatures[31] = 1;

    auto* raw = reinterpret_cast<uint8_t*>(data);
    uint32_t boot_id = 1;
    uint32_t suite_mask = 0x00000110u; // VER_SUITE_TERMINAL | VER_SUITE_SINGLEUSERTS
    uint16_t cycles_per_yield = 10;
    uint32_t active_console_id = 1;
    uint32_t phys_pages = 4 * 1024 * 1024;
    int64_t qpc_freq = 10000000LL;
    uint32_t cookie = 0x5A17C0DEu;
    uint16_t unparked_cpus = 4;
    uint32_t cpu_affinity = 0xFu;
    uint32_t active_cpus = 4;
    uint8_t active_groups = 1;
    uint64_t fc_stamp = 1;
    std::memcpy(raw + 0x2C4, &boot_id, 4);
    std::memcpy(raw + 0x2D0, &suite_mask, 4);
    std::memcpy(raw + 0x2D6, &cycles_per_yield, 2);
    std::memcpy(raw + 0x2D8, &active_console_id, 4);
    std::memcpy(raw + 0x2E8, &phys_pages, 4);
    std::memcpy(raw + 0x300, &qpc_freq, 8);
    std::memcpy(raw + 0x330, &cookie, 4);
    std::memcpy(raw + 0x36A, &unparked_cpus, 2);
    std::memcpy(raw + 0x3A8, &cpu_affinity, 4);
    std::memcpy(raw + 0x3C0, &active_cpus, 4);
    std::memcpy(raw + 0x3C4, &active_groups, 1);
    std::memcpy(raw + 0x720, &fc_stamp, 8);

    refresh_kuser_shared_data_time(data);
    return data;
}

bool load_pe64_image(const std::string& file_path,
    LoadedImage& out_image,
    std::string& err,
    bool* out_relocated) {
    if (out_relocated) *out_relocated = false;
    std::ifstream ifs(file_path, std::ios::binary | std::ios::ate);
    if (!ifs) {
        err = "Cannot open PE file: " + file_path;
        return false;
    }
    const auto file_size = static_cast<size_t>(ifs.tellg());
    if (file_size < sizeof(IMAGE_DOS_HEADER)) {
        err = "File too small to be a PE image";
        return false;
    }
    ifs.seekg(0);
    std::vector<uint8_t> raw(file_size);
    ifs.read(reinterpret_cast<char*>(raw.data()), static_cast<std::streamsize>(file_size));

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(raw.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        err = "Invalid DOS signature (expected 'MZ')";
        return false;
    }
    if (dos->e_lfanew < 0 ||
        static_cast<size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) > file_size) {
        err = "Invalid e_lfanew offset";
        return false;
    }

    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(raw.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        err = "Invalid PE signature (expected 'PE\\0\\0')";
        return false;
    }
    if (nt->FileHeader.Machine != IMAGE_FILE_MACHINE_ARM64) {
        err = "PE image is not ARM64 (expected Machine 0xAA64)";
        return false;
    }
    if (nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        err = "PE image is not PE32+ (expected Magic 0x020B)";
        return false;
    }

    const size_t page_size = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    const size_t image_size = align_up(nt->OptionalHeader.SizeOfImage, page_size);
    const uint64_t pref_base = nt->OptionalHeader.ImageBase;

    void* mapped = MAP_FAILED;
    if (pref_base != 0 && pref_base < 0x00006F0000000000ULL && (pref_base & 0xFFFFULL) == 0) {
        mapped = host_mmap(reinterpret_cast<void*>(pref_base),
            image_size,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
            -1, 0);
        if (mapped != MAP_FAILED && reinterpret_cast<uint64_t>(mapped) != pref_base) {
            unmap_win_va_range(reinterpret_cast<uint64_t>(mapped), image_size);
            mapped = MAP_FAILED;
        }
    }
    if (mapped == MAP_FAILED) {
        mapped = mmap_win_va(image_size, PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0, 65536);
        if (mapped == MAP_FAILED) {
            err = "mmap_win_va failed for PE image";
            return false;
        }
    }

    auto* base_ptr = reinterpret_cast<uint8_t*>(mapped);
    const uint64_t actual_base = reinterpret_cast<uint64_t>(mapped);

    const size_t hdr_size = std::min<size_t>(nt->OptionalHeader.SizeOfHeaders, file_size);
    std::memcpy(base_ptr, raw.data(), hdr_size);

    const auto* sections = reinterpret_cast<const IMAGE_SECTION_HEADER*>(
        raw.data() + dos->e_lfanew + sizeof(uint32_t) +
        sizeof(IMAGE_FILE_HEADER) + nt->FileHeader.SizeOfOptionalHeader);

    for (uint16_t i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        const auto& sec = sections[i];
        if (sec.SizeOfRawData == 0) {
            continue;
        }
        if (static_cast<size_t>(sec.PointerToRawData) + sec.SizeOfRawData > file_size ||
            static_cast<size_t>(sec.VirtualAddress) + sec.SizeOfRawData > image_size) {
            err = "Section out of bounds in PE image";
            unmap_win_va_range(reinterpret_cast<uint64_t>(mapped), image_size);
            return false;
        }
        std::memcpy(base_ptr + sec.VirtualAddress,
            raw.data() + sec.PointerToRawData,
            sec.SizeOfRawData);
    }

    const int64_t delta = static_cast<int64_t>(actual_base - pref_base);
    if (delta != 0 && out_relocated) {
        *out_relocated = true;
    }
    if (delta != 0 && nt->OptionalHeader.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_BASERELOC) {
        const auto& reloc_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
        if (reloc_dir.VirtualAddress != 0 && reloc_dir.Size > 0) {
            size_t offset = 0;
            while (offset + sizeof(IMAGE_BASE_RELOCATION) <= reloc_dir.Size) {
                const auto* blk = reinterpret_cast<const IMAGE_BASE_RELOCATION*>(
                    base_ptr + reloc_dir.VirtualAddress + offset);
                if (blk->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION)) {
                    break;
                }
                const size_t entry_count =
                    (blk->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(uint16_t);
                const auto* entries = reinterpret_cast<const uint16_t*>(blk + 1);
                for (size_t j = 0; j < entry_count; ++j) {
                    const uint16_t type = entries[j] >> 12;
                    const uint16_t off = entries[j] & 0x0FFFu;
                    uint8_t* target = base_ptr + blk->VirtualAddress + off;
                    if (type == IMAGE_REL_BASED_DIR64) {
                        uint64_t val = 0;
                        std::memcpy(&val, target, sizeof(val));
                        val = static_cast<uint64_t>(static_cast<int64_t>(val) + delta);
                        std::memcpy(target, &val, sizeof(val));
                    } else if (type == IMAGE_REL_BASED_HIGHLOW) {
                        uint32_t val = 0;
                        std::memcpy(&val, target, sizeof(val));
                        val = static_cast<uint32_t>(static_cast<int64_t>(val) + delta);
                        std::memcpy(target, &val, sizeof(val));
                    } else if (type == IMAGE_REL_BASED_ABSOLUTE) {
                    }
                }
                offset += blk->SizeOfBlock;
            }
        }
    }

    out_image.path = file_path;
    out_image.base = actual_base;
    out_image.size = image_size;
    out_image.entry_point = actual_base + nt->OptionalHeader.AddressOfEntryPoint;
    out_image.subsystem = nt->OptionalHeader.Subsystem;
    out_image.exec_ranges.clear();

    for (uint16_t i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        const auto& sec = sections[i];
        int prot = 0;
        if (sec.Characteristics & IMAGE_SCN_MEM_READ) prot |= PROT_READ;
        if (sec.Characteristics & IMAGE_SCN_MEM_WRITE) prot |= PROT_WRITE;
        if (sec.Characteristics & IMAGE_SCN_MEM_EXECUTE) prot |= PROT_EXEC;
        if (prot == 0) prot = PROT_READ;

        const size_t sec_span = std::max<size_t>(sec.VirtualSize, sec.SizeOfRawData);
        if (sec_span == 0) continue;

        const uint64_t sec_start = actual_base + sec.VirtualAddress;
        const uint64_t page_start = sec_start & ~(static_cast<uint64_t>(page_size) - 1);
        const size_t page_len = align_up((sec_start - page_start) + sec_span, page_size);
        host_mprotect(reinterpret_cast<void*>(page_start), page_len, prot);

        if (sec.Characteristics & IMAGE_SCN_MEM_EXECUTE) {
            out_image.exec_ranges.emplace_back(sec_start, sec_start + sec_span);
            __builtin___clear_cache(reinterpret_cast<char*>(sec_start),
                reinterpret_cast<char*>(sec_start + sec_span));
        }
    }

    VirtualMemoryManager::instance().register_image(out_image.base, out_image.size);
    struct stat st{};
    if (::stat(file_path.c_str(), &st) == 0) {
        VirtualMemoryManager::instance().register_view(out_image.base, out_image.size, {},
            static_cast<uint64_t>(st.st_dev), static_cast<uint64_t>(st.st_ino), true);
    }
    return true;
}

uint64_t find_pe_export(const LoadedImage& image, const std::string& name) {
    if (image.base == 0) return 0;
    const auto* base = reinterpret_cast<const uint8_t*>(image.base);
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);

    if (nt->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_EXPORT) return 0;
    const auto& exp_dir_ref = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (exp_dir_ref.VirtualAddress == 0 || exp_dir_ref.Size == 0) return 0;

    const auto* exp = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(
        base + exp_dir_ref.VirtualAddress);
    const auto* names = reinterpret_cast<const uint32_t*>(base + exp->AddressOfNames);
    const auto* ords = reinterpret_cast<const uint16_t*>(base + exp->AddressOfNameOrdinals);
    const auto* funcs = reinterpret_cast<const uint32_t*>(base + exp->AddressOfFunctions);

    for (uint32_t i = 0; i < exp->NumberOfNames; ++i) {
        const char* sym = reinterpret_cast<const char*>(base + names[i]);
        if (name == sym) {
            uint16_t ord = ords[i];
            if (ord < exp->NumberOfFunctions) {
                return image.base + funcs[ord];
            }
        }
    }
    return 0;
}

bool find_pe_section(const LoadedImage& image,
    const std::string& sec_name,
    uint64_t& out_addr,
    size_t& out_size) {
    if (image.base == 0) return false;
    const auto* base = reinterpret_cast<const uint8_t*>(image.base);
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    const auto* sections = reinterpret_cast<const IMAGE_SECTION_HEADER*>(
        base + dos->e_lfanew + sizeof(uint32_t) +
        sizeof(IMAGE_FILE_HEADER) + nt->FileHeader.SizeOfOptionalHeader);

    for (uint16_t i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        char name_buf[9] = {0};
        std::memcpy(name_buf, sections[i].Name, 8);
        if (sec_name == name_buf) {
            out_addr = image.base + sections[i].VirtualAddress;
            out_size = std::max<size_t>(sections[i].VirtualSize, sections[i].SizeOfRawData);
            return true;
        }
    }
    return false;
}

static uint32_t actctx_hash_x65599_upper(const std::u16string& s) {
    uint32_t h = 0;
    for (char16_t ch : s) {
        if (ch >= u'a' && ch <= u'z') ch = static_cast<char16_t>(ch - u'a' + u'A');
        h = h * 65599u + static_cast<uint32_t>(ch);
    }
    return h;
}

static PVOID build_comctl32_actctx(const std::string& exe_path) {
    if (exe_path.empty()) return 0;
    std::vector<uint8_t> manifest;
    if (!extract_pe_resource(exe_path, "", 24, 1, manifest) &&
        !extract_pe_resource(exe_path, "", 24, 2, manifest)) {
        return 0;
    }
    std::string xml(reinterpret_cast<const char*>(manifest.data()), manifest.size());
    if (xml.find("Microsoft.Windows.Common-Controls") == std::string::npos) {
        return 0;
    }

    static const char* kClasses[] = {
        "Button", "ComboBox", "ComboBoxEx32", "ComboLBox", "Edit",
        "ListBox", "msctls_hotkey32", "msctls_progress32",
        "msctls_statusbar32", "msctls_trackbar32", "msctls_updown32",
        "NativeFontCtl", "ReBarWindow32", "ScrollBar", "Static",
        "SysAnimate32", "SysDateTimePick32", "SysHeader32",
        "SysIPAddress32", "SysLink", "SysListView32", "SysMonthCal32",
        "SysPager", "SysTabControl32", "SysTreeView32",
        "ToolbarWindow32", "tooltips_class32",
    };
    constexpr uint32_t kNumClasses = sizeof(kClasses) / sizeof(kClasses[0]);

    std::vector<uint8_t> buf;
    auto align4 = [&]() {
        while ((buf.size() & 3u) != 0) buf.push_back(0);
    };
    auto append_u32 = [&](uint32_t v) {
        size_t pos = buf.size();
        buf.resize(pos + 4);
        std::memcpy(buf.data() + pos, &v, 4);
    };
    auto patch_u32 = [&](size_t off, uint32_t v) {
        std::memcpy(buf.data() + off, &v, 4);
    };
    auto append_utf16 = [&](const std::u16string& s) -> uint32_t {
        align4();
        uint32_t off = static_cast<uint32_t>(buf.size());
        size_t bytes = (s.size() + 1) * 2;
        buf.resize(off + bytes, 0);
        std::memcpy(buf.data() + off, s.data(), s.size() * 2);
        return off;
    };
    auto to_u16 = [](const std::string& s) {
        std::u16string u;
        u.reserve(s.size());
        for (unsigned char c : s) u.push_back(static_cast<char16_t>(c));
        return u;
    };

    append_u32(0x78746341u); // 'Actx'
    append_u32(32u);
    append_u32(1u);
    append_u32(0u);
    append_u32(0u);
    append_u32(0u);
    append_u32(0u);
    append_u32(0u);

    uint32_t toc_off = static_cast<uint32_t>(buf.size());
    patch_u32(0x10, toc_off);
    append_u32(16u);
    append_u32(1u);
    append_u32(toc_off + 16u);
    append_u32(2u);

    uint32_t toc_entry_off = static_cast<uint32_t>(buf.size());
    append_u32(3u); // WINDOW_CLASS_REDIRECTION
    append_u32(0u);
    append_u32(0u);
    append_u32(1u);

    uint32_t roster_off = static_cast<uint32_t>(buf.size());
    patch_u32(0x18, roster_off);
    append_u32(24u);
    append_u32(1u);
    append_u32(2u);
    append_u32(roster_off + 24u);
    append_u32(0u);
    append_u32(0u);

    append_u32(1u);
    append_u32(0u);
    append_u32(0u);
    append_u32(0u);
    append_u32(0u);
    append_u32(0u);

    uint32_t asm_entry_off = static_cast<uint32_t>(buf.size());
    append_u32(0u);
    append_u32(1u);
    append_u32(0u);
    append_u32(0u);
    append_u32(0u);
    append_u32(0u);

    std::u16string asm_name = to_u16("Microsoft.Windows.Common-Controls");
    uint32_t asm_name_off = append_utf16(asm_name);
    patch_u32(asm_entry_off + 8, asm_name_off);
    patch_u32(asm_entry_off + 12, static_cast<uint32_t>(asm_name.size() * 2));

    align4();
    uint32_t sec_off = static_cast<uint32_t>(buf.size());
    patch_u32(toc_entry_off + 4, sec_off);
    append_u32(0x64487353u); // 'SShD'
    append_u32(44u);
    append_u32(1u);
    append_u32(1u);
    append_u32(3u); // case insensitive + pseudokey order (for ntdll bsearch)
    append_u32(kNumClasses);
    append_u32(44u);
    append_u32(1u); // X65599
    append_u32(0u);
    append_u32(0u);
    append_u32(0u);

    struct ActClassItem {
        uint32_t hash;
        std::u16string key;
        std::u16string ver_name;
    };
    std::vector<ActClassItem> items;
    items.reserve(kNumClasses);
    for (uint32_t i = 0; i < kNumClasses; ++i) {
        std::u16string k = to_u16(kClasses[i]);
        items.push_back({actctx_hash_x65599_upper(k), k,
            to_u16(std::string("6.0.26100.1!") + kClasses[i])});
    }
    std::sort(items.begin(), items.end(), [](const ActClassItem& a, const ActClassItem& b) {
        return a.hash < b.hash;
    });

    uint32_t elem_list_off = static_cast<uint32_t>(buf.size());
    buf.resize(elem_list_off + kNumClasses * 24u, 0);

    std::u16string dll_name = to_u16("comctl32.dll");
    uint32_t dll_name_rel = append_utf16(dll_name) - sec_off;

    for (uint32_t i = 0; i < kNumClasses; ++i) {
        const auto& it = items[i];
        uint32_t key_rel = append_utf16(it.key) - sec_off;

        align4();
        uint32_t data_abs = static_cast<uint32_t>(buf.size());
        uint32_t data_rel = data_abs - sec_off;
        append_u32(24u);
        append_u32(0u);
        append_u32(static_cast<uint32_t>(it.ver_name.size() * 2));
        append_u32(24u);
        append_u32(static_cast<uint32_t>(dll_name.size() * 2));
        append_u32(dll_name_rel);
        append_utf16(it.ver_name);
        uint32_t data_len = static_cast<uint32_t>(buf.size()) - data_abs;

        size_t eo = elem_list_off + i * 24u;
        patch_u32(eo + 0, it.hash);
        patch_u32(eo + 4, key_rel);
        patch_u32(eo + 8, static_cast<uint32_t>(it.key.size() * 2));
        patch_u32(eo + 12, data_rel);
        patch_u32(eo + 16, data_len);
        patch_u32(eo + 20, 1u);
    }

    align4();
    uint32_t total_sz = static_cast<uint32_t>(buf.size());
    patch_u32(0x0C, total_sz);
    patch_u32(toc_entry_off + 8, total_sz - sec_off);

    size_t map_sz = align_up(total_sz, 4096);
    void* mem = mmap_win_va(map_sz, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0, 65536);
    if (mem == MAP_FAILED) return 0;
    std::memcpy(mem, buf.data(), total_sz);
    host_mprotect(mem, map_sz, PROT_READ);
    return reinterpret_cast<PVOID>(mem);
}

bool setup_guest_process_env(GuestProcessContext& ctx,
    const std::string& win_image_path,
    const std::string& win_cmd_line,
    const std::string& sandbox_root,
    std::string& err,
    const std::string& win_cwd,
    const std::vector<uint8_t>& custom_env) {
    ctx.shared_data = map_kuser_shared_data();
    if (!ctx.shared_data) {
        err = "Failed to map KUSER_SHARED_DATA at 0x7FFE0000";
        return false;
    }

    ctx.stack_size = 2 * 1024 * 1024;
    void* stack_mem = mmap_win_va(ctx.stack_size, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0, 65536);
    if (stack_mem == MAP_FAILED) {
        err = "Failed to allocate guest stack";
        return false;
    }
    ctx.stack_limit = stack_mem;
    ctx.stack_base = reinterpret_cast<uint8_t*>(stack_mem) + ctx.stack_size;

    void* env_mem = mmap_win_va(64 * 1024, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0, 65536);
    if (env_mem == MAP_FAILED) {
        err = "Failed to allocate guest PEB/TEB";
        return false;
    }
    std::memset(env_mem, 0, 64 * 1024);

    auto* cursor = reinterpret_cast<uint8_t*>(env_mem);
    ctx.peb = reinterpret_cast<PEB*>(cursor);
    cursor += align_up(sizeof(PEB), 0x1000);

    ctx.teb = reinterpret_cast<TEB*>(cursor);
    cursor += align_up(sizeof(TEB), 0x1000);

    ctx.params = reinterpret_cast<RTL_USER_PROCESS_PARAMETERS*>(cursor);
    cursor += align_up(sizeof(RTL_USER_PROCESS_PARAMETERS), 0x100);

    auto alloc_ustr = [&](const std::string& s, UNICODE_STRING& out) {
        auto* buf = reinterpret_cast<uint16_t*>(cursor);
        const auto wide = host_name_wide(s);
        size_t chars = std::min<size_t>(wide.size(), 511);
        if (chars < wide.size() && wide[chars - 1] >= 0xd800 && wide[chars - 1] <= 0xdbff)
            --chars;
        std::copy_n(wide.data(), chars, buf);
        buf[chars] = 0;
        out.Length = static_cast<USHORT>(chars * 2);
        out.MaximumLength = static_cast<USHORT>((chars + 1) * 2);
        out.Buffer = reinterpret_cast<PVOID>(buf);
        cursor += align_up((chars + 1) * 2, 16);
    };

    ctx.params->MaximumLength = 0x2000;
    ctx.params->Length = 0x2000;
    ctx.params->Flags = 1;
    ctx.params->StandardInput = STD_INPUT_HANDLE_VAL;
    ctx.params->StandardOutput = STD_OUTPUT_HANDLE_VAL;
    ctx.params->StandardError = STD_ERROR_HANDLE_VAL;
    cursor = reinterpret_cast<uint8_t*>(ctx.params) + 0x500;
    alloc_ustr(win_cwd.empty() ? "C:\\Windows\\System32\\" : win_cwd,
        ctx.params->CurrentDirectoryPath);
    alloc_ustr("C:\\Windows\\System32", ctx.params->DllPath);
    alloc_ustr(win_image_path, ctx.params->ImagePathName);
    alloc_ustr(win_cmd_line, ctx.params->CommandLine);

    if (!custom_env.empty() && custom_env.size() >= 4 && (custom_env.size() & 1) == 0) {
        size_t alloc_sz = align_up(custom_env.size() + 4, 4096);
        void* env_block = mmap_win_va(alloc_sz, PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0, 65536);
        if (env_block != MAP_FAILED) {
            std::memset(env_block, 0, alloc_sz);
            std::memcpy(env_block, custom_env.data(), custom_env.size());
            ctx.params->Environment = reinterpret_cast<PVOID>(env_block);
            uint64_t env_bytes = custom_env.size();
            std::memcpy(reinterpret_cast<uint8_t*>(ctx.params) + 0x3F0, &env_bytes, sizeof(env_bytes));
        }
    }
    if (!ctx.params->Environment) {
        auto* env_w = reinterpret_cast<uint16_t*>(cursor);
        const char* env_vars[] = {
            "SystemDrive=C:",
            "SystemRoot=C:\\Windows",
            "windir=C:\\Windows",
            "ComSpec=C:\\Windows\\System32\\cmd.exe",
            "PATH=C:\\Windows\\System32;C:\\Windows",
            "PATHEXT=.COM;.EXE;.BAT;.CMD",
            "TEMP=C:\\Windows\\Temp",
            "TMP=C:\\Windows\\Temp",
            "USERPROFILE=C:\\Users\\Administrator",
            "HOMEDRIVE=C:",
            "HOMEPATH=\\Users\\Administrator",
            "APPDATA=C:\\Users\\Administrator\\AppData\\Roaming",
            "LOCALAPPDATA=C:\\Users\\Administrator\\AppData\\Local",
            "PUBLIC=C:\\Users\\Public",
            "ProgramData=C:\\ProgramData",
            "ALLUSERSPROFILE=C:\\ProgramData",
            "USERNAME=Administrator",
            "USERDOMAIN=WINDROID",
            "COMPUTERNAME=WINDROID",
        };
        size_t pos = 0;
        for (const char* kv : env_vars) {
            for (size_t k = 0; kv[k]; ++k) env_w[pos++] = static_cast<uint8_t>(kv[k]);
            env_w[pos++] = 0;
        }
        env_w[pos++] = 0;
        ctx.params->Environment = reinterpret_cast<PVOID>(env_w);
        uint64_t env_bytes = pos * 2;
        std::memcpy(reinterpret_cast<uint8_t*>(ctx.params) + 0x3F0, &env_bytes, sizeof(env_bytes));
        cursor += align_up(pos * 2, 16);
    }

    ctx.peb->ImageBaseAddress = ctx.main_image.base;
    ctx.peb->ProcessParameters = reinterpret_cast<PVOID>(ctx.params);
    ctx.peb->OSMajorVersion = 10;
    ctx.peb->OSMinorVersion = 0;
    ctx.peb->OSBuildNumber = 26100;
    ctx.peb->OSPlatformId = 2;
    ctx.peb->ImageSubsystem = ctx.main_image.subsystem;
    long nprocs = sysconf(_SC_NPROCESSORS_ONLN);
    ctx.peb->NumberOfProcessors = static_cast<ULONG>(nprocs > 0 ? nprocs : 1);
    ctx.peb->CriticalSectionTimeout = -25920000000000LL; // 30 days in 100ns units

    if (!sandbox_root.empty()) {
        std::string apiset_candidates[] = {
            sandbox_root + "/Windows/System32/apisetschema.dll",
            sandbox_root + "/windows/system32/apisetschema.dll",
            sandbox_root + "/System32/apisetschema.dll",
            sandbox_root + "/apisetschema.dll",
        };
        for (const auto& cand : apiset_candidates) {
            LoadedImage apiset_img{};
            std::string dummy_err;
            if (load_pe64_image(cand, apiset_img, dummy_err)) {
                uint64_t sec_addr = 0;
                size_t sec_size = 0;
                if (find_pe_section(apiset_img, ".apiset", sec_addr, sec_size)) {
                    ctx.peb->ApiSetMap = sec_addr;
                    std::fprintf(stderr,
                        "[ntkernel] Loaded ApiSetMap from '%s' (.apiset @ 0x%llx, %zu bytes)\n",
                        cand.c_str(),
                        static_cast<unsigned long long>(sec_addr),
                        sec_size);
                }
                break;
            }
        }

        auto map_nls = [&](const char* name1, const char* name2) -> PVOID {
            std::string paths[] = {
                sandbox_root + "/Windows/System32/" + name1,
                sandbox_root + "/Windows/System32/" + name2,
            };
            for (const auto& p : paths) {
                std::ifstream ifs(p, std::ios::binary | std::ios::ate);
                if (!ifs) continue;
                auto sz = static_cast<size_t>(ifs.tellg());
                if (sz == 0) continue;
                ifs.seekg(0);
                void* mem = mmap_win_va(align_up(sz, 4096), PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0, 65536);
                if (mem == MAP_FAILED) continue;
                ifs.read(reinterpret_cast<char*>(mem), static_cast<std::streamsize>(sz));
                host_mprotect(mem, align_up(sz, 4096), PROT_READ);
                return reinterpret_cast<PVOID>(mem);
            }
            return 0;
        };

        PVOID cp_data = map_nls("C_1252.NLS", "c_1252.nls");
        if (!cp_data) cp_data = map_nls("C_936.NLS", "c_936.nls");
        PVOID oem_data = map_nls("C_437.NLS", "c_437.nls");
        if (!oem_data) oem_data = cp_data;
        PVOID case_data = map_nls("l_intl.nls", "L_INTL.NLS");
        ctx.peb->AnsiCodePageData = cp_data;
        ctx.peb->OemCodePageData = oem_data;
        ctx.peb->UnicodeCaseTableData = case_data;
        if (cp_data && case_data) {
            std::fprintf(stderr,
                "[ntkernel] Loaded PEB NLS tables (ACP=0x%llx OEM=0x%llx Case=0x%llx)\n",
                static_cast<unsigned long long>(cp_data),
                static_cast<unsigned long long>(oem_data),
                static_cast<unsigned long long>(case_data));
        }

        if (PVOID actctx = build_comctl32_actctx(ctx.main_image.path)) {
            ctx.peb->ActivationContextData = actctx;
            std::fprintf(stderr,
                "[ntkernel] Built PEB ActivationContextData for ComCtl32 v6 @ 0x%llx\n",
                static_cast<unsigned long long>(actctx));
        }
    }

    ctx.teb->NtTib.StackBase = reinterpret_cast<PVOID>(ctx.stack_base);
    ctx.teb->NtTib.StackLimit = reinterpret_cast<PVOID>(ctx.stack_limit);
    ctx.teb->NtTib.Self = reinterpret_cast<PVOID>(ctx.teb);
    ctx.teb->ClientId.UniqueProcess = static_cast<HANDLE>(getpid());
    ctx.teb->ClientId.UniqueThread = static_cast<HANDLE>(gettid());
    ctx.teb->ProcessEnvironmentBlock = reinterpret_cast<PVOID>(ctx.peb);
    init_teb_string(*ctx.teb);
    auto* teb_bytes = reinterpret_cast<uint8_t*>(ctx.teb);
    uint64_t actctx_base = reinterpret_cast<uint64_t>(teb_bytes + 0x290);
    uint64_t list_head = reinterpret_cast<uint64_t>(teb_bytes + 0x298);
    uint32_t actctx_flags = 2;
    uint32_t next_cookie = 1;
    std::memcpy(teb_bytes + 0x298, &list_head, 8);
    std::memcpy(teb_bytes + 0x2A0, &list_head, 8);
    std::memcpy(teb_bytes + 0x2A8, &actctx_flags, 4);
    std::memcpy(teb_bytes + 0x2AC, &next_cookie, 4);
    std::memcpy(teb_bytes + 0x2C8, &actctx_base, 8);

    return true;
}
}
