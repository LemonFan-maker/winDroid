#include "ntkernel/pe_loader.hpp"

#include <cstring>

namespace ntkernel {
size_t extract_ssns_from_pe(const LoadedImage& image,
    std::unordered_map<uint16_t, std::string>& ssn_to_name) {
    if (image.base == 0) return 0;

    const auto* base = reinterpret_cast<const uint8_t*>(image.base);
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);

    if (nt->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_EXPORT) return 0;
    const auto& exp_ref = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (exp_ref.VirtualAddress == 0 || exp_ref.Size == 0) return 0;

    const auto* exp = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(base + exp_ref.VirtualAddress);
    const auto* names = reinterpret_cast<const uint32_t*>(base + exp->AddressOfNames);
    const auto* ords = reinterpret_cast<const uint16_t*>(base + exp->AddressOfNameOrdinals);
    const auto* funcs = reinterpret_cast<const uint32_t*>(base + exp->AddressOfFunctions);

    constexpr uint32_t kSvcMask = 0xFFE0001Fu;
    constexpr uint32_t kSvcVal = 0xD4000001u;

    size_t resolved = 0;
    for (uint32_t i = 0; i < exp->NumberOfNames; ++i) {
        const char* sym = reinterpret_cast<const char*>(base + names[i]);
        if (std::strncmp(sym, "Nt", 2) != 0) {
            continue;
        }
        uint16_t ord = ords[i];
        if (ord >= exp->NumberOfFunctions) continue;

        uint32_t rva = funcs[ord];
        if (rva + 8 > image.size) continue;

        const uint32_t insn0 = *reinterpret_cast<const uint32_t*>(base + rva);
        if ((insn0 & kSvcMask) == kSvcVal) {
            uint16_t ssn = static_cast<uint16_t>((insn0 >> 5) & 0xFFFFu);
            ssn_to_name[ssn] = sym;
            ++resolved;
        }
    }
    return resolved;
}
}
