#include "ntkernel/cng.hpp"
#include "ntkernel/object.hpp"
#include "ntkernel/regf.hpp"
#include "ntkernel/syscall.hpp"
#include "ntkernel/vm.hpp"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

namespace ntkernel {
namespace {
constexpr auto missing = UINT64_MAX;
std::mutex subscription_lock;
std::vector<std::weak_ptr<NtObject>> subscriptions;

template<class T> T get(const uint8_t* p) {
    T v;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

bool accessible(const void* p, size_t size, int access) {
    if (!size) return true;
    auto at = reinterpret_cast<uintptr_t>(p);
    constexpr uintptr_t top = 0x00007fffffff0000ULL;
    if (at < 0x10000 || at >= top || size > top - at) return false;
    auto& vm = VirtualMemoryManager::instance();
    while (size) {
        VmRegion region;
        if (vm.query(at, region) != STATUS_SUCCESS || !(region.state & MEM_COMMIT)
            || region.protect & 0x100u || at < region.base
            || at - region.base >= region.size
            || !(vm.nt_protect_to_posix(region.protect) & access)) return false;
        size_t n = std::min(size, region.size - (at - region.base));
        at += n;
        size -= n;
    }
    return true;
}

NTSTATUS entropy(int fd, uint8_t* out, ULONG cap, ULONG& bytes) {
    while (bytes < cap) {
        auto n = ::read(fd, out + bytes, cap - bytes);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return STATUS_UNSUCCESSFUL;
        bytes += static_cast<ULONG>(n);
    }
    return STATUS_SUCCESS;
}

NTSTATUS subscribe(const uint8_t* in, ULONG len, bool add) {
    if (len != 104) return STATUS_INVALID_PARAMETER;
    for (auto offset : {8, 24, 56, 80}) {
        if (get<uint32_t>(in + offset)) return STATUS_INVALID_PARAMETER;
    }
    for (auto offset : {16, 32, 40, 48, 64, 72, 88}) {
        if (get<uint64_t>(in + offset) != missing) return STATUS_INVALID_PARAMETER;
    }
    auto ev = ObjectManager::instance().get(get<HANDLE>(in + 96));
    if (!ev || ev->type != NtObjectType::Event) return STATUS_INVALID_HANDLE;
    if (ev->session_sync_id) return STATUS_NOT_SUPPORTED;
    std::lock_guard lock(subscription_lock);
    bool found = false;
    subscriptions.erase(std::remove_if(subscriptions.begin(), subscriptions.end(), [&](auto& e) {
        auto p = e.lock();
        if (p == ev) found = true;
        return !p || p == ev;
    }), subscriptions.end());
    if (add) subscriptions.push_back(ev);
    return add || found ? STATUS_SUCCESS : STATUS_INVALID_HANDLE;
}

const std::string root = R"(\Registry\Machine\System\CurrentControlSet\Control\Cryptography\)";

bool domain_override(const std::string& suffix) {
    auto& reg = RegistryManager::instance();
    uint32_t hive = 0;
    uint32_t cell = 0;
    std::string path;
    return reg.open_key_ex("", 0, 0, root + R"(Configuration\Domain\Default\)" + suffix,
        path, hive, cell);
}

bool query(const std::string& key, const std::string& field, uint32_t type,
    RegistryValue& val) {
    auto& reg = RegistryManager::instance();
    uint32_t hive = 0;
    uint32_t cell = 0;
    std::string path;
    return reg.open_key_ex("", 0, 0, root + key, path, hive, cell)
        && reg.query_value_ex(path, hive, cell, field, val)
        && val.type == type;
}

bool list(const std::string& key, const char* field,
    std::vector<std::u16string>& strings) {
    RegistryValue val;
    if (!query(key, field, 7, val)) return false;
    if (val.data.size() < 4 || val.data.size() % 2) return false;
    std::u16string values(val.data.size() / 2, 0);
    std::memcpy(values.data(), val.data.data(), val.data.size());
    if (values.back() != 0 || values[values.size() - 2] != 0) return false;
    size_t i = 0;
    while (i < values.size() && values[i]) {
        size_t n = values.find(char16_t{}, i);
        strings.push_back(values.substr(i, n - i));
        i = n + 1;
    }
    return i + 1 == values.size();
}

struct KeyLength {
    uint64_t ref;
    uint64_t name;
    uint64_t size = sizeof(uint32_t);
    uint64_t value;
    uint64_t bits;
};

bool key_length(const std::string& context, KeyLength& property) {
    auto& reg = RegistryManager::instance();
    uint32_t hive = 0;
    uint32_t cell = 0;
    std::string path;
    std::vector<RegistryValue> values;
    if (!reg.open_key_ex("", 0, 0, root + context + "\\Properties", path, hive, cell)
        || !reg.list_values_ex(path, hive, cell, values) || values.size() != 1)
        return false;
    const auto& val = values.front();
    if (val.type != 3 || val.name != "KeyLength" || val.data.size() != property.size)
        return false;
    property.bits = get<uint32_t>(val.data.data());
    return property.bits != 0;
}

struct Response {
    uint64_t count = 1;
    uint64_t refs = 16;
    uint64_t first = 24;
    uint64_t iface = 0;
    uint64_t function = 0;
    uint64_t provider = 0;
    uint64_t properties = 0;
    uint64_t props = missing;
    uint64_t um = 80;
    uint64_t km = missing;
    uint64_t image = 0;
    uint64_t flags = 0;
};

static_assert(sizeof(Response) == 96);

NTSTATUS resolve(const uint8_t* in, ULONG len, uint8_t* out, ULONG cap,
    ULONG& bytes) {
    const bool trace = SyscallTable::instance().trace_enabled();
    if (len < 48 || (cap && !out)) return STATUS_INVALID_PARAMETER;
    uint32_t iface = get<uint32_t>(in + 16);
    uint32_t flags = get<uint32_t>(in + 44);
    uint64_t off = get<uint64_t>(in + 24);
    if (trace) {
        std::fprintf(stderr, "[CNG] resolve len=%u cap=%u iface=%u flags=%u off=%llu "
            "f8=%llx f32=%llx f40=%u\n", len, cap, iface, flags,
            static_cast<unsigned long long>(off),
            static_cast<unsigned long long>(get<uint64_t>(in + 8)),
            static_cast<unsigned long long>(get<uint64_t>(in + 32)),
            get<uint32_t>(in + 40));
        for (ULONG i = 0; i + 8 <= len; i += 8) {
            std::fprintf(stderr, "  +%02u: %016llx\n", i,
                static_cast<unsigned long long>(get<uint64_t>(in + i)));
        }
    }
    if (get<uint64_t>(in + 8) != missing || get<uint32_t>(in + 40) != 1
        || (flags != 0 && flags != 2)) return STATUS_NOT_SUPPORTED;
    const bool have_function = off != missing;
    if (!have_function && !iface) return STATUS_INVALID_PARAMETER;
    if (have_function && (off < 48 || off > len || off % 2))
        return STATUS_INVALID_PARAMETER;
    auto read_wide = [&](uint64_t at, std::string& text) {
        text.clear();
        while (at + 2 <= len) {
            auto ch = get<uint16_t>(in + at);
            if (!ch) break;
            if (text.size() >= 64 || ch > 127
                || (!std::isalnum(static_cast<unsigned char>(ch)) && ch != '-'
                    && ch != ' ')) return STATUS_NOT_SUPPORTED;
            text += static_cast<char>(ch);
            at += 2;
        }
        return at + 2 <= len ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
    };
    std::string algorithm_name;
    if (have_function) {
        const NTSTATUS name_status = read_wide(off, algorithm_name);
        if (name_status != STATUS_SUCCESS) return name_status;
    }
    const uint64_t provider_off = get<uint64_t>(in + 32);
    std::string requested_provider;
    if (provider_off != missing) {
        if (provider_off < 48 || provider_off > len || provider_off % 2)
            return STATUS_INVALID_PARAMETER;
        const NTSTATUS provider_status = read_wide(provider_off, requested_provider);
        if (provider_status != STATUS_SUCCESS) return provider_status;
    }
    if (trace) {
        std::fprintf(stderr, "[CNG] resolve algorithm='%s' provider='%s'\n",
            algorithm_name.c_str(), requested_provider.c_str());
    }
    if (have_function && algorithm_name.empty()) return STATUS_INVALID_PARAMETER;
    auto& reg = RegistryManager::instance();
    std::vector<std::string> candidates;
    if (iface) {
        char name[9];
        std::snprintf(name, sizeof(name), "%08x", iface);
        candidates.emplace_back(name);
    } else {
        uint32_t hive = 0;
        uint32_t cell = 0;
        std::string path;
        if (!reg.open_key_ex("", 0, 0, root + R"(Configuration\Local\Default)",
                path, hive, cell) || !reg.list_subkeys_ex(path, hive, cell, candidates))
            return STATUS_NOT_SUPPORTED;
        std::sort(candidates.begin(), candidates.end());
    }
    auto parse_hex = [](const std::string& text, uint32_t& value) {
        if (text.size() != 8) return false;
        uint32_t v = 0;
        for (unsigned char c : text) {
            uint32_t d = 0;
            if (c >= '0' && c <= '9') d = c - '0';
            else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
            else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
            else return false;
            v = (v << 4) | d;
        }
        value = v;
        return true;
    };
    uint32_t type = 0;
    std::string suffix;
    std::string context;
    std::u16string function;
    auto valid_function = [&](const std::string& candidate, const std::u16string& name) {
        std::string ctx = R"(Configuration\Local\Default\)" + candidate + "\\"
            + std::string(name.begin(), name.end());
        RegistryValue opt;
        if (!query(ctx, "Flags", 4, opt) || opt.data.size() != 4
            || get<uint32_t>(opt.data.data())) return false;
        std::vector<std::u16string> prov;
        return list(ctx, "Providers", prov) && prov.size() == 1
            && prov.front() == u"Microsoft Primitive Provider";
    };
    for (const auto& candidate : candidates) {
        uint32_t parsed = 0;
        if (!parse_hex(candidate, parsed) || domain_override(candidate)) continue;
        std::vector<std::u16string> enabled;
        if (!list(R"(Configuration\Local\Default\)" + candidate, "Functions", enabled))
            continue;
        if (have_function) {
            std::u16string wanted(algorithm_name.begin(), algorithm_name.end());
            if (std::find(enabled.begin(), enabled.end(), wanted) == enabled.end())
                continue;
            if (!valid_function(candidate, wanted)) continue;
            function = wanted;
        } else {
            auto it = std::find_if(enabled.begin(), enabled.end(),
                [&](const auto& name) { return valid_function(candidate, name); });
            if (it == enabled.end()) continue;
            function = *it;
        }
        suffix = candidate;
        type = parsed;
        context = R"(Configuration\Local\Default\)" + suffix + "\\"
            + std::string(function.begin(), function.end());
        break;
    }
    if (suffix.empty()) return STATUS_NOT_SUPPORTED;
    RegistryValue options;
    if (!query(context, "Flags", 4, options) || options.data.size() != 4
        || get<uint32_t>(options.data.data())) return STATUS_NOT_SUPPORTED;
    std::vector<std::u16string> providers;
    if (!list(context, "Providers", providers) || providers.size() != 1
        || providers.front() != u"Microsoft Primitive Provider")
        return STATUS_NOT_SUPPORTED;
    auto& provider = providers.front();
    if (provider_off != missing) {
        const std::string expected(provider.begin(), provider.end());
        if (requested_provider != expected) return STATUS_NOT_SUPPORTED;
    }
    std::string um = "Providers\\" + std::string(provider.begin(), provider.end()) + "\\UM";
    auto registration = um + "\\" + suffix;
    std::vector<std::u16string> functions;
    if (!list(registration, "Functions", functions)) return STATUS_NOT_SUPPORTED;
    auto algorithm = std::find(functions.begin(), functions.end(), function);
    if (algorithm == functions.end()) return STATUS_NOT_SUPPORTED;
    RegistryValue image_flags;
    if (!query(registration, "Flags", 4, image_flags) || image_flags.data.size() != 4)
        return STATUS_NOT_SUPPORTED;
    RegistryValue mod;
    if (!query(um, "Image", 1, mod) || mod.data.size() != sizeof(u"bcryptprimitives.dll")
        || std::memcmp(mod.data.data(), u"bcryptprimitives.dll", mod.data.size()) != 0)
        return STATUS_NOT_SUPPORTED;
    std::u16string image(mod.data.size() / 2 - 1, 0);
    std::memcpy(image.data(), mod.data.data(), mod.data.size() - 2);
    std::string name(image.begin(), image.end());
    std::string path;
    struct stat st{};
    if (!NtVfs::instance().resolve_nt_path("\\??\\C:\\Windows\\System32\\" + name, path)
        || ::stat(path.c_str(), &st) || !S_ISREG(st.st_mode))
        return STATUS_OBJECT_NAME_NOT_FOUND;
    Response metadata;
    metadata.iface = type;
    metadata.flags = get<uint32_t>(image_flags.data.data());
    if (metadata.flags & ~1ULL) return STATUS_NOT_SUPPORTED;
    std::vector<uint8_t> data(sizeof(metadata));
    auto append = [&](const std::u16string& s) {
        size_t at = data.size();
        size_t n = (s.size() + 1) * 2;
        data.resize((at + n + 7) & ~size_t(7));
        std::memcpy(data.data() + at, s.c_str(), n);
        return at;
    };
    metadata.function = append(*algorithm);
    metadata.provider = append(provider);
    metadata.image = append(image);
    KeyLength property{};
    if (key_length(context, property)) {
        property.name = append(u"KeyLength");
        metadata.properties = 1;
        metadata.props = data.size();
        property.ref = metadata.props + offsetof(KeyLength, name);
        property.value = metadata.props + offsetof(KeyLength, bits);
        data.resize(data.size() + sizeof(property));
        std::memcpy(data.data() + metadata.props, &property, sizeof(property));
    } else if (algorithm_name == "RSA") {
        return STATUS_NOT_SUPPORTED;
    }
    std::memcpy(data.data(), &metadata, sizeof(metadata));
    if (cap < data.size()) {
        if (cap < 8) return STATUS_BUFFER_TOO_SMALL;
        uint32_t required[] = {static_cast<uint32_t>(STATUS_BUFFER_TOO_SMALL),
            static_cast<uint32_t>(data.size())};
        std::memcpy(out, required, sizeof(required));
        bytes = sizeof(required);
        return STATUS_BUFFER_OVERFLOW;
    }
    std::memcpy(out, data.data(), data.size());
    bytes = static_cast<ULONG>(data.size());
    return STATUS_SUCCESS;
}
}

void cng_changed(const std::string& path) {
    if (!path.starts_with(R"(\registry\machine\system\currentcontrolset\control\cryptography\)")
        && !path.starts_with(R"(\registry\machine\system\controlset001\control\cryptography\)"))
        return;
    {
        std::lock_guard lock(subscription_lock);
        if (subscriptions.empty()) return;
        std::lock_guard events(global_sync_mutex());
        for (auto& weak : subscriptions)
            if (auto ev = weak.lock()) ev->signaled = true;
    }
    notify_all_sync_waiters();
}

NTSTATUS cng_request(int fd, ULONG code, const uint8_t* in, ULONG len,
    uint8_t* out, ULONG cap, IO_STATUS_BLOCK* iosb, bool async) {
    if (!accessible(iosb, sizeof(*iosb), PROT_WRITE)) return STATUS_ACCESS_VIOLATION;
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    ULONG bytes = 0;
    if (async && code != 0x0039006au) {
        status = STATUS_NOT_SUPPORTED;
    } else if (!accessible(in, len, PROT_READ) || !accessible(out, cap, PROT_WRITE)) {
        status = STATUS_ACCESS_VIOLATION;
    } else if (code == 0x00390008u && !len) {
        status = entropy(fd, out, cap, bytes);
    } else if (code == 0x00398000u) {
        if (!out || cap < 4) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            uint32_t value = 0;
            std::memcpy(out, &value, 4);
            bytes = 4;
            status = STATUS_SUCCESS;
        }
        if (SyscallTable::instance().trace_enabled()) {
            std::fprintf(stderr, "    [KsecDD] ioctl 0x%08x -> 0x%08x bytes=%u\n",
                code, static_cast<ULONG>(status), bytes);
        }
    } else if (code == 0x0039006au && !len && out && cap >= 8) {
        status = STATUS_PENDING;
        if (SyscallTable::instance().trace_enabled()) {
            std::fprintf(stderr, "    [KsecDD] ioctl 0x%08x -> pending (no queued kernel SSP calls)\n",
                code);
        }
    } else if (code == 0x00390400u) {
        if (len < 8 || get<uint32_t>(in) != 0x1a2b3c4d) {
            status = STATUS_INVALID_PARAMETER;
        } else {
            switch (get<uint32_t>(in + 4)) {
            case 0x10500:
                status = subscribe(in, len, true);
                break;
            case 0x10501:
                status = subscribe(in, len, false);
                break;
            case 0x20000:
                status = resolve(in, len, out, cap, bytes);
                break;
            }
        }
    }
    IO_STATUS_BLOCK result{};
    result.Status = status;
    result.Information = bytes;
    std::memcpy(iosb, &result, sizeof(result));
    return status;
}
}
