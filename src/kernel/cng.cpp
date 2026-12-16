#include "ntkernel/cng.hpp"
#include "ntkernel/object.hpp"
#include "ntkernel/regf.hpp"
#include "ntkernel/vm.hpp"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstddef>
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
    if (len < 48 || (cap && !out)) return STATUS_INVALID_PARAMETER;
    uint32_t iface = get<uint32_t>(in + 16);
    uint32_t flags = get<uint32_t>(in + 44);
    uint64_t off = get<uint64_t>(in + 24);
    if (get<uint64_t>(in + 8) != missing || get<uint64_t>(in + 32) != missing
        || get<uint32_t>(in + 40) != 1
        || (flags != 0 && flags != 2)) return STATUS_NOT_SUPPORTED;
    if (off < 48 || off > len || off % 2) return STATUS_INVALID_PARAMETER;
    std::string algorithm_name;
    while (off + 2 <= len) {
        auto ch = get<uint16_t>(in + off);
        if (!ch) break;
        if (algorithm_name.size() >= 64 || ch > 127
            || (!std::isalnum(static_cast<unsigned char>(ch)) && ch != '-')) return STATUS_NOT_SUPPORTED;
        algorithm_name += static_cast<char>(ch);
        off += 2;
    }
    if (off + 2 > len || algorithm_name.empty()) return STATUS_INVALID_PARAMETER;
    bool rsa = algorithm_name == "RSA";
    uint32_t type = rsa ? 3 : 2;
    if (iface && iface != type) return STATUS_NOT_SUPPORTED;
    std::string suffix = rsa ? "00000003" : "00000002";
    std::u16string function(algorithm_name.begin(), algorithm_name.end());
    std::string context = R"(Configuration\Local\Default\)" + suffix;
    std::vector<std::u16string> enabled;
    if (domain_override(suffix) || !list(context, "Functions", enabled)
        || std::find(enabled.begin(), enabled.end(), function) == enabled.end())
        return STATUS_NOT_SUPPORTED;
    context += "\\" + algorithm_name;
    RegistryValue options;
    if (!query(context, "Flags", 4, options) || options.data.size() != 4
        || get<uint32_t>(options.data.data())) return STATUS_NOT_SUPPORTED;
    std::vector<std::u16string> providers;
    if (!list(context, "Providers", providers) || providers.size() != 1
        || providers.front() != u"Microsoft Primitive Provider")
        return STATUS_NOT_SUPPORTED;
    auto& provider = providers.front();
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
    if (rsa) {
        KeyLength property{};
        if (!key_length(context, property)) return STATUS_NOT_SUPPORTED;
        property.name = append(u"KeyLength");
        metadata.properties = 1;
        metadata.props = data.size();
        property.ref = metadata.props + offsetof(KeyLength, name);
        property.value = metadata.props + offsetof(KeyLength, bits);
        data.resize(data.size() + sizeof(property));
        std::memcpy(data.data() + metadata.props, &property, sizeof(property));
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
    if (async) {
        status = STATUS_NOT_SUPPORTED;
    } else if (!accessible(in, len, PROT_READ) || !accessible(out, cap, PROT_WRITE)) {
        status = STATUS_ACCESS_VIOLATION;
    } else if (code == 0x00390008u && !len) {
        status = entropy(fd, out, cap, bytes);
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
