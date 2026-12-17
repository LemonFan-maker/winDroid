#include "ntkernel/cng.hpp"
#include "ntkernel/object.hpp"
#include "ntkernel/regf.hpp"

#include <array>
#include <cassert>
#include <cstdio>
#include <cstring>

using namespace ntkernel;

int main(int argc, char** argv) {
    assert(argc == 3);
    std::string root = argv[1];
    assert(RegistryManager::instance().mount_hive("\\Registry\\Machine\\System",
        root + "/Windows/System32/config/SYSTEM"));
    NtVfs::instance().set_root(root);
    std::array<uint64_t, 8> request{0x200001a2b3c4d, UINT64_MAX, 0, 48,
        UINT64_MAX, 0x200000001, 0, 0};
    auto in = reinterpret_cast<uint8_t*>(request.data());
    std::memcpy(in + 48, u"SHA256", sizeof(u"SHA256"));
    uint8_t out[384]{};
    IO_STATUS_BLOCK iosb{};
    auto send = [&](ULONG len, ULONG cap) {
        std::memset(out, 0x5a, sizeof(out));
        auto status = cng_request(-1, 0x390400, in, len, out, cap, &iosb);
        assert(iosb.Status == status);
        if (status != STATUS_SUCCESS && status != STATUS_BUFFER_OVERFLOW)
            assert(!iosb.Information && out[0] == 0x5a);
        return status;
    };
    assert(send(64, sizeof(out)) == STATUS_SUCCESS);
    auto size = iosb.Information;
    assert(size > 96 && size < sizeof(out) && out[0] == 1 && out[size] == 0x5a);
    assert(send(64, size) == STATUS_SUCCESS);
    assert(send(64, 7) == STATUS_BUFFER_TOO_SMALL);
    assert(send(64, 8) == STATUS_BUFFER_OVERFLOW);
    uint32_t lengths[2]{};
    std::memcpy(lengths, out, sizeof(lengths));
    assert(iosb.Information == 8 && lengths[0] == uint32_t(STATUS_BUFFER_TOO_SMALL));
    assert(lengths[1] == size && out[8] == 0x5a);
    assert(send(7, sizeof(out)) == STATUS_INVALID_PARAMETER);
    assert(send(47, sizeof(out)) == STATUS_INVALID_PARAMETER);
    assert(send(60, sizeof(out)) == STATUS_INVALID_PARAMETER);
    request[3] = UINT64_MAX;
    assert(send(64, sizeof(out)) == STATUS_INVALID_PARAMETER);
    request[3] = 48;
    request[5] = 0x200000002;
    assert(send(64, sizeof(out)) == STATUS_NOT_SUPPORTED);
    request[5] = 0x200000001;
    request[0] = 0xdeadbeef1a2b3c4d;
    assert(send(64, sizeof(out)) == STATUS_INVALID_DEVICE_REQUEST);
    request[0] = 0x200001a2b3c4d;
    assert(cng_request(-1, 0x390400, nullptr, 64, out, sizeof(out), &iosb)
        == STATUS_ACCESS_VIOLATION);
    assert(cng_request(-1, 0x390400, in, 64, nullptr, 1, &iosb)
        == STATUS_ACCESS_VIOLATION);
    assert(cng_request(-1, 0x390400, in, 64, out, sizeof(out), nullptr)
        == STATUS_ACCESS_VIOLATION);
    assert(cng_request(-1, 0x390008, nullptr, 0, out, 8, &iosb)
        == STATUS_UNSUCCESSFUL);
    assert(cng_request(-1, 0x390400, in, 64, out, sizeof(out), &iosb, true)
        == STATUS_NOT_SUPPORTED);
    assert(iosb.Status == STATUS_NOT_SUPPORTED && !iosb.Information);
    assert(cng_request(-1, 0x390400, in, 64, reinterpret_cast<uint8_t*>(UINTPTR_MAX),
        sizeof(out), &iosb) == STATUS_ACCESS_VIOLATION);
    request[2] = 3;
    assert(send(64, sizeof(out)) == STATUS_NOT_SUPPORTED);
    std::memcpy(in + 48, u"RSA", sizeof(u"RSA"));
    assert(send(54, sizeof(out)) == STATUS_INVALID_PARAMETER);
    assert(send(56, sizeof(out)) == STATUS_SUCCESS);
    auto rsa_size = iosb.Information;
    assert(rsa_size > 96 && rsa_size < sizeof(out) && out[rsa_size] == 0x5a);
    assert(send(56, rsa_size - 1) == STATUS_BUFFER_OVERFLOW);
    std::memcpy(lengths, out, sizeof(lengths));
    assert(lengths[1] == rsa_size && iosb.Information == 8);
    request[2] = 2;
    assert(send(56, sizeof(out)) == STATUS_NOT_SUPPORTED);
    request[2] = 0;
    assert(send(56, rsa_size) == STATUS_SUCCESS);
    auto field = [&](size_t at) {
        uint64_t x;
        assert(at <= rsa_size - sizeof(x));
        std::memcpy(&x, out + at, sizeof(x));
        return x;
    };
    auto ref = field(field(8));
    assert(field(ref) == 3 && field(ref + 24) == 1);
    auto prop = field(field(ref + 32));
    auto name = field(prop);
    assert(name <= rsa_size - sizeof(u"KeyLength"));
    assert(!std::memcmp(out + name, u"KeyLength", sizeof(u"KeyLength")));
    assert(field(prop + 8) == 4 && field(field(prop + 16)) != 0);
    std::memcpy(in + 48, u"ZZZ", sizeof(u"ZZZ"));
    assert(send(56, sizeof(out)) == STATUS_NOT_SUPPORTED);
    std::memcpy(in + 48, u"RSA", sizeof(u"RSA"));
    request[2] = 6;
    request[3] = UINT64_MAX;
    request[5] = 1;
    assert(send(48, sizeof(out)) == STATUS_SUCCESS);
    auto iface_size = iosb.Information;
    assert(iface_size > 96 && iface_size < sizeof(out) && out[iface_size] == 0x5a);
    assert(field(0) == 1);
    auto iface_ref = field(field(8));
    assert(field(iface_ref) == 6);
    auto fn = field(iface_ref + 8);
    auto prov = field(iface_ref + 16);
    assert(fn >= 96 && fn + sizeof(u"RNG") <= iface_size);
    assert(!std::memcmp(out + fn, u"RNG", sizeof(u"RNG")));
    assert(prov >= 96 && prov + sizeof(u"Microsoft Primitive Provider") <= iface_size);
    assert(!std::memcmp(out + prov, u"Microsoft Primitive Provider",
        sizeof(u"Microsoft Primitive Provider")));
    assert(send(48, iface_size - 1) == STATUS_BUFFER_OVERFLOW);
    std::memcpy(lengths, out, sizeof(lengths));
    assert(lengths[1] == iface_size && iosb.Information == 8);
    assert(send(48, iface_size) == STATUS_SUCCESS);
    request[2] = 0;
    request[3] = 48;
    request[5] = 0x200000001;
    NtVfs::instance().set_root(argv[2]);
    assert(send(56, sizeof(out)) == STATUS_OBJECT_NAME_NOT_FOUND);
    std::memcpy(in + 48, u"SHA256", sizeof(u"SHA256"));
    assert(send(64, sizeof(out)) == STATUS_OBJECT_NAME_NOT_FOUND);
    std::puts("[PASS] Provider metadata, missing DLL, lengths and unsupported requests");
}
