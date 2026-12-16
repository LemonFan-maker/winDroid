#include "ntkernel/object.hpp"
#include "ntkernel/syscall.hpp"

#include <array>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <string_view>

using namespace ntkernel;

int main(int argc, char** argv) {
    assert(argc == 2);
    auto dir = std::make_shared<NtObject>();
    dir->type = NtObjectType::File;
    dir->host_path = argv[1];
    TrapFrame tf{};
    tf.x[0] = ObjectManager::instance().insert(dir);
    IO_STATUS_BLOCK iosb{};
    std::array<uint8_t, 256> buf{};
    uint64_t stack[3] = {0, 0, 1};
    tf.sp = reinterpret_cast<uint64_t>(stack);
    tf.x[4] = reinterpret_cast<uint64_t>(&iosb);
    tf.x[5] = reinterpret_cast<uint64_t>(buf.data());
    tf.x[6] = buf.size();
    tf.x[7] = 12;
    tf.ssn = 0x0035;
    auto& table = SyscallTable::instance();
    assert(table.dispatch(tf) == STATUS_SUCCESS);
    constexpr std::u16string_view filename = u"a-note-é桌面-🌍";
    constexpr std::u16string_view names[] = {u".", u"..", filename, u"b-\u00ff"};
    size_t pos = 0;
    for (size_t i = 0; i < std::size(names); ++i) {
        ULONG next = 0;
        ULONG len = 0;
        assert(pos + 12 <= iosb.Information && iosb.Information <= buf.size());
        std::memcpy(&next, buf.data() + pos, 4);
        std::memcpy(&len, buf.data() + pos + 8, 4);
        assert(len == names[i].size() * 2 && pos + 12 + len <= iosb.Information);
        assert(std::memcmp(buf.data() + pos + 12, names[i].data(), len) == 0);
        if (i + 1 == std::size(names)) assert(next == 0);
        else assert(next >= 12 + len && next % 4 == 0);
        pos += next;
    }

    uint16_t pattern[] = {'a', '*'};
    UNICODE_STRING filter{sizeof(pattern), sizeof(pattern), 0, reinterpret_cast<uint64_t>(pattern)};
    stack[0] = 3;
    stack[1] = reinterpret_cast<uint64_t>(&filter);
    tf.ssn = 0x0158;
    tf.x[7] = 37;
    constexpr size_t end = 104 + filename.size() * 2;
    tf.x[6] = end - 2;
    buf.fill(0x5a);
    assert(table.dispatch(tf) == STATUS_BUFFER_OVERFLOW);
    assert(buf[end - 4] == 0x5a);
    stack[0] = 2;
    tf.x[6] = end;
    assert(table.dispatch(tf) == STATUS_SUCCESS);
    assert(iosb.Information == end && buf[end] == 0x5a);
    assert(std::memcmp(buf.data() + 104, filename.data(), end - 104) == 0);
    uint64_t listed_id = 0;
    std::memcpy(&listed_id, buf.data() + 96, sizeof(listed_id));
    assert(table.dispatch(tf) == STATUS_NO_MORE_FILES);

    auto file = std::make_shared<NtObject>();
    file->type = NtObjectType::File;
    file->host_path = std::string(argv[1]) + "/a-note-é桌面-🌍";
    file->name = "\\??\\C:\\Desktop\\a-note-é桌面-🌍";
    file->fd = ::open(file->host_path.c_str(), O_RDONLY);
    assert(file->fd >= 0);
    TrapFrame info{};
    info.x[0] = ObjectManager::instance().insert(std::move(file));
    info.x[1] = reinterpret_cast<uint64_t>(&iosb);
    info.x[2] = reinterpret_cast<uint64_t>(buf.data());
    info.x[3] = 7;
    info.x[4] = 6;
    info.ssn = 0x0011;
    assert(table.dispatch(info) == STATUS_INFO_LENGTH_MISMATCH);
    info.x[3] = 8;
    assert(table.dispatch(info) == STATUS_SUCCESS && iosb.Information == 8);
    uint64_t queried_id = 0;
    std::memcpy(&queried_id, buf.data(), sizeof(queried_id));
    assert(listed_id && listed_id == queried_id);
    info.x[4] = 35;
    assert(table.dispatch(info) == STATUS_SUCCESS && iosb.Information == 8);
    ULONG result[2]{};
    std::memcpy(result, buf.data(), sizeof(result));
    assert(result[0] == 0x80 && result[1] == 0);
    constexpr std::u16string_view path = u"\\Desktop\\a-note-é桌面-🌍";
    constexpr auto path_bytes = static_cast<ULONG>(path.size() * sizeof(char16_t));
    const UNICODE_STRING path_input{path_bytes, path_bytes, 0, reinterpret_cast<uint64_t>(path.data())};
    for (ULONG info_class : {9u, 18u}) {
        const auto offset = info_class == 9 ? 0u : 96u;
        for (ULONG trim : {0u, 1u, 4u}) {
            const auto cap = offset + sizeof(ULONG) + path_bytes - trim;
            info.x[3] = cap;
            info.x[4] = info_class;
            buf.fill(0x5a);
            assert(table.dispatch(info) == (trim ? STATUS_BUFFER_OVERFLOW : STATUS_SUCCESS));
            const auto copied = (path_bytes - trim) & ~1u;
            ULONG len;
            std::memcpy(&len, buf.data() + offset, sizeof(len));
            assert(len == path_bytes);
            assert(iosb.Information == offset + sizeof(len) + copied);
            assert(std::memcmp(buf.data() + offset + sizeof(len), path.data(), copied) == 0);
            assert(buf[iosb.Information] == 0x5a);
        }
    }
    assert(NtVfs::utf16_to_utf8(path_input) == "\\Desktop\\a-note-é桌面-🌍");
    NtVfs::instance().set_root(std::string(argv[1]) + "/..");
    HANDLE opened{};
    OBJECT_ATTRIBUTES attributes{};
    attributes.Length = sizeof(attributes);
    attributes.ObjectName = reinterpret_cast<uint64_t>(&path_input);
    TrapFrame open{};
    open.ssn = 0x0033;
    open.x[0] = reinterpret_cast<uint64_t>(&opened);
    open.x[1] = 0x80;
    open.x[2] = reinterpret_cast<uint64_t>(&attributes);
    open.x[3] = reinterpret_cast<uint64_t>(&iosb);
    open.x[4] = 7;
    assert(table.dispatch(open) == STATUS_SUCCESS && opened);
    info.x[0] = opened;
    info.x[3] = sizeof(queried_id);
    info.x[4] = 6;
    assert(table.dispatch(info) == STATUS_SUCCESS && iosb.Information == sizeof(queried_id));
    std::memcpy(&queried_id, buf.data(), sizeof(queried_id));
    assert(queried_id == listed_id);
    assert(ObjectManager::instance().close(opened));
    std::puts("[PASS] Per-handle Unicode name length, short buffer and path round trip");
    std::puts("[PASS] Per-handle file ID matches directory FileId and attributes");
    std::puts("[PASS] NT directory names, surrogate pair, exact fit and invalid UTF-8");
}
