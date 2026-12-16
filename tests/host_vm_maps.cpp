#include "ntkernel/vm.hpp"

#include <cstdio>
#include <cstdlib>
#include <sys/mman.h>
#include <unistd.h>

using namespace ntkernel;

static void expect(bool value, const char* message) {
    if (value) return;
    std::fprintf(stderr, "FAIL: %s\n", message);
    std::exit(1);
}

int main() {
    const size_t page = sysconf(_SC_PAGESIZE);
    auto* addr = static_cast<char*>(mmap(nullptr, 4 * page, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    expect(addr != MAP_FAILED, "mapping");
    expect(!mprotect(addr + page, page, PROT_READ), "read-only mapping");
    expect(!mprotect(addr + 2 * page, page, PROT_NONE), "inaccessible mapping");
    expect(!munmap(addr + 3 * page, page), "unmapped page");
    expect(readable_user_buffer(addr + page - 1, 2), "read across map boundary");
    expect(writable_user_buffer(addr + page - 1, 1), "exact map boundary");
    expect(!writable_user_buffer(addr + page - 1, 2), "read-only tail rejects write");
    expect(!readable_user_buffer(addr + 2 * page - 1, 2), "inaccessible tail rejects read");
    expect(!readable_user_buffer(addr + 3 * page, 1), "unmapped page rejects read");
    expect(!readable_user_buffer(nullptr, 1), "null rejects read");
    expect(!writable_user_buffer(addr, static_cast<size_t>(-1)), "overflow rejects write");
    VmRegion region{};
    expect(VirtualMemoryManager::instance().query(reinterpret_cast<uint64_t>(addr + page), region)
        == STATUS_SUCCESS && region.protect == PAGE_READONLY, "original map protection");
    expect(!mprotect(addr + page, page, PROT_READ | PROT_WRITE), "restore write access");
    expect(writable_user_buffer(addr + page - 1, 2), "permission update immediately visible");
    expect(!munmap(addr, 3 * page), "mapping cleanup");
    std::puts("[PASS] Live mapping permissions across pages and protection changes");
}
