#pragma once

#include "ntkernel/nt_types.hpp"

#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>

namespace ntkernel {
enum class NtObjectType {
    File,
    Console,
    Event,
    Section,
    Key,
    Process,
    Thread,
};

struct NtObject {
    NtObjectType type;
    int fd = -1;
    std::string name;
    bool manual_reset = false;
    bool signaled = false;
    bool close_fd_on_destroy = true;

    virtual ~NtObject();
};

class ObjectManager {
public:
    static ObjectManager& instance();

    void init_standard_handles();

    HANDLE insert(std::shared_ptr<NtObject> obj);
    HANDLE insert_fixed(HANDLE fixed_handle, std::shared_ptr<NtObject> obj);
    std::shared_ptr<NtObject> get(HANDLE h);
    bool close(HANDLE h);

private:
    ObjectManager() = default;

    std::mutex mu_;
    HANDLE next_handle_ = 0x100;
    std::unordered_map<HANDLE, std::shared_ptr<NtObject>> table_;
};

class NtVfs {
public:
    static NtVfs& instance();

    void set_root(const std::string& host_root);
    const std::string& root() const { return root_; }

    static std::string utf16_to_utf8(const UNICODE_STRING& us);

    bool resolve_nt_path(const std::string& nt_path, std::string& host_path) const;

private:
    NtVfs() = default;
    std::string root_ = ".";
};
}
