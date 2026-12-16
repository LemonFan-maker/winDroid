#pragma once

#include "ntkernel/nt_types.hpp"

#include <string>
#include <unordered_map>
#include <vector>

namespace ntkernel {
inline constexpr NTSTATUS STATUS_NOTIFY_ENUM_DIR = 0x10c;

class DirectoryChanges {
public:
    DirectoryChanges() = default;
    DirectoryChanges(const DirectoryChanges&) = delete;
    DirectoryChanges& operator=(const DirectoryChanges&) = delete;
    ~DirectoryChanges();
    NTSTATUS start(int directory, ULONG filter, bool tree);
    int descriptor() const { return fd_; }
    NTSTATUS collect(std::vector<uint8_t>& result, size_t limit);

private:
    int fd_ = -1;
    int root_ = -1;
    int top_ = -1;
    ULONG filter_ = 0;
    bool tree_ = false;
    std::unordered_map<int, std::string> paths_;

    bool add(int dir, const std::string& path, size_t depth, bool& populated);
    bool attach(const std::string& path);
    void detach(const std::string& path);
};
}
