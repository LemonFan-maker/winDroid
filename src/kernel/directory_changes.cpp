#include "ntkernel/directory_changes.hpp"

#include <cerrno>
#include <chrono>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <filesystem>
#include <poll.h>
#include <stdexcept>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <unistd.h>
#include <unordered_set>
#include <utility>

namespace ntkernel {
namespace {
constexpr ULONG file_name = 1;
constexpr ULONG dir_name = 2;
constexpr ULONG attributes = 4;
constexpr ULONG last_write = 16;
constexpr uint32_t names = IN_CREATE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO;

struct Fd {
    int value;
    ~Fd() { if (value >= 0) ::close(value); }
};

bool append(std::vector<uint8_t>& data, size_t limit, size_t& last, ULONG action,
    const std::string& relative) {
    std::u16string wide;
    try {
        wide = std::filesystem::path(relative).u16string();
    } catch (const std::runtime_error&) {
        return false;
    }
    for (auto& c : wide) if (c == '/') c = '\\';
    const size_t pos = (data.size() + 3) & ~size_t{3};
    const size_t length = wide.size() * sizeof(char16_t);
    if (pos + 12 + length > limit) return false;
    data.resize(pos + 12 + length);
    if (pos) {
        const ULONG offset = pos - last;
        std::memcpy(data.data() + last, &offset, 4);
    }
    const ULONG bytes = length;
    std::memcpy(data.data() + pos + 4, &action, 4);
    std::memcpy(data.data() + pos + 8, &bytes, 4);
    std::memcpy(data.data() + pos + 12, wide.data(), length);
    last = pos;
    return true;
}

bool beneath(const std::string& child, const std::string& parent) {
    return child == parent || (child.starts_with(parent) && child[parent.size()] == '/');
}
}

DirectoryChanges::~DirectoryChanges() {
    if (fd_ >= 0) ::close(fd_);
    if (root_ >= 0) ::close(root_);
}

NTSTATUS DirectoryChanges::start(int directory, ULONG filter, bool tree) {
    if (fd_ >= 0 || !filter) return STATUS_INVALID_PARAMETER;
    if (filter & ~(file_name | dir_name | attributes | last_write)) return STATUS_NOT_SUPPORTED;
    root_ = ::openat(directory, ".", O_RDONLY | O_CLOEXEC | O_DIRECTORY);
    if (root_ < 0) return STATUS_ACCESS_DENIED;
    fd_ = ::inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (fd_ < 0) return STATUS_NOT_SUPPORTED;
    filter_ = filter;
    tree_ = tree;
    bool populated = false;
    return add(root_, "", 0, populated) ? STATUS_SUCCESS : STATUS_NOT_SUPPORTED;
}

bool DirectoryChanges::add(int dir, const std::string& path, size_t depth, bool& populated) {
    if (depth > 64 || paths_.size() >= 512 || path.size() > 32767) return false;
    uint32_t mask = IN_ONLYDIR | IN_DELETE_SELF | IN_MOVE_SELF;
    if (tree_ || (filter_ & (file_name | dir_name))) mask |= names;
    if (filter_ & attributes) mask |= IN_ATTRIB;
    if (filter_ & last_write) mask |= IN_MODIFY;
    const std::string link = "/proc/self/fd/" + std::to_string(dir);
    int wd = ::inotify_add_watch(fd_, link.c_str(), mask);
    if (wd < 0) return false;
    auto [it, inserted] = paths_.emplace(wd, path);
    if (!inserted) return it->second == path;
    if (!depth) top_ = wd;
    if (!tree_) return true;
    Fd scan{::openat(dir, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC)};
    if (scan.value < 0) return false;
    DIR* stream = ::fdopendir(scan.value);
    if (!stream) return false;
    scan.value = -1;
    bool ok = true;
    while (ok) {
        errno = 0;
        auto* item = ::readdir(stream);
        if (!item) {
            ok = !errno;
            break;
        }
        const std::string name = item->d_name;
        if (name == "." || name == "..") continue;
        populated = true;
        if (item->d_type != DT_DIR && item->d_type != DT_UNKNOWN) continue;
        if (item->d_type == DT_UNKNOWN) {
            struct stat st{};
            if (::fstatat(dir, name.c_str(), &st, AT_SYMLINK_NOFOLLOW)) {
                ok = errno == ENOENT;
                continue;
            }
            if (!S_ISDIR(st.st_mode)) continue;
        }
        Fd child{::openat(dir, name.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
        if (child.value < 0) {
            ok = errno == ENOENT;
            continue;
        }
        ok = name.find('\\') == std::string::npos &&
            add(child.value, path.empty() ? name : path + "/" + name, depth + 1, populated);
    }
    ::closedir(stream);
    return ok;
}

bool DirectoryChanges::attach(const std::string& path) {
    Fd dir{-1};
    size_t start = 0;
    size_t depth = 0;
    for (;;) {
        size_t end = path.find('/', start);
        std::string name = path.substr(start, end - start);
        int parent = dir.value >= 0 ? dir.value : root_;
        int next = ::openat(parent, name.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        if (next < 0) return false;
        if (dir.value >= 0) ::close(dir.value);
        dir.value = next;
        ++depth;
        if (end == std::string::npos) break;
        start = end + 1;
    }
    bool populated = false;
    return add(dir.value, path, depth, populated) && !populated;
}

void DirectoryChanges::detach(const std::string& path) {
    for (auto it = paths_.begin(); it != paths_.end();) {
        if (beneath(it->second, path)) {
            ::inotify_rm_watch(fd_, it->first);
            it = paths_.erase(it);
        } else ++it;
    }
}

NTSTATUS DirectoryChanges::collect(std::vector<uint8_t>& result, size_t limit) {
    result.clear();
    alignas(inotify_event) uint8_t input[65536];
    const ssize_t amount = ::read(fd_, input, sizeof(input) / 2);
    if (amount < 0 && (errno == EINTR || errno == EAGAIN)) return STATUS_PENDING;
    if (amount <= 0) return STATUS_UNSUCCESSFUL;
    size_t size = static_cast<size_t>(amount);
    std::vector<uint8_t> data;
    size_t last = 0;
    std::unordered_map<uint32_t, std::string> moves;
    std::unordered_set<uint32_t> arrivals;
    std::unordered_set<uint32_t> departed;
    size_t cursor = 0;
    // Rename cookies can straddle reads.
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(10);
    for (;;) {
        while (cursor < size) {
            const auto& e = *reinterpret_cast<const inotify_event*>(input + cursor);
            cursor += sizeof(e) + e.len;
            if (e.mask & IN_MOVED_FROM) departed.insert(e.cookie);
            if (e.mask & IN_MOVED_TO) {
                arrivals.insert(e.cookie);
                departed.erase(e.cookie);
            }
        }
        if (departed.empty()) break;
        if (sizeof(input) - size < 512) return STATUS_NOTIFY_ENUM_DIR;
        auto left = std::chrono::ceil<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now()).count();
        if (left <= 0) break;
        pollfd ready{fd_, POLLIN, 0};
        int n = ::poll(&ready, 1, static_cast<int>(left));
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) return STATUS_UNSUCCESSFUL;
        if (!n) break;
        ssize_t extra = ::read(fd_, input + size, sizeof(input) - size);
        if (extra < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        if (extra <= 0) return STATUS_UNSUCCESSFUL;
        size += static_cast<size_t>(extra);
    }
    auto emit = [&](ULONG action, const std::string& path) {
        return append(data, limit, last, action, path);
    };
    auto relative = [&](const inotify_event& e) {
        const auto& parent = paths_.at(e.wd);
        return parent.empty() ? std::string(e.name) : parent + "/" + e.name;
    };
    for (size_t i = 0; i < size;) {
        const auto& e = *reinterpret_cast<const inotify_event*>(input + i);
        i += sizeof(e) + e.len;
        if (e.mask & (IN_Q_OVERFLOW | IN_UNMOUNT)) return STATUS_NOTIFY_ENUM_DIR;
        if (!paths_.contains(e.wd)) continue;
        if (e.mask & IN_IGNORED) return STATUS_NOTIFY_ENUM_DIR;
        if (!e.len) {
            if (e.mask & IN_DELETE_SELF) {
                if (e.wd == top_) return STATUS_NOTIFY_ENUM_DIR;
                const auto path = paths_.at(e.wd);
                detach(path);
            }
            continue;
        }
        if (std::strchr(e.name, '\\')) return STATUS_NOTIFY_ENUM_DIR;
        const bool dir = e.mask & IN_ISDIR;
        const bool include = filter_ & (dir ? dir_name : file_name);
        const std::string path = relative(e);
        if ((e.mask & IN_MOVED_FROM) && arrivals.contains(e.cookie)) {
            moves.emplace(e.cookie, path);
            continue;
        }
        if (e.mask & IN_MOVED_TO) {
            auto old = moves.find(e.cookie);
            if (old != moves.end()) {
                if (tree_ && dir) {
                    for (auto& [wd, child] : paths_) {
                        if (beneath(child, old->second)) child.replace(0, old->second.size(), path);
                    }
                }
                if (include && (!emit(4, old->second) || !emit(5, path))) return STATUS_NOTIFY_ENUM_DIR;
                moves.erase(old);
                continue;
            }
        }
        if (e.mask & (IN_CREATE | IN_MOVED_TO)) {
            if (tree_ && dir && !attach(path)) return STATUS_NOTIFY_ENUM_DIR;
            if (include && !emit(1, path)) return STATUS_NOTIFY_ENUM_DIR;
        } else if (e.mask & (IN_DELETE | IN_MOVED_FROM)) {
            if (tree_ && dir) detach(path);
            if (include && !emit(2, path)) return STATUS_NOTIFY_ENUM_DIR;
        } else if (((e.mask & IN_ATTRIB) && (filter_ & attributes)) ||
            ((e.mask & IN_MODIFY) && (filter_ & last_write))) {
            if (!emit(3, path)) return STATUS_NOTIFY_ENUM_DIR;
        }
    }
    if (!moves.empty()) return STATUS_NOTIFY_ENUM_DIR;
    if (data.empty()) return STATUS_PENDING;
    result = std::move(data);
    return STATUS_SUCCESS;
}
}
