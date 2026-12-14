#include "ntkernel/object.hpp"

#include <unistd.h>

namespace ntkernel {
NtObject::~NtObject() {
    if (close_fd_on_destroy && fd >= 0) {
        ::close(fd);
    }
}

ObjectManager& ObjectManager::instance() {
    static ObjectManager mgr;
    return mgr;
}

void ObjectManager::init_standard_handles() {
    auto mk_console = [](int host_fd, const char* name) {
        auto obj = std::make_shared<NtObject>();
        obj->type = NtObjectType::Console;
        obj->fd = host_fd;
        obj->name = name;
        obj->close_fd_on_destroy = false;
        return obj;
    };

    insert_fixed(STD_INPUT_HANDLE_VAL, mk_console(STDIN_FILENO, "\\Device\\ConDrv\\In"));
    insert_fixed(STD_OUTPUT_HANDLE_VAL, mk_console(STDOUT_FILENO, "\\Device\\ConDrv\\Out"));
    insert_fixed(STD_ERROR_HANDLE_VAL, mk_console(STDERR_FILENO, "\\Device\\ConDrv\\Err"));
}

HANDLE ObjectManager::insert(std::shared_ptr<NtObject> obj) {
    std::lock_guard<std::mutex> lk(mu_);
    HANDLE h = next_handle_;
    next_handle_ += 4;
    table_[h] = std::move(obj);
    return h;
}

HANDLE ObjectManager::insert_fixed(HANDLE fixed_handle, std::shared_ptr<NtObject> obj) {
    std::lock_guard<std::mutex> lk(mu_);
    table_[fixed_handle] = std::move(obj);
    return fixed_handle;
}

std::shared_ptr<NtObject> ObjectManager::get(HANDLE h) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = table_.find(h);
    if (it == table_.end()) return nullptr;
    return it->second;
}

bool ObjectManager::close(HANDLE h) {
    std::lock_guard<std::mutex> lk(mu_);
    return table_.erase(h) > 0;
}
}
