#include "ntkernel/object.hpp"

#include <cctype>
#include <sys/mman.h>
#include <unistd.h>

namespace ntkernel {
NtObject::~NtObject() {
    if (close_fd_on_destroy && fd >= 0) {
        ::close(fd);
    }
    if (thread_owns_mem && thread_exited) {
        if (thread_stack_limit != 0 && thread_stack_base > thread_stack_limit) {
            ::munmap(reinterpret_cast<void*>(thread_stack_limit),
                static_cast<size_t>(thread_stack_base - thread_stack_limit));
            thread_stack_limit = 0;
            thread_stack_base = 0;
        }
        if (thread_teb_va != 0) {
            ::munmap(reinterpret_cast<void*>(thread_teb_va), 8192);
            thread_teb_va = 0;
        }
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

std::string ObjectManager::normalize_obj_name(const std::string& raw) {
    std::string out;
    out.reserve(raw.size());
    for (char ch : raw) {
        if (ch == '\0') break;
        if (ch == '/') ch = '\\';
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(ch))));
    }
    return out;
}

void ObjectManager::register_named(const std::string& full_name, std::shared_ptr<NtObject> obj) {
    if (full_name.empty() || !obj) return;
    std::string key = normalize_obj_name(full_name);
    if (key.empty()) return;
    std::lock_guard<std::mutex> lk(mu_);
    named_objects_[key] = obj;
}

std::shared_ptr<NtObject> ObjectManager::find_named(const std::string& full_name, NtObjectType expected_type) {
    if (full_name.empty()) return nullptr;
    std::string key = normalize_obj_name(full_name);
    std::lock_guard<std::mutex> lk(mu_);
    auto it = named_objects_.find(key);
    if (it == named_objects_.end()) return nullptr;
    auto sp = it->second.lock();
    if (!sp) {
        named_objects_.erase(it);
        return nullptr;
    }
    if (sp->type != expected_type) return nullptr;
    return sp;
}
}
