#include "ntkernel/object.hpp"
#include "ntkernel/vm.hpp"

#include <algorithm>
#include <cctype>
#include <sys/mman.h>
#include <unistd.h>

namespace ntkernel {
NtObject::~NtObject() {
    if (close_fd_on_destroy && fd >= 0) {
        ::close(fd);
    }
    if (child_resume_fd >= 0) {
        ::close(child_resume_fd);
    }
    if (child_state_fd >= 0) {
        ::close(child_state_fd);
    }
    if (child_ctrl_fd >= 0) {
        ::close(child_ctrl_fd);
    }
    if (thread_owns_mem && thread_exited) {
        if (thread_stack_limit != 0 && thread_stack_base > thread_stack_limit) {
            auto guard = PendingUserWrite::revoke(thread_stack_limit, thread_stack_base - thread_stack_limit);
            host_munmap(reinterpret_cast<void*>(thread_stack_limit),
                static_cast<size_t>(thread_stack_base - thread_stack_limit));
            thread_stack_limit = 0;
            thread_stack_base = 0;
        }
        if (thread_teb_va != 0) {
            auto guard = PendingUserWrite::revoke(thread_teb_va, 8192);
            host_munmap(reinterpret_cast<void*>(thread_teb_va), 8192);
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

    auto security = std::make_shared<NtObject>();
    security->type = NtObjectType::Directory;
    security->name = "\\Security";
    register_named(security->name, security);
    kernel_objects_.push_back(std::move(security));

    auto ksec = std::make_shared<NtObject>();
    ksec->type = NtObjectType::Event;
    ksec->name = "\\SECURITY\\LSA_AUTHENTICATION_INITIALIZED";
    ksec->manual_reset = true;
    ksec->signaled = false;
    register_named(ksec->name, ksec);
    kernel_objects_.push_back(std::move(ksec));
}

static ULONG file_access_mask(ULONG mask) {
    constexpr ULONG generic_read = 0x80000000u;
    constexpr ULONG generic_write = 0x40000000u;
    constexpr ULONG generic_execute = 0x20000000u;
    constexpr ULONG generic_all = 0x10000000u;
    if (mask & generic_read) mask |= 0x120089;
    if (mask & generic_write) mask |= 0x120116;
    if (mask & generic_execute) mask |= 0x1200a0;
    if (mask & generic_all) mask |= 0x1f01ff;
    return mask & 0x0fffffff;
}

HANDLE ObjectManager::insert(std::shared_ptr<NtObject> obj, ULONG access) {
    if (obj->type == NtObjectType::File || obj->type == NtObjectType::CmApi ||
        obj->type == NtObjectType::Pipe)
        access = file_access_mask(access);
    std::lock_guard<std::mutex> lk(mu_);
    HANDLE h = next_handle_;
    next_handle_ += 4;
    table_[h] = {std::move(obj), access};
    return h;
}

HANDLE ObjectManager::insert_fixed(HANDLE fixed_handle, std::shared_ptr<NtObject> obj) {
    std::lock_guard<std::mutex> lk(mu_);
    table_[fixed_handle] = {std::move(obj), 0};
    return fixed_handle;
}

// nt object handles ignore low 2 tag bits
static HANDLE normalize_handle(HANDLE h) {
    return h & ~HANDLE{3};
}

std::shared_ptr<NtObject> ObjectManager::get(HANDLE h, ULONG* access) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = table_.find(normalize_handle(h));
    if (it == table_.end()) return nullptr;
    if (access) *access = it->second.access;
    return it->second.object;
}

ULONG ObjectManager::handle_count(const NtObject* obj) {
    std::lock_guard lk(mu_);
    return static_cast<ULONG>(std::count_if(table_.begin(), table_.end(),
        [&](const auto& entry) { return entry.second.object.get() == obj; }));
}

HANDLE ObjectManager::duplicate(HANDLE h, ULONG mask) {
    std::lock_guard lk(mu_);
    auto it = table_.find(normalize_handle(h));
    if (it == table_.end()) return 0;
    const auto type = it->second.object->type;
    if (type == NtObjectType::File || type == NtObjectType::CmApi ||
        type == NtObjectType::Pipe) mask = file_access_mask(mask);
    HANDLE dest = next_handle_;
    next_handle_ += 4;
    table_.emplace(dest, HandleEntry{it->second.object, it->second.access & mask});
    return dest;
}

bool ObjectManager::close(HANDLE h) {
    std::shared_ptr<NtObject> obj;
    void (*cleanup)(NtObject*) = nullptr;
    {
        std::lock_guard lk(mu_);
        auto it = table_.find(normalize_handle(h));
        if (it == table_.end()) return false;
        if (it->second.protect_from_close) return false;
        obj = std::move(it->second.object);
        table_.erase(it);
        if (obj->directory_io) cleanup = obj->directory_io->on_close.load();
        if (!cleanup && obj->type != NtObjectType::AlpcPort &&
            obj->type != NtObjectType::WaitCompletionPacket &&
            obj->type != NtObjectType::IoCompletion &&
            obj->type != NtObjectType::WorkerFactory &&
            obj->type != NtObjectType::Section &&
            !(obj->session_sync_id && (obj->type == NtObjectType::Event ||
                obj->type == NtObjectType::Mutant))) return true;
        if (std::any_of(table_.begin(), table_.end(),
            [&](const auto& pair) { return pair.second.object == obj; })) return true;
    }
    if (cleanup) cleanup(obj.get());
    else obj->on_last_handle();
    return true;
}

bool ObjectManager::get_handle_flags(HANDLE h, bool& inherit, bool& protect_from_close) {
    std::lock_guard lk(mu_);
    auto it = table_.find(normalize_handle(h));
    if (it == table_.end()) return false;
    inherit = it->second.inherit;
    protect_from_close = it->second.protect_from_close;
    return true;
}

bool ObjectManager::set_handle_flags(HANDLE h, bool inherit, bool protect_from_close) {
    std::lock_guard lk(mu_);
    auto it = table_.find(normalize_handle(h));
    if (it == table_.end()) return false;
    it->second.inherit = inherit;
    it->second.protect_from_close = protect_from_close;
    return true;
}

std::shared_ptr<NtObject> ObjectManager::completion_consumer(const NtObject* queue) {
    std::lock_guard lock(mu_);
    auto current = queue->iocp_worker_factory.lock();
    std::shared_ptr<NtObject> owner;
    for (const auto& [handle, entry] : table_) {
        if (entry.object == current) return current;
        if (!owner && entry.object.get() == queue) owner = entry.object;
        if (entry.object->wf_iocp.get() == queue) owner = entry.object;
    }
    return owner;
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

bool ObjectManager::equal_name_ci(std::string_view a, std::string_view b) {
    return std::equal(a.begin(), a.end(), b.begin(), b.end(), [](unsigned char x, unsigned char y) {
        return std::tolower(x) == std::tolower(y);
    });
}

void ObjectManager::register_named(const std::string& full_name, std::shared_ptr<NtObject> obj) {
    if (full_name.empty() || !obj) return;
    std::string key = obj->type == NtObjectType::Event ? full_name : normalize_obj_name(full_name);
    if (key.empty()) return;
    std::lock_guard<std::mutex> lk(mu_);
    named_objects_[key] = obj;
}

std::shared_ptr<NtObject> ObjectManager::find_named(const std::string& full_name, NtObjectType expected_type,
    bool ignore_case) {
    if (full_name.empty()) return nullptr;
    const bool event = expected_type == NtObjectType::Event;
    std::string key = event ? full_name : normalize_obj_name(full_name);
    std::lock_guard<std::mutex> lk(mu_);
    auto it = named_objects_.find(key);
    if (event && ignore_case && (it == named_objects_.end() || it->second.expired())) {
        it = std::find_if(named_objects_.begin(), named_objects_.end(), [&](const auto& entry) {
            return !entry.second.expired() && equal_name_ci(entry.first, key);
        });
    }
    if (it == named_objects_.end()) return nullptr;
    auto sp = it->second.lock();
    if (!sp) {
        named_objects_.erase(it);
        return nullptr;
    }
    if (sp->type != expected_type) return nullptr;
    return sp;
}

const char* ObjectManager::type_name(NtObjectType type) {
    switch (type) {
    case NtObjectType::File: return "File";
    case NtObjectType::Console: return "File";
    case NtObjectType::Event: return "Event";
    case NtObjectType::Mutant: return "Mutant";
    case NtObjectType::Semaphore: return "Semaphore";
    case NtObjectType::Section: return "Section";
    case NtObjectType::Directory: return "Directory";
    case NtObjectType::SymbolicLink: return "SymbolicLink";
    case NtObjectType::Key: return "Key";
    case NtObjectType::Process: return "Process";
    case NtObjectType::Thread: return "Thread";
    case NtObjectType::Token: return "Token";
    case NtObjectType::IoCompletion: return "IoCompletion";
    case NtObjectType::WaitCompletionPacket: return "WaitCompletionPacket";
    case NtObjectType::WorkerFactory: return "TpWorkerFactory";
    case NtObjectType::Timer: return "Timer";
    case NtObjectType::WindowStation: return "WindowStation";
    case NtObjectType::Desktop: return "Desktop";
    case NtObjectType::AlpcPort: return "ALPC Port";
    case NtObjectType::ReserveObject: return "UserApcReserve";
    case NtObjectType::CmApi: return "Key";
    case NtObjectType::Pipe: return "File";
    case NtObjectType::CompositionSurface: return "CompositionSurface";
    case NtObjectType::CompositionResource: return "CompositionResource";
    case NtObjectType::CompositionInputSink: return "CompositionInputSink";
    case NtObjectType::DxgkSharedObject: return "DxgkSharedObject";
    }
    return "Object";
}

std::vector<ObjectManager::DirectoryEntry> ObjectManager::list_directory(const std::string& dir_path) {
    std::string norm_dir = normalize_obj_name(dir_path);
    while (norm_dir.size() > 1 && norm_dir.back() == '\\') norm_dir.pop_back();
    if (norm_dir.empty()) return {};

    std::unordered_map<std::string, DirectoryEntry> found;
    auto add_entry = [&](std::string name, std::string type_name, bool concrete) {
        if (name.empty()) return;
        std::string key = normalize_obj_name(name);
        auto it = found.find(key);
        if (it == found.end() || (concrete && it->second.type_name == "Directory")) {
            found[std::move(key)] = {std::move(name), std::move(type_name)};
        }
    };

    {
        std::lock_guard<std::mutex> lk(mu_);
        for (auto it = named_objects_.begin(); it != named_objects_.end();) {
            auto sp = it->second.lock();
            if (!sp) {
                it = named_objects_.erase(it);
                continue;
            }
            const std::string& key = it->first;
            ++it;

            std::string full = sp->name.empty() ? key : sp->name;
            for (char& ch : full) {
                if (ch == '/') ch = '\\';
            }
            std::string norm_full = normalize_obj_name(full);
            size_t rem_off = 0;
            if (norm_dir == "\\") {
                if (norm_full.size() <= 1 || norm_full[0] != '\\') continue;
                rem_off = 1;
            } else {
                if (norm_full.size() <= norm_dir.size() + 1) continue;
                if (norm_full.compare(0, norm_dir.size(), norm_dir) != 0) continue;
                if (norm_full[norm_dir.size()] != '\\') continue;
                rem_off = norm_dir.size() + 1;
            }

            std::string_view rem(full.data() + rem_off, full.size() - rem_off);
            size_t slash = rem.find('\\');
            if (slash == std::string_view::npos) {
                add_entry(std::string(rem), ObjectManager::type_name(sp->type), true);
            } else if (slash > 0) {
                add_entry(std::string(rem.substr(0, slash)), "Directory", false);
            }
        }
    }

    if (norm_dir == "\\knowndlls") {
        add_entry("KnownDllPath", "SymbolicLink", true);
    } else if (norm_dir == "\\??") {
        add_entry("C:", "SymbolicLink", true);
    }

    std::vector<DirectoryEntry> result;
    result.reserve(found.size());
    for (auto& [key, entry] : found) {
        result.push_back(std::move(entry));
    }
    std::sort(result.begin(), result.end(), [](const DirectoryEntry& a, const DirectoryEntry& b) {
        return normalize_obj_name(a.name) < normalize_obj_name(b.name);
    });
    return result;
}
}
