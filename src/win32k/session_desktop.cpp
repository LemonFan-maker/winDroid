#include "ntkernel/session.hpp"

#include <algorithm>
#include <cstdio>
#include <unistd.h>

namespace ntkernel {
bool SessionServer::can_launch() const {
    return active_ && !cfg_.self_exe.empty() && !cfg_.root_dir.empty();
}

bool SessionServer::launch_app(const std::string& app_name) {
    if (!can_launch()) return false;
    struct App { const char* name; const char* path; const char* offset; };
    static constexpr App apps[] = {
        {"notepad", "System32/notepad.exe", "142,54"},
        {"regedit", "regedit.exe", "-134,-34"},
        {"winver", "System32/winver.exe", "294,92"},
    };
    for (const auto& app : apps) {
        if (app_name != app.name) continue;
        auto existing = launched_.find(app_name);
        if (existing != launched_.end()) {
            for (auto it = z_order_.rbegin(); it != z_order_.rend(); ++it) {
                const auto& s = surfaces_.at(*it);
                if (s.visible && clients_.at(s.client_id).pid == static_cast<uint32_t>(existing->second)) {
                    return handle_window_action(*it, WindowAction::Activate);
                }
            }
            return true;
        }
        std::string path = cfg_.root_dir + "/Windows/" + app.path;
        if (::access(path.c_str(), R_OK) != 0) {
            std::fprintf(stderr, "[ntserver] Cannot read launcher target '%s'\n", path.c_str());
            return false;
        }
        pid_t pid = ::fork();
        if (pid < 0) return false;
        if (pid == 0) {
            ::execl(cfg_.self_exe.c_str(), cfg_.self_exe.c_str(), cfg_.trap_arg.c_str(),
                "--session", cfg_.sock_path.c_str(), "--root", cfg_.root_dir.c_str(),
                "--boot-ntdll", "--window-offset", app.offset, path.c_str(), static_cast<char*>(nullptr));
            ::_exit(127);
        }
        launched_[app_name] = pid;
        return true;
    }
    return false;
}

std::vector<SessionWindowInfo> SessionServer::list_windows() const {
    std::vector<SessionWindowInfo> windows;
    for (const auto& [hwnd, s] : surfaces_) {
        if (!s.visible || !s.mapped) continue;
        windows.push_back({hwnd, s.title.empty() ? s.cls_name : s.title,
            s.visible, s.minimized, s.maximized, hwnd == focused_hwnd_,
            s.x, s.y, s.w, s.h, s.style});
    }
    std::sort(windows.begin(), windows.end(), [](const auto& a, const auto& b) {
        return a.hwnd < b.hwnd;
    });
    return windows;
}

void SessionServer::mark_full_damage() {
    full_damage_ = true;
}

void SessionServer::mark_damage(int x, int y, int w, int h) {
    if (full_damage_ || w <= 0 || h <= 0) return;
    int left = std::max(0, x), top = std::max(0, y);
    int right = std::min<int64_t>(fb_w_, static_cast<int64_t>(x) + w);
    int bottom = std::min<int64_t>(fb_h_, static_cast<int64_t>(y) + h);
    if (right <= left || bottom <= top) return;
    if (damage_x1_ == 0) {
        damage_x0_ = left;
        damage_y0_ = top;
    } else {
        damage_x0_ = std::min(damage_x0_, left);
        damage_y0_ = std::min(damage_y0_, top);
    }
    damage_x1_ = std::max(damage_x1_, right);
    damage_y1_ = std::max(damage_y1_, bottom);
}

void SessionServer::get_last_damage(int& x, int& y, int& w, int& h) const {
    x = last_dmg_x_;
    y = last_dmg_y_;
    w = last_dmg_w_;
    h = last_dmg_h_;
}

const std::vector<uint32_t>& SessionServer::composite_frame(uint32_t& out_w, uint32_t& out_h) {
    out_w = fb_w_;
    out_h = fb_h_;
    const size_t size = static_cast<size_t>(fb_w_) * fb_h_;
    if (fb_.size() != size) {
        fb_.resize(size);
        mark_full_damage();
    }
    if (full_damage_) {
        full_damage_ = false;
        mark_damage(0, 0, fb_w_, fb_h_);
    }
    int left = damage_x0_, top = damage_y0_, right = damage_x1_, bottom = damage_y1_;
    last_dmg_x_ = left;
    last_dmg_y_ = top;
    last_dmg_w_ = right - left;
    last_dmg_h_ = bottom - top;
    damage_x0_ = damage_y0_ = damage_x1_ = damage_y1_ = 0;
    if (left == right) return fb_;

    for (int y = top; y < bottom; ++y) {
        auto* row = fb_.data() + static_cast<size_t>(y) * fb_w_;
        std::fill(row + left, row + right, 0xFF1E1E1Eu);
    }
    for (uint64_t hwnd : z_order_) {
        const auto& s = surfaces_.at(hwnd);
        if (!s.drawable()) continue;
        int x0 = std::max(left, s.x), y0 = std::max(top, s.y);
        int x1 = std::min<int64_t>(right, static_cast<int64_t>(s.x) + s.w);
        int y1 = std::min<int64_t>(bottom, static_cast<int64_t>(s.y) + s.h);
        if (x0 >= x1 || y0 >= y1) continue;
        for (int y = y0; y < y1; ++y) {
            const auto* src = s.mapped + static_cast<size_t>(y - s.y) * s.w;
            auto* dst = fb_.data() + static_cast<size_t>(y) * fb_w_;
            for (int x = x0; x < x1; ++x) {
                uint32_t c = src[x - s.x];
                if (c >> 24) dst[x] = c;
            }
        }
    }
    return fb_;
}
}
