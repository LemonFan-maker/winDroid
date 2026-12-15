#include "ntkernel/remote_display.hpp"
#include "ntkernel/drm_panthor.hpp"
#include "ntkernel/session.hpp"
#include "ntkernel/ttf_font.hpp"
#include "ntkernel/win32k.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

namespace ntkernel {
namespace {
void send_all(int fd, const void* data, size_t len) {
    const auto* p = static_cast<const uint8_t*>(data);
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = ::send(fd, p + sent, len - sent, MSG_NOSIGNAL);
        if (n <= 0) break;
        sent += static_cast<size_t>(n);
    }
}

int query_param_int(const std::string& target, const std::string& key, int def_val = 0) {
    std::string pat = key + "=";
    auto pos = target.find(pat);
    if (pos == std::string::npos) return def_val;
    return std::atoi(target.c_str() + pos + pat.size());
}

std::string url_decode(const std::string& raw) {
    std::string out;
    out.reserve(raw.size());
    for (size_t i = 0; i < raw.size(); ++i) {
        if (raw[i] == '+' ) {
            out.push_back(' ');
        } else if (raw[i] == '%' && i + 2 < raw.size() &&
            std::isxdigit(static_cast<unsigned char>(raw[i + 1])) &&
            std::isxdigit(static_cast<unsigned char>(raw[i + 2]))) {
            char hex[3] = {raw[i + 1], raw[i + 2], 0};
            out.push_back(static_cast<char>(std::strtol(hex, nullptr, 16)));
            i += 2;
        } else {
            out.push_back(raw[i]);
        }
    }
    return out;
}

std::string query_param_str(const std::string& target, const std::string& key) {
    std::string pat = key + "=";
    auto pos = target.find(pat);
    if (pos == std::string::npos) return {};
    size_t start = pos + pat.size();
    size_t end = target.find_first_of("& \r\n", start);
    std::string slice = target.substr(start, (end == std::string::npos) ? std::string::npos : (end - start));
    return url_decode(slice);
}

std::string strip_amp(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '&') {
            if (i + 1 < s.size() && s[i + 1] == '&') {
                out.push_back('&');
                ++i;
            }
            continue;
        }
        out.push_back(s[i]);
    }
    return out;
}

std::string lower_str(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    return out;
}

void append_utf8_cp(std::string& dst, uint32_t cp) {
    if (cp == 0 || cp > 0x10FFFFu) return;
    if (cp < 0x80u) {
        dst.push_back(static_cast<char>(cp));
    } else if (cp < 0x800u) {
        dst.push_back(static_cast<char>(0xC0u | (cp >> 6)));
        dst.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp < 0x10000u) {
        dst.push_back(static_cast<char>(0xE0u | (cp >> 12)));
        dst.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        dst.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else {
        dst.push_back(static_cast<char>(0xF0u | (cp >> 18)));
        dst.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
        dst.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        dst.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    }
}

void pop_last_utf8_cp(std::string& s) {
    if (s.empty()) return;
    if (s.size() >= 2 && s[s.size() - 2] == '\r' && s.back() == '\n') {
        s.resize(s.size() - 2);
        return;
    }
    while (!s.empty()) {
        uint8_t b = static_cast<uint8_t>(s.back());
        s.pop_back();
        if ((b & 0xC0u) != 0x80u) break;
    }
}

std::vector<std::string> split_edit_lines(const std::string& s) {
    std::vector<std::string> lines;
    std::string cur;
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '\r') {
            if (i + 1 < s.size() && s[i + 1] == '\n') ++i;
            lines.push_back(cur);
            cur.clear();
        } else if (s[i] == '\n') {
            lines.push_back(cur);
            cur.clear();
        } else {
            cur.push_back(s[i]);
        }
    }
    lines.push_back(cur);
    return lines;
}

void sync_edit_caret_to_end(Win32Window& ed) {
    auto lines = split_edit_lines(ed.title);
    bool is_multi = ((ed.style & 0x0004u) != 0) || (ed.h > 44);
    auto& car = Win32kState::instance().caret();
    car.created = true;
    car.visible = true;
    car.hwnd = ed.hwnd;
    car.width = 2;
    car.height = 17;
    if (!is_multi) {
        car.x = 8 + FontEngine::instance().measure_text_width(ed.title, 14);
        car.y = std::max(2, (ed.h - 17) / 2);
        return;
    }
    const int line_h = 20;
    int vis_lines = std::max(1, (ed.h - 16) / line_h);
    int last_idx = std::max(0, static_cast<int>(lines.size()) - 1);
    if (last_idx >= ed.vscroll.pos + vis_lines) {
        ed.vscroll.pos = last_idx - vis_lines + 1;
    } else if (last_idx < ed.vscroll.pos) {
        ed.vscroll.pos = last_idx;
    }
    int rel_line = std::max(0, last_idx - ed.vscroll.pos);
    car.x = 12 + FontEngine::instance().measure_text_width(lines.back(), 14);
    car.y = 10 + rel_line * line_h;
}

const char* kViewerHtml = R"HTML(<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>winDroid Framebuffer</title>
<style>
  :root { color-scheme: dark; }
  body {
    margin: 0; background: #090d16; color: #e2e8f0;
    font-family: system-ui, -apple-system, "Segoe UI", sans-serif;
    display: flex; flex-direction: column; align-items: center; min-height: 100vh;
  }
  header {
    width: 100%; box-sizing: border-box; padding: 10px 20px;
    background: #111827; border-bottom: 1px solid #1f2937;
    display: flex; justify-content: space-between; align-items: center; font-size: 13px;
  }
  .badge {
    background: #0f172a; border: 1px solid #334155; border-radius: 6px;
    padding: 4px 10px; color: #38bdf8; font-family: ui-monospace, monospace;
  }
  .stage {
    margin: 16px auto; position: relative; border-radius: 10px; overflow: hidden;
    box-shadow: 0 20px 50px rgba(0,0,0,0.65); border: 1px solid #334155;
    max-width: 96vw; outline: none;
  }
  img#screen {
    display: block; width: 1280px; max-width: 96vw; height: auto;
    user-select: none; -webkit-user-drag: none; cursor: default;
  }
  footer { color: #94a3b8; font-size: 12px; margin-bottom: 16px; }
</style>
</head>
<body>
<header>
  <div><strong>winDroid</strong> · Win32k Remote Framebuffer</div>
  <div id="gpu" class="badge">Connecting...</div>
</header>
<div class="stage" tabindex="0" id="stage">
  <img id="screen" src="/frame.bmp?rev=0" width="1280" height="720" alt="winDroid Framebuffer">
</div>
<footer>支持直接点击菜单栏展开下拉菜单、点击编辑框键盘实时打字 / 退格 / 回车、滚轮滚动列表及拖拽标题栏移动窗口。</footer>
<script>
let curRev = 0;
let popupOpen = false;
let dragStart = null;
let lastHoverTs = 0;
const img = document.getElementById('screen');
const stage = document.getElementById('stage');
const gpuEl = document.getElementById('gpu');

function toFbCoords(ev) {
  const r = img.getBoundingClientRect();
  return {
    x: Math.round((ev.clientX - r.left) * (1280 / r.width)),
    y: Math.round((ev.clientY - r.top) * (720 / r.height))
  };
}

img.addEventListener('mousedown', (ev) => {
  stage.focus();
  dragStart = toFbCoords(ev);
});

window.addEventListener('mousemove', async (ev) => {
  if (!popupOpen) return;
  const now = performance.now();
  if (now - lastHoverTs < 50) return;
  lastHoverTs = now;
  const p = toFbCoords(ev);
  await fetch(`/input?op=hover&x=${p.x}&y=${p.y}`, {method:'POST'});
  pollStatus();
});

window.addEventListener('mouseup', async (ev) => {
  if (!dragStart) return;
  const end = toFbCoords(ev);
  const s = dragStart;
  dragStart = null;
  const dist = Math.hypot(end.x - s.x, end.y - s.y);
  if (dist > 8) {
    await fetch(`/input?op=drag&x0=${s.x}&y0=${s.y}&x1=${end.x}&y1=${end.y}`, {method:'POST'});
  } else {
    await fetch(`/input?op=click&x=${end.x}&y=${end.y}`, {method:'POST'});
  }
  pollStatus();
});

img.addEventListener('wheel', async (ev) => {
  ev.preventDefault();
  const p = toFbCoords(ev);
  const dy = ev.deltaY > 0 ? 1 : -1;
  await fetch(`/input?op=wheel&x=${p.x}&y=${p.y}&dy=${dy}`, {method:'POST'});
  pollStatus();
}, {passive: false});

window.addEventListener('keydown', async (ev) => {
  if (ev.ctrlKey || ev.metaKey || ev.altKey) return;
  if (ev.isComposing) return;
  let cp = 0;
  if (ev.key.length === 1) {
    cp = ev.key.codePointAt(0) || 0;
  }
  const nav = ['Backspace','Enter','Tab','Escape','ArrowUp','ArrowDown','ArrowLeft','ArrowRight','Delete'];
  if (cp > 0 || nav.includes(ev.key)) {
    ev.preventDefault();
    const vk = ev.keyCode || 0;
    await fetch(`/input?op=key&vk=${vk}&ch=${cp}&name=${encodeURIComponent(ev.key)}`, {method:'POST'});
    pollStatus();
  }
});

async function pollStatus() {
  try {
    const r = await fetch('/status.json', {cache: 'no-store'});
    const st = await r.json();
    gpuEl.textContent = st.gpu;
    popupOpen = !!st.popup;
    if (st.rev !== curRev) {
      curRev = st.rev;
      img.src = '/frame.bmp?rev=' + curRev;
    }
  } catch (e) {
    gpuEl.textContent = 'Process exited cleanly (0x00000000)';
  }
}
setInterval(pollStatus, 90);
pollStatus();
</script>
</body>
</html>
)HTML";
}

RemoteDisplayServer& RemoteDisplayServer::instance() {
    static RemoteDisplayServer srv;
    return srv;
}

RemoteDisplayServer::~RemoteDisplayServer() {
    stop();
}

bool RemoteDisplayServer::start(const std::string& spec) {
    stop();
    if (spec.empty()) return false;

    std::string host = "127.0.0.1";
    int port = 0;
    auto colon = spec.rfind(':');
    if (colon != std::string::npos) {
        host = spec.substr(0, colon);
        port = std::atoi(spec.c_str() + colon + 1);
    } else {
        port = std::atoi(spec.c_str());
    }
    if (port <= 0 || port > 65535) return false;

    int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return false;

    int opt = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<uint16_t>(port));
    if (host == "0.0.0.0" || host == "*") {
        addr.sin_addr.s_addr = INADDR_ANY;
    } else if (::inet_pton(AF_INET, host.c_str(), &addr.sin_addr) != 1) {
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    }

    if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
        ::listen(fd, 16) != 0) {
        ::close(fd);
        return false;
    }

    listen_fd_ = fd;
    port_ = port;
    quit_requested_ = false;
    std::fprintf(stderr,
        "[ntkernel][REMOTE] Headless HTTP screen server listening on http://%s:%d\n"
        "                   (Over SSH: ssh -L %d:127.0.0.1:%d ... then open http://127.0.0.1:%d)\n",
        host.c_str(), port_, port_, port_, port_);
    return true;
}

void RemoteDisplayServer::stop() {
    if (listen_fd_ >= 0) {
        ::close(listen_fd_);
        listen_fd_ = -1;
    }
}

bool RemoteDisplayServer::consume_quit_request() {
    if (!quit_requested_) return false;
    quit_requested_ = false;
    return true;
}

static bool get_top_window_outer_rect(Win32Window& win,
    int fw, int fh,
    int& out_x, int& out_y,
    int& out_w, int& out_h,
    int& out_title_h, int& out_menu_h,
    int& out_banner_pad) {
    if (win.parent != 0 || !win.visible) return false;
    out_banner_pad = 0;
    const auto* top_menu = (win.hmenu != 0) ? Win32kState::instance().get_menu(win.hmenu) : nullptr;
    bool has_menubar = (top_menu != nullptr && !top_menu->items.empty());
    bool has_caption = (win.style & 0x00C00000u) == 0x00C00000u;
    out_title_h = has_caption ? 34 : 0;
    out_menu_h = has_menubar ? 28 : 0;
    out_w = std::max(120, win.w);
    out_h = out_title_h + out_menu_h + std::max(60, win.h);
    out_x = win.x;
    out_y = win.y;
    if (win.class_name == "#32770" && win.x <= 48 && win.y <= 48) {
        out_x = std::max(24, (fw - out_w) / 2);
        out_y = std::max(24, (fh - out_h) / 2);
    }
    return true;
}

static void measure_popup_box(const Win32Menu& sub, int& out_w, int& out_h) {
    int max_w = 156;
    int h = 10;
    for (const auto& it : sub.items) {
        if ((it.f_type & 0x0800u) != 0) {
            h += 9;
            continue;
        }
        std::string clean = strip_amp(it.text);
        auto tab = clean.find('\t');
        int lw = 0;
        if (tab != std::string::npos) {
            lw = FontEngine::instance().measure_text_width(clean.substr(0, tab), 13) +
                FontEngine::instance().measure_text_width(clean.substr(tab + 1), 12) + 56;
        } else {
            lw = FontEngine::instance().measure_text_width(clean, 13) + 40;
        }
        max_w = std::max(max_w, lw);
        h += 28;
    }
    out_w = std::min(max_w, 380);
    out_h = std::max(h, 36);
}

void RemoteDisplayServer::handle_hover(int x, int y) {
    auto& w32 = Win32kState::instance();
    auto& pop = w32.menu_popup();
    if (pop.sub_hmenu == 0) return;
    const auto* sub = w32.get_menu(pop.sub_hmenu);
    if (!sub) return;
    if (x < pop.x || x >= pop.x + pop.w || y < pop.y || y >= pop.y + pop.h) return;

    int iy = pop.y + 5;
    for (size_t i = 0; i < sub->items.size(); ++i) {
        const auto& it = sub->items[i];
        if ((it.f_type & 0x0800u) != 0) {
            iy += 9;
            continue;
        }
        if (y >= iy && y < iy + 28) {
            if (pop.hover_index != static_cast<int32_t>(i)) {
                pop.hover_index = static_cast<int32_t>(i);
                bump_revision();
            }
            return;
        }
        iy += 28;
    }
}

void RemoteDisplayServer::handle_click(int x, int y) {
    auto& w32 = Win32kState::instance();
    int fw = static_cast<int>(w32.width());
    int fh = static_cast<int>(w32.height());

    auto& pop = w32.menu_popup();
    if (pop.sub_hmenu != 0) {
        if (const auto* sub = w32.get_menu(pop.sub_hmenu)) {
            if (x >= pop.x && x < pop.x + pop.w && y >= pop.y && y < pop.y + pop.h) {
                int iy = pop.y + 5;
                for (const auto& it : sub->items) {
                    if ((it.f_type & 0x0800u) != 0) {
                        iy += 9;
                        continue;
                    }
                    if (y >= iy && y < iy + 28) {
                        uint64_t owner = pop.owner_hwnd;
                        uint32_t cmd_id = it.w_id;
                        w32.close_menu_popup();
                        if (cmd_id != 0 && (it.f_state & 0x3u) == 0) {
                            w32.post_message(owner, 0x0111u, cmd_id, 0);
                        }
                        bump_revision();
                        return;
                    }
                    iy += 28;
                }
                return;
            }
        }
        w32.close_menu_popup();
        bump_revision();
    }

    const auto& order = w32.window_order();
    for (auto it = order.rbegin(); it != order.rend(); ++it) {
        auto* win = w32.get_window(*it);
        if (!win) continue;
        int ox = 0, oy = 0, ow = 0, oh = 0, title_h = 0, menu_h = 0, bpad = 0;
        if (!get_top_window_outer_rect(*win, fw, fh, ox, oy, ow, oh, title_h, menu_h, bpad)) continue;

        if (x < ox || x >= ox + ow || y < oy || y >= oy + oh) continue;

        if (title_h > 0 && y >= oy && y < oy + title_h && x >= ox + ow - 44) {
            quit_requested_ = true;
            return;
        }

        if (menu_h > 0 && y >= oy + title_h && y < oy + title_h + menu_h) {
            if (const auto* menu = w32.get_menu(win->hmenu)) {
                int mx = ox + 12;
                for (size_t mi = 0; mi < menu->items.size(); ++mi) {
                    const auto& item = menu->items[mi];
                    if ((item.f_type & 0x0800u) != 0) { mx += 10; continue; }
                    std::string label = strip_amp(item.text);
                    if (label.empty()) continue;
                    int item_w = FontEngine::instance().measure_text_width(label, 13) + 18;
                    if (x >= mx && x < mx + item_w) {
                        if (item.h_sub_menu != 0) {
                            if (const auto* sub = w32.get_menu(item.h_sub_menu)) {
                                if (!sub->items.empty()) {
                                    int pw = 160, ph = 40;
                                    measure_popup_box(*sub, pw, ph);
                                    pop.owner_hwnd = win->hwnd;
                                    pop.sub_hmenu = item.h_sub_menu;
                                    pop.top_index = static_cast<int32_t>(mi);
                                    pop.x = std::clamp(mx, 8, std::max(8, fw - pw - 8));
                                    pop.y = oy + title_h + menu_h;
                                    pop.w = pw;
                                    pop.h = ph;
                                    pop.hover_index = 0;
                                    bump_revision();
                                    return;
                                }
                            }
                        }
                        if (item.w_id != 0) {
                            w32.post_message(win->hwnd, 0x0111u, item.w_id, 0);
                            bump_revision();
                        }
                        return;
                    }
                    mx += item_w + 4;
                }
            }
            return;
        }

        int client_x = ox;
        int client_y = oy + title_h + menu_h;
        for (uint64_t ch_id : order) {
            auto* ch = w32.get_window(ch_id);
            if (!ch || ch->parent != win->hwnd || !ch->visible) continue;
            int bx = client_x + ch->x;
            int by = client_y + ch->y + bpad;
            if (x < bx || x >= bx + ch->w || y < by || y >= by + ch->h) continue;

            std::string cls = lower_str(ch->class_name);
            w32.set_focus(ch->hwnd);

            if (cls == "button") {
                if (win->wnd_proc > 0x10000ULL) {
                    w32.post_message(win->hwnd, 0x0111u, ch->menu_or_id & 0xFFFFULL, ch->hwnd);
                    bump_revision();
                } else if (ch->menu_or_id == 1 || ch->menu_or_id == 2) {
                    quit_requested_ = true;
                }
                return;
            }

            if (cls == "edit") {
                auto lines = split_edit_lines(ch->title);
                bool is_multi = ((ch->style & 0x0004u) != 0) || (ch->h > 44);
                auto& car = w32.caret();
                car.created = true;
                car.visible = true;
                car.hwnd = ch->hwnd;
                car.width = 2;
                car.height = 17;
                if (!is_multi) {
                    car.x = 8 + FontEngine::instance().measure_text_width(ch->title, 14);
                    car.y = std::max(2, (ch->h - 17) / 2);
                } else {
                    int clicked_rel = std::max(0, (y - by - 10) / 20);
                    int line_idx = std::clamp(ch->vscroll.pos + clicked_rel, 0,
                        std::max(0, static_cast<int>(lines.size()) - 1));
                    car.x = 12 + FontEngine::instance().measure_text_width(lines[static_cast<size_t>(line_idx)], 14);
                    car.y = 10 + (line_idx - ch->vscroll.pos) * 20;
                }
                bump_revision();
                return;
            }

            if (cls == "listbox" || cls == "combobox") {
                int idx = (y - by - 4) / 24;
                if (idx >= 0 && idx < static_cast<int>(ch->items.size())) {
                    ch->selected_index = idx;
                    uint64_t wp = (1ULL << 16) | (ch->menu_or_id & 0xFFFFULL);
                    w32.post_message(win->hwnd, 0x0111u, wp, ch->hwnd);
                    bump_revision();
                }
                return;
            }

            if (cls == "systreeview32") {
                int idx = (y - by - 6) / 24;
                if (idx >= 0 && idx < static_cast<int>(ch->items.size())) {
                    ch->selected_index = idx;
                    bump_revision();
                }
                return;
            }

            if (cls == "syslistview32") {
                if (y >= by + 26) {
                    int idx = (y - by - 26) / 24;
                    if (idx >= 0 && idx < static_cast<int>(ch->lv_rows.size())) {
                        ch->selected_index = idx;
                        bump_revision();
                    }
                }
                return;
            }
        }
        break;
    }
}

void RemoteDisplayServer::handle_wheel(int x, int y, int dy) {
    auto& w32 = Win32kState::instance();
    int fw = static_cast<int>(w32.width());
    int fh = static_cast<int>(w32.height());
    const auto& order = w32.window_order();

    Win32Window* target_ch = nullptr;
    for (auto it = order.rbegin(); it != order.rend() && !target_ch; ++it) {
        auto* win = w32.get_window(*it);
        if (!win) continue;
        int ox = 0, oy = 0, ow = 0, oh = 0, title_h = 0, menu_h = 0, bpad = 0;
        if (!get_top_window_outer_rect(*win, fw, fh, ox, oy, ow, oh, title_h, menu_h, bpad)) continue;
        int cx = ox;
        int cy = oy + title_h + menu_h;
        for (uint64_t ch_id : order) {
            auto* ch = w32.get_window(ch_id);
            if (!ch || ch->parent != win->hwnd || !ch->visible) continue;
            int bx = cx + ch->x;
            int by = cy + ch->y + bpad;
            if (x >= bx && x < bx + ch->w && y >= by && y < by + ch->h) {
                target_ch = ch;
                break;
            }
        }
    }
    if (!target_ch && w32.focused_hwnd() != 0) {
        target_ch = w32.get_window(w32.focused_hwnd());
    }
    if (!target_ch) return;

    std::string cls = lower_str(target_ch->class_name);
    if (cls == "edit") {
        auto lines = split_edit_lines(target_ch->title);
        int vis = std::max(1, (target_ch->h - 16) / 20);
        int max_pos = std::max(0, static_cast<int>(lines.size()) - vis);
        target_ch->vscroll.pos = std::clamp(target_ch->vscroll.pos + dy, 0, max_pos);
        if (w32.caret().hwnd == target_ch->hwnd) {
            int last_idx = std::max(0, static_cast<int>(lines.size()) - 1);
            int rel = last_idx - target_ch->vscroll.pos;
            w32.caret().visible = (rel >= 0 && rel < vis);
            w32.caret().y = 10 + std::clamp(rel, 0, vis - 1) * 20;
        }
        bump_revision();
    } else if (cls == "listbox" || cls == "systreeview32" || cls == "syslistview32") {
        int total = (cls == "syslistview32")
            ? static_cast<int>(target_ch->lv_rows.size())
            : static_cast<int>(target_ch->items.size());
        if (total > 0) {
            int cur = std::max(0, target_ch->selected_index);
            target_ch->selected_index = std::clamp(cur + dy, 0, total - 1);
            bump_revision();
        }
    }
}

static Win32Window* find_active_edit_control(Win32kState& w32) {
    if (w32.focused_hwnd() != 0) {
        if (auto* f = w32.get_window(w32.focused_hwnd())) {
            if (lower_str(f->class_name) == "edit" && f->visible && !f->read_only) return f;
        }
    }
    if (w32.caret().hwnd != 0) {
        if (auto* c = w32.get_window(w32.caret().hwnd)) {
            if (lower_str(c->class_name) == "edit" && c->visible && !c->read_only) return c;
        }
    }
    const auto& order = w32.window_order();
    for (auto it = order.rbegin(); it != order.rend(); ++it) {
        auto* ch = w32.get_window(*it);
        if (ch && ch->visible && lower_str(ch->class_name) == "edit" && !ch->read_only) {
            return ch;
        }
    }
    return nullptr;
}

void RemoteDisplayServer::handle_text_batch(const std::string& utf8_text) {
    if (utf8_text.empty()) return;
    auto& w32 = Win32kState::instance();
    auto* ed = find_active_edit_control(w32);
    if (!ed) return;
    w32.set_focus(ed->hwnd);
    for (size_t i = 0; i < utf8_text.size(); ++i) {
        if (utf8_text[i] == '\n' && (i == 0 || utf8_text[i - 1] != '\r')) {
            ed->title += "\r\n";
        } else {
            ed->title.push_back(utf8_text[i]);
        }
    }
    ed->modified = true;
    sync_edit_caret_to_end(*ed);
    if (ed->parent != 0) {
        uint64_t wp = (0x0300ULL << 16) | (ed->menu_or_id & 0xFFFFULL);
        w32.post_message(ed->parent, 0x0111u, wp, ed->hwnd);
    }
    bump_revision();
}

void RemoteDisplayServer::handle_key(int vk, uint32_t codepoint, const std::string& name) {
    auto& w32 = Win32kState::instance();
    auto& pop = w32.menu_popup();

    if (pop.sub_hmenu != 0) {
        const auto* sub = w32.get_menu(pop.sub_hmenu);
        if (name == "Escape") {
            w32.close_menu_popup();
            bump_revision();
            return;
        }
        if (sub && !sub->items.empty()) {
            if (name == "ArrowDown" || name == "ArrowUp") {
                int n = static_cast<int>(sub->items.size());
                int step = (name == "ArrowDown") ? 1 : -1;
                int cur = std::clamp<int>(pop.hover_index, 0, n - 1);
                for (int k = 0; k < n; ++k) {
                    cur = (cur + step + n) % n;
                    if ((sub->items[static_cast<size_t>(cur)].f_type & 0x0800u) == 0) {
                        pop.hover_index = cur;
                        bump_revision();
                        break;
                    }
                }
                return;
            }
            if (name == "Enter") {
                int cur = std::clamp<int>(pop.hover_index, 0, static_cast<int>(sub->items.size()) - 1);
                const auto& it = sub->items[static_cast<size_t>(cur)];
                uint64_t owner = pop.owner_hwnd;
                uint32_t cmd_id = it.w_id;
                w32.close_menu_popup();
                if (cmd_id != 0 && (it.f_state & 0x3u) == 0) {
                    w32.post_message(owner, 0x0111u, cmd_id, 0);
                }
                bump_revision();
                return;
            }
        }
    }

    if (w32.focused_hwnd() != 0 && (name == "ArrowUp" || name == "ArrowDown")) {
        if (auto* foc = w32.get_window(w32.focused_hwnd())) {
            std::string fcls = lower_str(foc->class_name);
            if (fcls == "listbox" || fcls == "systreeview32" || fcls == "syslistview32") {
                handle_wheel(-1, -1, (name == "ArrowDown") ? 1 : -1);
                return;
            }
        }
    }

    auto* ed = find_active_edit_control(w32);
    if (ed) {
        w32.set_focus(ed->hwnd);
        bool is_multi = ((ed->style & 0x0004u) != 0) || (ed->h > 44);
        bool mutated = false;
        if (name == "Backspace" || name == "Delete") {
            pop_last_utf8_cp(ed->title);
            mutated = true;
        } else if (name == "Enter" && is_multi) {
            ed->title += "\r\n";
            mutated = true;
        } else if (name == "Tab") {
            ed->title += "    ";
            mutated = true;
        } else if (codepoint >= 0x20u) {
            append_utf8_cp(ed->title, codepoint);
            mutated = true;
        }

        if (vk > 0) w32.post_message(ed->hwnd, 0x0100u, static_cast<uint64_t>(vk), 1);
        if (codepoint >= 0x20u) w32.post_message(ed->hwnd, 0x0102u, codepoint, 1);
        if (vk > 0) w32.post_message(ed->hwnd, 0x0101u, static_cast<uint64_t>(vk), 0xC0000001ULL);

        if (mutated) {
            ed->modified = true;
            sync_edit_caret_to_end(*ed);
            if (ed->parent != 0) {
                uint64_t wp = (0x0300ULL << 16) | (ed->menu_or_id & 0xFFFFULL);
                w32.post_message(ed->parent, 0x0111u, wp, ed->hwnd);
            }
            bump_revision();
            return;
        }
    }

    if (name == "Enter" || name == "Escape") {
        const auto& order = w32.window_order();
        for (auto it = order.rbegin(); it != order.rend(); ++it) {
            auto* win = w32.get_window(*it);
            if (win && win->parent == 0 && win->visible && win->class_name == "#32770") {
                quit_requested_ = true;
                return;
            }
        }
        if (name == "Escape") {
            quit_requested_ = true;
        }
    }
}

void RemoteDisplayServer::handle_move_window(int x0, int y0, int x1, int y1) {
    auto& w32 = Win32kState::instance();
    int fw = static_cast<int>(w32.width());
    int fh = static_cast<int>(w32.height());

    const auto& order = w32.window_order();
    for (auto it = order.rbegin(); it != order.rend(); ++it) {
        auto* win = w32.get_window(*it);
        if (!win) continue;
        int ox = 0, oy = 0, ow = 0, oh = 0, title_h = 0, menu_h = 0, bpad = 0;
        if (!get_top_window_outer_rect(*win, fw, fh, ox, oy, ow, oh, title_h, menu_h, bpad)) continue;

        if (title_h > 0 && x0 >= ox && x0 < ox + ow && y0 >= oy && y0 < oy + title_h) {
            int nx = std::clamp(ox + (x1 - x0), 4, std::max(4, fw - ow - 4));
            int ny = std::clamp(oy + (y1 - y0), 4, std::max(4, fh - title_h - 4));
            if (nx <= 48 && ny <= 48) nx = 49;
            win->x = nx;
            win->y = ny;
            w32.close_menu_popup();
            bump_revision();
            return;
        }
    }
}

void RemoteDisplayServer::handle_client(int client_fd) {
    char req[4096] = {0};
    ssize_t n = ::recv(client_fd, req, sizeof(req) - 1, 0);
    if (n <= 0) return;

    std::string line(req, static_cast<size_t>(n));
    auto sp1 = line.find(' ');
    if (sp1 == std::string::npos) return;
    auto sp2 = line.find(' ', sp1 + 1);
    if (sp2 == std::string::npos) return;

    std::string target = line.substr(sp1 + 1, sp2 - sp1 - 1);

    if (target == "/" || target.rfind("/index.html", 0) == 0) {
        size_t body_len = std::strlen(kViewerHtml);
        char hdr[256];
        int hlen = std::snprintf(
            hdr, sizeof(hdr),
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n"
            "Content-Length: %zu\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
            body_len);
        send_all(client_fd, hdr, static_cast<size_t>(hlen));
        send_all(client_fd, kViewerHtml, body_len);
        return;
    }

    if (target.rfind("/status.json", 0) == 0) {
        const auto& gst = PanthorDrmBackend::instance().stats();
        std::string gpu_desc = gst.available
            ? (gst.marketing_name + " · panthor " + std::to_string(gst.drv_major) + "." +
                std::to_string(gst.drv_minor) + (gst.bo_allocated ? " · GEM/DMA-BUF" : ""))
            : "Win32k Software Compositor · 1280x720";
        bool has_pop = Win32kState::instance().menu_popup().sub_hmenu != 0;

        char body[512];
        int blen = std::snprintf(body, sizeof(body),
            "{\"rev\":%llu,\"popup\":%s,\"gpu\":\"%s\"}",
            static_cast<unsigned long long>(frame_rev_),
            has_pop ? "true" : "false",
            gpu_desc.c_str());
        char hdr[256];
        int hlen = std::snprintf(
            hdr, sizeof(hdr),
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
            "Content-Length: %d\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
            blen);
        send_all(client_fd, hdr, static_cast<size_t>(hlen));
        send_all(client_fd, body, static_cast<size_t>(blen));
        return;
    }

    if (target.rfind("/frame.bmp", 0) == 0) {
        uint32_t w = 0, h = 0;
        std::vector<uint32_t> sess_fb;
        const uint32_t* fb = nullptr;
        if (SessionServer::instance().is_active()) {
            SessionServer::instance().composite_to(sess_fb, w, h);
            fb = sess_fb.data();
        } else {
            auto& w32 = Win32kState::instance();
            w32.composite_desktop();
            w = w32.width();
            h = w32.height();
            fb = w32.framebuffer();
        }

        size_t row_bytes = static_cast<size_t>(w) * 3ULL;
        uint32_t img_bytes = static_cast<uint32_t>(row_bytes * h);
        uint32_t file_size = 54u + img_bytes;

        uint8_t bmp_hdr[54] = {0};
        bmp_hdr[0] = 'B';
        bmp_hdr[1] = 'M';
        std::memcpy(bmp_hdr + 2, &file_size, 4);
        uint32_t pix_off = 54;
        std::memcpy(bmp_hdr + 10, &pix_off, 4);
        uint32_t dib_sz = 40;
        std::memcpy(bmp_hdr + 14, &dib_sz, 4);
        int32_t sw = static_cast<int32_t>(w);
        int32_t sh = -static_cast<int32_t>(h);
        uint16_t planes = 1, bpp = 24;
        std::memcpy(bmp_hdr + 18, &sw, 4);
        std::memcpy(bmp_hdr + 22, &sh, 4);
        std::memcpy(bmp_hdr + 26, &planes, 2);
        std::memcpy(bmp_hdr + 28, &bpp, 2);
        std::memcpy(bmp_hdr + 34, &img_bytes, 4);

        std::vector<uint8_t> rgb(img_bytes);
        for (uint32_t y = 0; y < h; ++y) {
            const uint32_t* srow = fb + static_cast<size_t>(y) * w;
            uint8_t* drow = rgb.data() + static_cast<size_t>(y) * row_bytes;
            for (uint32_t x = 0; x < w; ++x) {
                uint32_t px = srow[x];
                drow[x * 3 + 0] = static_cast<uint8_t>(px & 0xFFu);
                drow[x * 3 + 1] = static_cast<uint8_t>((px >> 8) & 0xFFu);
                drow[x * 3 + 2] = static_cast<uint8_t>((px >> 16) & 0xFFu);
            }
        }

        char http_hdr[256];
        int hlen = std::snprintf(
            http_hdr, sizeof(http_hdr),
            "HTTP/1.1 200 OK\r\nContent-Type: image/bmp\r\n"
            "Content-Length: %u\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
            file_size);
        send_all(client_fd, http_hdr, static_cast<size_t>(hlen));
        send_all(client_fd, bmp_hdr, sizeof(bmp_hdr));
        send_all(client_fd, rgb.data(), rgb.size());
        return;
    }

    if (target.rfind("/input", 0) == 0) {
        std::string op = query_param_str(target, "op");
        if (SessionServer::instance().is_active()) {
            auto& srv = SessionServer::instance();
            if (op == "click") {
                srv.handle_http_input(SessionInputKind::Click,
                    query_param_int(target, "x"), query_param_int(target, "y"), 0, 0, {});
            } else if (op == "drag") {
                srv.handle_http_input(SessionInputKind::Drag,
                    query_param_int(target, "x0"), query_param_int(target, "y0"),
                    query_param_int(target, "x1"), query_param_int(target, "y1"), {});
            } else if (op == "wheel") {
                srv.handle_http_input(SessionInputKind::Wheel,
                    query_param_int(target, "x"), query_param_int(target, "y"),
                    query_param_int(target, "dy"), 0, {});
            } else if (op == "key") {
                srv.handle_http_input(SessionInputKind::Key,
                    query_param_int(target, "vk"), query_param_int(target, "ch"), 0, 0,
                    query_param_str(target, "name"));
            } else if (op == "text") {
                srv.handle_http_input(SessionInputKind::Text, 0, 0, 0, 0,
                    query_param_str(target, "s"));
            }
        } else if (op == "click") {
            handle_click(query_param_int(target, "x"), query_param_int(target, "y"));
        } else if (op == "hover") {
            handle_hover(query_param_int(target, "x"), query_param_int(target, "y"));
        } else if (op == "wheel") {
            handle_wheel(query_param_int(target, "x"), query_param_int(target, "y"),
                query_param_int(target, "dy"));
        } else if (op == "drag") {
            handle_move_window(query_param_int(target, "x0"), query_param_int(target, "y0"),
                query_param_int(target, "x1"), query_param_int(target, "y1"));
        } else if (op == "key") {
            handle_key(query_param_int(target, "vk"),
                static_cast<uint32_t>(query_param_int(target, "ch")),
                query_param_str(target, "name"));
        } else if (op == "text") {
            handle_text_batch(query_param_str(target, "s"));
        }
        const char* resp =
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
            "Content-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}";
        send_all(client_fd, resp, std::strlen(resp));
        return;
    }

    const char* not_found = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    send_all(client_fd, not_found, std::strlen(not_found));
}

// single-threaded on purpose, no x18 drama
void RemoteDisplayServer::pump_once(int timeout_ms) {
    if (listen_fd_ < 0) return;

    pollfd pfd{};
    pfd.fd = listen_fd_;
    pfd.events = POLLIN;
    int r = ::poll(&pfd, 1, timeout_ms);
    if (r <= 0 || !(pfd.revents & POLLIN)) return;

    for (int k = 0; k < 8; ++k) {
        int cfd = ::accept4(listen_fd_, nullptr, nullptr, SOCK_CLOEXEC);
        if (cfd < 0) break;
        timeval tv{1, 0};
        ::setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        ::setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        handle_client(cfd);
        ::close(cfd);
    }
}
}
