#include "ntkernel/remote_display.hpp"
#include "ntkernel/drm_panthor.hpp"
#include "ntkernel/ttf_font.hpp"
#include "ntkernel/win32k.hpp"

#include <algorithm>
#include <arpa/inet.h>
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

std::string query_param_str(const std::string& target, const std::string& key) {
    std::string pat = key + "=";
    auto pos = target.find(pat);
    if (pos == std::string::npos) return {};
    size_t start = pos + pat.size();
    size_t end = target.find_first_of("& \r\n", start);
    return target.substr(start, (end == std::string::npos) ? std::string::npos : (end - start));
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

const char* kViewerHtml = R"HTML(<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>winDroid Headless Remote Display (Windows 11 ARM64)</title>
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
    margin: 18px auto; position: relative; border-radius: 10px; overflow: hidden;
    box-shadow: 0 20px 50px rgba(0,0,0,0.65); border: 1px solid #334155;
    max-width: 96vw;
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
  <div><strong>winDroid v0.6.0</strong> · Windows 11 ARM64 Headless Display</div>
  <div id="gpu" class="badge">Connecting...</div>
</header>
<div class="stage">
  <img id="screen" src="/frame.bmp?rev=0" width="1280" height="720" alt="winDroid Framebuffer">
</div>
<footer>提示：可直接拖拽窗口标题栏移动窗口，或点击“确定” / 右上角 × / 按 Enter 关闭对话框。</footer>
<script>
let curRev = 0;
let dragStart = null;
const img = document.getElementById('screen');
const gpuEl = document.getElementById('gpu');

function toFbCoords(ev) {
  const r = img.getBoundingClientRect();
  return {
    x: Math.round((ev.clientX - r.left) * (1280 / r.width)),
    y: Math.round((ev.clientY - r.top) * (720 / r.height))
  };
}

img.addEventListener('mousedown', (ev) => {
  dragStart = toFbCoords(ev);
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

window.addEventListener('keydown', async (ev) => {
  if (ev.key === 'Enter' || ev.key === 'Escape') {
    await fetch(`/input?op=key&name=${encodeURIComponent(ev.key)}`, {method:'POST'});
    pollStatus();
  }
});

async function pollStatus() {
  try {
    const r = await fetch('/status.json', {cache: 'no-store'});
    const st = await r.json();
    gpuEl.textContent = st.gpu;
    if (st.rev !== curRev) {
      curRev = st.rev;
      img.src = '/frame.bmp?rev=' + curRev;
    }
  } catch (e) {
    gpuEl.textContent = 'Process exited cleanly (0x00000000)';
  }
}
setInterval(pollStatus, 180);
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
    if (win.class_name == "#32770") {
        for (uint64_t ch_id : Win32kState::instance().window_order()) {
            const auto* ch = Win32kState::instance().get_window(ch_id);
            if (ch && ch->parent == win.hwnd && ch->menu_or_id == 13095 && !ch->visible && ch->y < 50) {
                out_banner_pad = 82;
                break;
            }
        }
    }
    const auto* top_menu = (win.hmenu != 0) ? Win32kState::instance().get_menu(win.hmenu) : nullptr;
    bool has_menubar = (top_menu != nullptr && !top_menu->items.empty());
    bool has_caption = (win.style & 0x00C00000u) == 0x00C00000u;
    out_title_h = has_caption ? 34 : 0;
    out_menu_h = has_menubar ? 28 : 0;
    out_w = std::max(120, win.w);
    out_h = out_title_h + out_menu_h + std::max(60, win.h + out_banner_pad);
    out_x = win.x;
    out_y = win.y;
    if (win.class_name == "#32770" && win.x <= 48 && win.y <= 48) {
        out_x = std::max(24, (fw - out_w) / 2);
        out_y = std::max(24, ((fh - 44) - out_h) / 2);
    }
    return true;
}

void RemoteDisplayServer::handle_click(int x, int y) {
    auto& w32 = Win32kState::instance();
    int fw = static_cast<int>(w32.width());
    int fh = static_cast<int>(w32.height());

    const auto& order = w32.window_order();
    for (auto it = order.rbegin(); it != order.rend(); ++it) {
        auto* win = w32.get_window(*it);
        if (!win) continue;
        int ox = 0, oy = 0, ow = 0, oh = 0, title_h = 0, menu_h = 0, bpad = 0;
        if (!get_top_window_outer_rect(*win, fw, fh, ox, oy, ow, oh, title_h, menu_h, bpad)) continue;

        if (x < ox || x >= ox + ow || y < oy || y >= oy + oh) continue;

        if (title_h > 0 && y >= oy && y < oy + title_h && x >= ox + ow - 44) {
            std::fprintf(stderr, "[ntkernel][REMOTE] User clicked Close [X] on hwnd=0x%llx ('%s')\n",
                static_cast<unsigned long long>(win->hwnd), win->title.c_str());
            quit_requested_ = true;
            return;
        }

        if (menu_h > 0 && y >= oy + title_h && y < oy + title_h + menu_h) {
            if (const auto* menu = w32.get_menu(win->hmenu)) {
                int mx = ox + 12;
                for (const auto& item : menu->items) {
                    if ((item.f_type & 0x0800u) != 0) { mx += 10; continue; }
                    std::string label = strip_amp(item.text);
                    if (label.empty()) continue;
                    int item_w = FontEngine::instance().measure_text_width(label, 13) + 18;
                    if (x >= mx && x < mx + item_w) {
                        uint32_t cmd_id = item.w_id;
                        if (cmd_id == 0 && item.h_sub_menu != 0) {
                            if (const auto* sub = w32.get_menu(item.h_sub_menu)) {
                                if (!sub->items.empty()) cmd_id = sub->items.front().w_id;
                            }
                        }
                        if (cmd_id != 0) {
                            w32.post_message(win->hwnd, 0x0111u, cmd_id, 0);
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
            if (ch->class_name == "Button" || ch->class_name == "button") {
                int bx = client_x + ch->x;
                int by = client_y + ch->y + bpad;
                if (x >= bx && x < bx + ch->w && y >= by && y < by + ch->h) {
                    std::fprintf(stderr,
                        "[ntkernel][REMOTE] User clicked Button '%s' (id=%llu) on hwnd=0x%llx\n",
                        ch->title.c_str(),
                        static_cast<unsigned long long>(ch->menu_or_id),
                        static_cast<unsigned long long>(win->hwnd));
                    if (win->wnd_proc > 0x10000ULL) {
                        w32.post_message(win->hwnd, 0x0111u, ch->menu_or_id & 0xFFFFULL, ch->hwnd);
                        bump_revision();
                    } else if (ch->menu_or_id == 1 || ch->menu_or_id == 2) {
                        quit_requested_ = true;
                    }
                    return;
                }
            }
        }
        break;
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
            int ny = std::clamp(oy + (y1 - y0), 4, std::max(4, fh - 48 - title_h));
            if (nx <= 48 && ny <= 48) nx = 49;
            win->x = nx;
            win->y = ny;
            bump_revision();
            std::fprintf(stderr, "[ntkernel][REMOTE] Dragged window hwnd=0x%llx -> (%d, %d)\n",
                static_cast<unsigned long long>(win->hwnd), nx, ny);
            return;
        }
    }
}

void RemoteDisplayServer::handle_client(int client_fd) {
    char req[2048] = {0};
    ssize_t n = ::recv(client_fd, req, sizeof(req) - 1, 0);
    if (n <= 0) return;

    std::string line(req, static_cast<size_t>(n));
    auto sp1 = line.find(' ');
    if (sp1 == std::string::npos) return;
    auto sp2 = line.find(' ', sp1 + 1);
    if (sp2 == std::string::npos) return;

    std::string method = line.substr(0, sp1);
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

        char body[512];
        int blen = std::snprintf(body, sizeof(body),
            "{\"rev\":%llu,\"gpu\":\"%s\"}",
            static_cast<unsigned long long>(frame_rev_),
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
        auto& w32 = Win32kState::instance();
        w32.composite_desktop();
        uint32_t w = w32.width();
        uint32_t h = w32.height();
        const uint32_t* fb = w32.framebuffer();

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
        if (op == "click") {
            handle_click(query_param_int(target, "x"), query_param_int(target, "y"));
        } else if (op == "drag") {
            handle_move_window(query_param_int(target, "x0"), query_param_int(target, "y0"),
                query_param_int(target, "x1"), query_param_int(target, "y1"));
        } else if (op == "key") {
            std::string name = query_param_str(target, "name");
            if (name == "Enter" || name == "Escape") {
                std::fprintf(stderr, "[ntkernel][REMOTE] Key '%s' pressed -> closing active dialog\n",
                    name.c_str());
                quit_requested_ = true;
            }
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
