#include "ntkernel/remote_display.hpp"
#include "ntkernel/drm_panthor.hpp"
#include "ntkernel/session.hpp"
#include "ntkernel/ttf_font.hpp"
#include "ntkernel/win32k.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <cctype>
#include <charconv>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <netinet/in.h>
#include <poll.h>
#include <sstream>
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
    size_t pos = target.find('?');
    const std::string prefix = key + "=";
    while (pos != std::string::npos) {
        ++pos;
        if (target.compare(pos, prefix.size(), prefix) == 0) {
            size_t start = pos + prefix.size();
            return url_decode(target.substr(start, target.find('&', start) - start));
        }
        pos = target.find('&', pos);
    }
    return {};
}

int query_param_int(const std::string& target, const std::string& key, int def_val = 0) {
    auto param = query_param_str(target, key);
    int value = 0;
    auto end = param.data() + param.size();
    auto parsed = std::from_chars(param.data(), end, value);
    return parsed.ec == std::errc{} && parsed.ptr == end ? value : def_val;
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

uint64_t monotonic_ms() {
    timespec ts{};
    ::clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000ULL + static_cast<uint64_t>(ts.tv_nsec) / 1000000ULL;
}

std::string json_string(const std::string& value) {
    std::string result = "\"";
    for (unsigned char c : value) {
        if (c == '"' || c == '\\') result.push_back('\\');
        if (c < 0x20) {
            char escape[7];
            std::snprintf(escape, sizeof(escape), "\\u%04x", static_cast<unsigned>(c));
            result += escape;
        } else {
            result.push_back(c);
        }
    }
    return result + '"';
}

void send_json(int fd, const std::string& body) {
    std::string header = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " +
        std::to_string(body.size()) + "\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n";
    send_all(fd, header.data(), header.size());
    send_all(fd, body.data(), body.size());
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
  #screen {
    display: block; width: 1280px; max-width: 96vw; height: auto;
    user-select: none; -webkit-user-drag: none; cursor: default;
  }
  footer { color: #94a3b8; font-size: 12px; margin-bottom: 16px; width: min(1280px,96vw); }
  #bar:not([hidden]) {
    display: flex; align-items: center; gap: 10px; background: #111827;
    padding: 7px 10px; border-top: 1px solid #334155; font-size: 13px; color: #94a3b8;
  }
  #launcher summary {
    padding: 8px 12px; list-style: none; color: #7dd3fc; background: #172e44;
    border-radius: 5px; cursor: pointer; white-space: nowrap;
  }
  #launcher div {
    position: absolute; bottom: 51px; left: 8px; display: grid; gap: 4px; padding: 8px;
    background: #111827; border: 1px solid #334155; border-radius: 8px;
    min-width: 160px; box-shadow: 0 6px 24px #0005;
  }
  #launcher button { text-align: left; }
  #notice { color: #fbbf24; padding: 0 12px; }
  #tasks { display: flex; gap: 6px; flex: 1; overflow-x: auto; }
  #tasks:empty::before { content: '等待应用窗口'; line-height: 34px; }
  #controls { display: flex; gap: 3px; }
  #bar button {
    font: inherit; color: #dbe4f1; border: 1px solid transparent; border-radius: 5px;
    background: transparent; height: 34px; padding: 0 12px; cursor: pointer;
  }
  #tasks button {
    position: relative; min-width: 88px; max-width: 240px; overflow: hidden;
    white-space: nowrap; text-overflow: ellipsis; background: #1f2937;
  }
  #tasks .minimized { color: #94a3b8; background: transparent; border-color: #334155; }
  #tasks [aria-pressed=true] { color: #fff; background: #1e3a54; }
  #tasks [aria-pressed=true]::after {
    content: ''; position: absolute; bottom: 0; height: 2px; left: 28%; right: 28%; background: #38bdf8;
  }
  #bar button:hover { background: #334155; }
  #controls .close:hover { background: #b91c1c; }
  #bar button:focus-visible { outline: 2px solid #38bdf8; outline-offset: -2px; }
</style>
</head>
<body>
<header>
  <div><strong>winDroid</strong> · Win32k Remote Framebuffer</div>
  <div id="gpu" class="badge">Connecting...</div>
</header>
<div class="stage" tabindex="0" id="stage">
  <canvas id="screen" width="1280" height="720" aria-label="winDroid Framebuffer"></canvas>
  <nav id="bar" aria-label="会话任务栏" hidden>
    <details id="launcher" hidden>
      <summary>应用</summary>
      <div>
        <button data-app="notepad">记事本</button>
        <button data-app="regedit">注册表编辑器</button>
        <button data-app="winver">关于 Windows</button>
      </div>
    </details>
    <div id="tasks"></div>
    <div id="controls" role="group" aria-label="当前窗口操作"></div>
  </nav>
</div>
<footer><span id="notice" role="status"></span>拖动标题栏移动窗口<span id="tips" hidden> · 双击标题栏最大化或还原 · 拖动窗口右下角调整大小 · 点击任务栏切换窗口</span></footer>
<script>
let curRev = 0;
let popupOpen = false;
let dragStart = null;
let lastHoverTs = 0;
const img = document.getElementById('screen');
const stage = document.getElementById('stage');
const gpuEl = document.getElementById('gpu');

const bar = document.getElementById('bar');
const tasks = document.getElementById('tasks');
const controls = document.getElementById('controls');
const launcher = document.getElementById('launcher');
const notice = document.getElementById('notice');
let lastWindows;

launcher.addEventListener('click', ev => {
  const app = ev.target.dataset.app;
  if (!app) return;
  launcher.open = false;
  stage.focus({preventScroll: true});
  sendInput('/input?op=launch&app=' + encodeURIComponent(app));
});
document.addEventListener('pointerdown', ev => {
  if (!launcher.contains(ev.target)) launcher.open = false;
});

function windowButton(win, action, label) {
  const button = document.createElement('button');
  button.type = 'button';
  button.textContent = label;
  button.title = label;
  button.addEventListener('click', () => {
    stage.focus({preventScroll: true});
    const params = new URLSearchParams({op:'window', hwnd:win.hwnd, action});
    sendInput('/input?' + params);
  });
  return button;
}

function renderTasks(st) {
  bar.hidden = document.getElementById('tips').hidden = !st.session;
  launcher.hidden = !st.launcher;
  if (!st.session) return;
  const key = JSON.stringify(st.windows);
  if (key === lastWindows) return;
  lastWindows = key;
  const buttons = [];
  controls.replaceChildren();
  for (const win of st.windows) {
    const canMin = !!(win.style & 0x20000);
    const button = windowButton(win, win.active && canMin ? 'minimize' : 'activate', win.title);
    button.setAttribute('aria-pressed', String(win.active));
    if (win.minimized) {
      button.className = 'minimized';
      button.title += '（已最小化）';
    }
    buttons.push(button);
    if (!win.active) continue;
    if (canMin) controls.append(windowButton(win, 'minimize', '最小化'));
    if (win.style & 0x10000) controls.append(windowButton(win,
      win.maximized ? 'restore' : 'maximize', win.maximized ? '还原' : '最大化'));
    const close = windowButton(win, 'close', '关闭');
    close.className = 'close';
    controls.append(close);
  }
  tasks.replaceChildren(...buttons);
}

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

window.addEventListener('mousemove', (ev) => {
  if (!popupOpen) return;
  const now = performance.now();
  if (now - lastHoverTs < 50) return;
  lastHoverTs = now;
  const p = toFbCoords(ev);
  sendInput(`/input?op=hover&x=${p.x}&y=${p.y}`);
});

window.addEventListener('mouseup', (ev) => {
  if (!dragStart) return;
  const end = toFbCoords(ev);
  const s = dragStart;
  dragStart = null;
  const dist = Math.hypot(end.x - s.x, end.y - s.y);
  if (dist > 8) {
    sendInput(`/input?op=drag&x0=${s.x}&y0=${s.y}&x1=${end.x}&y1=${end.y}`);
  } else {
    sendInput(`/input?op=click&x=${end.x}&y=${end.y}`);
  }
});

img.addEventListener('dblclick', (ev) => {
  const p = toFbCoords(ev);
  sendInput(`/input?op=dblclick&x=${p.x}&y=${p.y}`);
});

img.addEventListener('wheel', (ev) => {
  ev.preventDefault();
  const p = toFbCoords(ev);
  const dy = ev.deltaY > 0 ? 1 : -1;
  sendInput(`/input?op=wheel&x=${p.x}&y=${p.y}&dy=${dy}`);
}, {passive: false});

window.addEventListener('keydown', (ev) => {
  if (ev.metaKey || ev.altKey || bar.contains(ev.target)) return;
  if (ev.isComposing) return;
  if (ev.ctrlKey) {
    const vk = ev.keyCode || 0;
    if (vk >= 65 && vk <= 90) {
      ev.preventDefault();
      sendInput(`/input?op=key&vk=${vk}&ch=0&ctrl=1&name=${encodeURIComponent(ev.key)}`);
    }
    return;
  }
  let cp = 0;
  if (ev.key.length === 1) {
    cp = ev.key.codePointAt(0) || 0;
  }
  const nav = ['Backspace','Enter','Tab','Escape','ArrowUp','ArrowDown','ArrowLeft','ArrowRight','Delete','Home','End','PageUp','PageDown'];
  if (cp > 0 || nav.includes(ev.key)) {
    ev.preventDefault();
    const vk = ev.keyCode || 0;
    sendInput(`/input?op=key&vk=${vk}&ch=${cp}&name=${encodeURIComponent(ev.key)}`);
  }
});

const ctx = img.getContext('2d', {alpha: false});
const frame = ctx.createImageData(img.width, img.height);
const pixels = new Uint32Array(frame.data.buffer);

async function drawFrame(rev) {
  const response = await fetch('/frame.rle?rev=' + rev, {cache: 'no-store'});
  if (!response.ok) throw new Error('frame unavailable');
  const data = await response.arrayBuffer();
  const runs = new Uint32Array(data);
  const bytes = new Uint8Array(data);
  let offset = 0;
  for (let i = 0; i < runs.length; ++i) {
    const count = bytes[4*i + 3];
    if (!count || offset + count > pixels.length) throw new Error('bad run');
    bytes[4*i + 3] = 255;
    pixels.fill(runs[i], offset, offset + count);
    offset += count;
  }
  if (offset !== pixels.length) throw new Error('incomplete frame');
  ctx.putImageData(frame, 0, 0);
}

const inputQueue = [];
function sendInput(url) {
  inputQueue.push(url);
  pollStatus();
}

let polling = false;
async function pollStatus() {
  if (polling) return;
  polling = true;
  try {
    while (inputQueue.length) {
      const url = inputQueue.shift();
      const res = await fetch(url, {method:'POST', headers:{'X-WinDroid-Viewer':'1'}});
      const ok = (await res.json()).ok;
      notice.textContent = ok ? '' : url.includes('op=launch') ? '无法启动，请检查应用文件' : '窗口操作未执行';
    }
    const r = await fetch('/status.json', {cache: 'no-store'});
    const st = await r.json();
    gpuEl.textContent = st.gpu;
    popupOpen = !!st.popup;
    if (inputQueue.length) return;
    if (st.rev !== curRev) {
      await drawFrame(st.rev);
      curRev = st.rev;
    }
    renderTasks(st);
  } catch (e) {
    gpuEl.textContent = '连接中断，正在重试';
    curRev = 0;
  } finally {
    polling = false;
    if (inputQueue.length) pollStatus();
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
    if (win.parent != 0 || !win.visible || win.minimized) return false;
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
    if (!win.maximized && win.class_name == "#32770" && win.x <= 48 && win.y <= 48) {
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

void RemoteDisplayServer::handle_click(int x, int y, bool force_dblclick) {
    auto& w32 = Win32kState::instance();
    int fw = static_cast<int>(w32.width());
    int fh = static_cast<int>(w32.height());

    uint64_t now_ms = monotonic_ms();
    bool is_dbl = force_dblclick ||
        (now_ms - last_click_ms_ <= 500ULL &&
            std::abs(x - last_click_x_) <= 6 && std::abs(y - last_click_y_) <= 6);
    last_click_ms_ = is_dbl ? 0 : now_ms;
    last_click_x_ = x;
    last_click_y_ = y;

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
            w32.post_message(win->hwnd, 0x0010u, 0, 0);
            bump_revision();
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
        if (y >= client_y) {
            w32.post_click_to_window(win->hwnd, x - client_x, y - client_y, is_dbl);
            bump_revision();
        }
        return;
    }
}

void RemoteDisplayServer::handle_wheel(int x, int y, int dy) {
    auto& w32 = Win32kState::instance();
    int fw = static_cast<int>(w32.width());
    int fh = static_cast<int>(w32.height());
    const auto& order = w32.window_order();

    for (auto it = order.rbegin(); it != order.rend(); ++it) {
        auto* win = w32.get_window(*it);
        if (!win) continue;
        int ox = 0, oy = 0, ow = 0, oh = 0, title_h = 0, menu_h = 0, bpad = 0;
        if (!get_top_window_outer_rect(*win, fw, fh, ox, oy, ow, oh, title_h, menu_h, bpad)) continue;
        if (x >= ox && x < ox + ow && y >= oy && y < oy + oh) {
            int cy = std::max(0, y - (oy + title_h + menu_h));
            w32.post_wheel_to_window(win->hwnd, x - ox, cy, x, y, dy);
            bump_revision();
            return;
        }
    }
    uint64_t dst = w32.find_key_target(0);
    if (dst != 0) {
        int16_t delta = (dy > 0) ? -120 : 120;
        w32.post_message(dst, 0x020Au, static_cast<uint64_t>(static_cast<uint16_t>(delta)) << 16, 0);
        bump_revision();
    }
}

void RemoteDisplayServer::handle_text_batch(const std::string& utf8_text) {
    if (utf8_text.empty()) return;
    auto& w32 = Win32kState::instance();
    uint64_t dst = w32.find_key_target(0);
    if (dst == 0) return;
    w32.post_utf8_chars(dst, utf8_text);
    bump_revision();
}

void RemoteDisplayServer::handle_command(uint32_t cmd_id) {
    if (cmd_id == 0) return;
    auto& w32 = Win32kState::instance();
    const auto& order = w32.window_order();
    for (auto it = order.rbegin(); it != order.rend(); ++it) {
        auto* w = w32.get_window(*it);
        if (w && w->parent == 0 && w->visible && !w->minimized) {
            w32.post_message(w->hwnd, 0x0111u, cmd_id, 0);
            bump_revision();
            return;
        }
    }
}

void RemoteDisplayServer::handle_key(int vk, uint32_t codepoint, const std::string& name, bool ctrl) {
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

    uint64_t dst = w32.find_key_target(0);
    if (dst == 0) return;

    if (vk == 0) {
        if (name == "Enter") vk = 0x0D;
        else if (name == "Backspace") vk = 0x08;
        else if (name == "Tab") vk = 0x09;
        else if (name == "Escape") vk = 0x1B;
        else if (name == "ArrowLeft") vk = 0x25;
        else if (name == "ArrowUp") vk = 0x26;
        else if (name == "ArrowRight") vk = 0x27;
        else if (name == "ArrowDown") vk = 0x28;
        else if (name == "Delete") vk = 0x2E;
        else if (name == "Home") vk = 0x24;
        else if (name == "End") vk = 0x23;
        else if (name == "PageUp") vk = 0x21;
        else if (name == "PageDown") vk = 0x22;
    }

    if (ctrl && vk > 0) {
        w32.post_message(dst, 0x0100u, 0x11, 1);
        w32.post_message(dst, 0x0100u, static_cast<uint64_t>(vk), 1);
        w32.post_message(dst, 0x0101u, static_cast<uint64_t>(vk), 0xC0000001ULL);
        w32.post_message(dst, 0x0101u, 0x11, 0xC0000001ULL);
        bump_revision();
        return;
    }

    if (vk > 0) w32.post_message(dst, 0x0100u, static_cast<uint64_t>(vk), 1);
    if (codepoint >= 0x20u && codepoint <= 0xFFFFu) {
        w32.post_message(dst, 0x0102u, codepoint, 1);
    }
    if (vk > 0) w32.post_message(dst, 0x0101u, static_cast<uint64_t>(vk), 0xC0000001ULL);
    bump_revision();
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
            w32.sync_window_rects(win->hwnd);
            w32.close_menu_popup();
            bump_revision();
            return;
        }
    }
}

void RemoteDisplayServer::handle_client(int client_fd) {
    std::string line;
    char chunk[2048];
    while (line.find("\r\n\r\n") == std::string::npos) {
        if (line.size() >= 8192) return;
        ssize_t n = ::recv(client_fd, chunk, sizeof(chunk), 0);
        if (n <= 0) return;
        line.append(chunk, static_cast<size_t>(n));
    }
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

        auto& session = SessionServer::instance();
        std::ostringstream body;
        body << std::boolalpha << "{\"rev\":" << frame_rev_ << ",\"popup\":" << has_pop
             << ",\"gpu\":" << json_string(gpu_desc) << ",\"session\":" << session.is_active()
             << ",\"launcher\":" << session.can_launch() << ",\"windows\":[";
        bool first = true;
        for (const auto& win : session.list_windows()) {
            if (!first) body << ',';
            first = false;
            body << "{\"hwnd\":" << win.hwnd << ",\"title\":" << json_string(win.title)
                 << ",\"active\":" << win.active << ",\"minimized\":" << win.minimized
                 << ",\"maximized\":" << win.maximized << ",\"style\":" << win.style
                 << ",\"x\":" << win.x << ",\"y\":" << win.y << ",\"w\":" << win.w
                 << ",\"h\":" << win.h << '}';
        }
        body << "]}";
        send_json(client_fd, body.str());
        return;
    }

    bool compressed = target.rfind("/frame.rle", 0) == 0;
    if (compressed || target.rfind("/frame.bmp", 0) == 0) {
        uint32_t w = 0, h = 0;
        int dx = 0, dy = 0, dw = 0, dh = 0;
        const uint32_t* fb = nullptr;
        if (SessionServer::instance().is_active()) {
            auto& session = SessionServer::instance();
            fb = session.composite_frame(w, h).data();
            session.get_last_damage(dx, dy, dw, dh);
        } else {
            auto& w32 = Win32kState::instance();
            w32.composite_desktop();
            w = w32.width();
            h = w32.height();
            fb = w32.framebuffer();
            dw = w; dh = h;
        }

        if (compressed) {
            std::vector<uint8_t> runs;
            const size_t count = static_cast<size_t>(w) * h;
            for (size_t pos = 0; pos < count;) {
                const uint32_t pixel = fb[pos];
                size_t end = pos + 1;
                while (end < count && end - pos < 255 && fb[end] == pixel) ++end;
                runs.push_back(static_cast<uint8_t>(pixel >> 16));
                runs.push_back(static_cast<uint8_t>(pixel >> 8));
                runs.push_back(static_cast<uint8_t>(pixel));
                runs.push_back(static_cast<uint8_t>(end - pos));
                pos = end;
            }
            std::string header = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: " +
                std::to_string(runs.size()) + "\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n";
            send_all(client_fd, header.data(), header.size());
            send_all(client_fd, runs.data(), runs.size());
            return;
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
            "X-WinDroid-Damage: %d,%d,%d,%d\r\n"
            "Content-Length: %u\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
            dx, dy, dw, dh, file_size);
        send_all(client_fd, http_hdr, static_cast<size_t>(hlen));
        send_all(client_fd, bmp_hdr, sizeof(bmp_hdr));
        send_all(client_fd, rgb.data(), rgb.size());
        return;
    }

    if (target.rfind("/input", 0) == 0) {
        std::string op = query_param_str(target, "op");
        if (op == "launch") {
            auto headers = line.substr(sp2, line.find("\r\n\r\n") - sp2 + 2);
            for (char& c : headers) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            bool ok = line.substr(0, sp1) == "POST" &&
                headers.find("\r\nx-windroid-viewer: 1\r\n") != std::string::npos &&
                SessionServer::instance().launch_app(query_param_str(target, "app"));
            send_json(client_fd, ok ? "{\"ok\":true}" : "{\"ok\":false}");
            return;
        }
        if (op == "window") {
            auto& server = SessionServer::instance();
            bool ok = false;
            if (server.is_active() && line.substr(0, sp1) == "POST") {
                std::string name = query_param_str(target, "action");
                static constexpr std::pair<const char*, WindowAction> actions[] = {
                    {"activate", WindowAction::Activate}, {"minimize", WindowAction::Minimize},
                    {"maximize", WindowAction::Maximize}, {"restore", WindowAction::Restore},
                    {"resize", WindowAction::Resize}, {"close", WindowAction::Close},
                };
                for (const auto& [label, action] : actions) {
                    if (name != label) continue;
                    ok = server.handle_window_action(query_param_int(target, "hwnd"), action,
                        query_param_int(target, "w"), query_param_int(target, "h"));
                    break;
                }
            }
            send_json(client_fd, ok ? "{\"ok\":true}" : "{\"ok\":false}");
            return;
        }
        if (SessionServer::instance().is_active()) {
            auto& srv = SessionServer::instance();
            if (op == "click") {
                srv.handle_input(SessionInputKind::Click,
                    query_param_int(target, "x"), query_param_int(target, "y"), 0, 0, {});
            } else if (op == "dblclick") {
                srv.handle_input(SessionInputKind::DblClick,
                    query_param_int(target, "x"), query_param_int(target, "y"), 0, 0, {});
            } else if (op == "drag") {
                srv.handle_input(SessionInputKind::Drag,
                    query_param_int(target, "x0"), query_param_int(target, "y0"),
                    query_param_int(target, "x1"), query_param_int(target, "y1"), {});
            } else if (op == "wheel") {
                srv.handle_input(SessionInputKind::Wheel,
                    query_param_int(target, "x"), query_param_int(target, "y"),
                    query_param_int(target, "dy"), 0, {});
            } else if (op == "key") {
                srv.handle_input(SessionInputKind::Key,
                    query_param_int(target, "vk"), query_param_int(target, "ch"),
                    query_param_int(target, "ctrl"), 0,
                    query_param_str(target, "name"));
            } else if (op == "text") {
                srv.handle_input(SessionInputKind::Text, 0, 0, 0, 0,
                    query_param_str(target, "s"));
            } else if (op == "cmd") {
                srv.handle_input(SessionInputKind::Command,
                    query_param_int(target, "id"), 0, 0, 0, {});
            }
        } else if (op == "click") {
            handle_click(query_param_int(target, "x"), query_param_int(target, "y"), false);
        } else if (op == "dblclick") {
            handle_click(query_param_int(target, "x"), query_param_int(target, "y"), true);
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
                query_param_str(target, "name"),
                query_param_int(target, "ctrl") != 0);
        } else if (op == "text") {
            handle_text_batch(query_param_str(target, "s"));
        } else if (op == "cmd") {
            handle_command(static_cast<uint32_t>(query_param_int(target, "id")));
        }
        send_json(client_fd, "{\"ok\":true}");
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
