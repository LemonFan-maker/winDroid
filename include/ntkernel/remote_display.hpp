#pragma once

#include <cstdint>
#include <string>

namespace ntkernel {
class RemoteDisplayServer {
public:
    static RemoteDisplayServer& instance();

    bool start(const std::string& spec);
    void stop();

    bool is_active() const { return listen_fd_ >= 0; }
    int port() const { return port_; }

    void bump_revision() { ++frame_rev_; }
    uint64_t revision() const { return frame_rev_; }

    void pump_once(int timeout_ms);

    bool consume_quit_request();

private:
    RemoteDisplayServer() = default;
    ~RemoteDisplayServer();

    void handle_client(int client_fd);
    void handle_click(int x, int y, bool force_dblclick = false);
    void handle_move_window(int x0, int y0, int x1, int y1);
    void handle_hover(int x, int y);
    void handle_wheel(int x, int y, int dy);
    void handle_key(int vk, uint32_t codepoint, const std::string& name, bool ctrl = false);
    void handle_text_batch(const std::string& utf8_text);
    void handle_command(uint32_t cmd_id);

    int listen_fd_ = -1;
    int port_ = 0;
    uint64_t frame_rev_ = 1;
    bool quit_requested_ = false;
    uint64_t last_click_ms_ = 0;
    int last_click_x_ = -999;
    int last_click_y_ = -999;
};
}
